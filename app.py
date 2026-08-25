from flask import Flask, render_template, jsonify, request, redirect, url_for, session, flash
import requests, json, smtplib, sqlite3
from email.message import EmailMessage
from datetime import datetime, timedelta
from apscheduler.schedulers.background import BackgroundScheduler
import sys
import os
from functools import wraps


def resource_path(relative_path):
    if hasattr(sys, "_MEIPASS"):
        return os.path.join(sys._MEIPASS, relative_path)
    return os.path.join(os.path.abspath("."), relative_path)


app = Flask(__name__)
app.permanent_session_lifetime = timedelta(minutes=5)
app.secret_key = 'your_secret_key_here'  # Replace with a secure secret key

# Load config
with open(resource_path("config.json"), "r") as f:
    config = json.load(f)

TRACKED_APPS = config.get("tracked_apps", [])
EMAIL_CONFIG = config.get("email", {})
TARGET_DATE_RANGE = config.get("target_date")  # Can be None or a dict with 'from' and 'to'

CACHED_CVES = {}


def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not session.get("logged_in"):
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated_function


def send_email_html(to_email, subject, html_body):
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = EMAIL_CONFIG["from"]
    msg["To"] = to_email
    msg.set_content("This is an HTML CVE update.")
    msg.add_alternative(html_body, subtype="html")

    try:
        with smtplib.SMTP(EMAIL_CONFIG["smtp_host"], EMAIL_CONFIG["smtp_port"]) as server:
            server.starttls()
            server.login(EMAIL_CONFIG["username"], EMAIL_CONFIG["password"])
            server.send_message(msg)
            print(f"\U0001F4E7 Sent HTML email to {to_email}")
    except Exception as e:
        print("❌ Email error:", e)


def is_within_target_range(pub_date_str):
    if not TARGET_DATE_RANGE:
        return True
    try:
        from_str = TARGET_DATE_RANGE.get("from", "").strip()
        to_str = TARGET_DATE_RANGE.get("to", "").strip()

        if not from_str or not to_str:
            return False

        pub_date = datetime.strptime(pub_date_str[:10], "%Y-%m-%d")
        from_date = datetime.strptime(from_str, "%Y-%m-%d")
        to_date = datetime.strptime(to_str, "%Y-%m-%d")
        return from_date <= pub_date <= to_date
    except Exception as e:
        print("❌ Date filtering error:", e)
        return False


def extract_severity(cve):
    try:
        return cve["metrics"]["cvssMetricV31"][0]["cvssData"]["baseSeverity"].lower()
    except:
        return "unknown"


def sort_by_severity(vulnerabilities):
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "unknown": 4}
    return sorted(vulnerabilities, key=lambda v: severity_order.get(extract_severity(v["cve"]), 5))


def generate_html_for_all_apps(today_cves):
    range_display = f"{TARGET_DATE_RANGE['from']} to {TARGET_DATE_RANGE['to']}" if TARGET_DATE_RANGE else datetime.utcnow().date().isoformat()
    html = f"<h2>New CVEs published for <strong>{range_display}</strong></h2><hr>"
    for app_name, cves in today_cves.items():
        if not cves:
            continue
        html += f"<h3>{app_name}</h3><br>"
        for v in sort_by_severity(cves):
            cve = v["cve"]
            cve_id = cve["id"]
            published = cve["published"]
            description = cve["descriptions"][0]["value"]
            severity = "Unknown"
            try:
                severity = cve["metrics"]["cvssMetricV31"][0]["cvssData"]["baseSeverity"]
            except:
                pass
            link = f"https://nvd.nist.gov/vuln/detail/{cve_id}"
            html += f"""
                <div style=\"margin-bottom:20px;\">
                  <h4><a href=\"{link}\">{cve_id}</a></h4>
                  <p><strong>Published:</strong> {published}</p>
                  <p><strong>Severity:</strong> {severity}</p>
                  <p>{description}</p>
                </div>
            """
        html += "<hr>"
    return html


def fetch_and_cache_cves():
    print("🔄 Refreshing CVE data...")
    global CACHED_CVES
    headers = {"User-Agent": "CVE-Dashboard/1.0"}
    new_data = {}
    all_filtered_cves = {}
    seen_ids = set()

    # Determine today string for default
    today_str = datetime.utcnow().date().isoformat()
    # If no range specified, we'll email today's CVEs
    default_today_mode = not TARGET_DATE_RANGE or not (TARGET_DATE_RANGE.get("from") and TARGET_DATE_RANGE.get("to"))

    for app_name in TRACKED_APPS:
        url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
        params = {
            "keywordSearch": app_name,
            "resultsPerPage": 2000
        }

        try:
            res = requests.get(url, headers=headers, params=params)
            res.raise_for_status()
            vulnerabilities = res.json().get("vulnerabilities", [])
            vulnerabilities.sort(key=lambda v: v["cve"]["published"], reverse=True)

            new_data[app_name] = vulnerabilities

            filtered = []
            for v in vulnerabilities:
                pub_date = v["cve"]["published"]
                cve_id = v["cve"]["id"]
                # apply range if specified, otherwise treat as today filter
                if default_today_mode:
                    if pub_date.startswith(today_str) and cve_id not in seen_ids:
                        filtered.append(v)
                        seen_ids.add(cve_id)
                else:
                    if is_within_target_range(pub_date) and cve_id not in seen_ids:
                        filtered.append(v)
                        seen_ids.add(cve_id)

            all_filtered_cves[app_name] = filtered

        except Exception as e:
            print(f"❌ Error fetching CVEs for {app_name}: {e}")
            new_data[app_name] = []
            all_filtered_cves[app_name] = []

    CACHED_CVES = new_data

    # Decide when to send email
    if default_today_mode:
        # send if any today's CVEs
        if any(all_filtered_cves.values()):
            html_body = generate_html_for_all_apps(all_filtered_cves)
            send_email_html(
                to_email=EMAIL_CONFIG["to"],
                subject=f"New CVEs for {today_str}",
                html_body=html_body
            )
    else:
        # send only when full range specified and has results
        if all([TARGET_DATE_RANGE.get("from"), TARGET_DATE_RANGE.get("to")]) and any(all_filtered_cves.values()):
            html_body = generate_html_for_all_apps(all_filtered_cves)
            send_email_html(
                to_email=EMAIL_CONFIG["to"],
                subject=f"New CVEs for {TARGET_DATE_RANGE['from']} to {TARGET_DATE_RANGE['to']}",
                html_body=html_body
            )

    print("✅ CVE cache updated.")

@app.route("/")
@login_required
def home():
    return render_template("index.html", apps=TRACKED_APPS)


@app.route("/api/cves")
@login_required
def get_cves():
    app_name = request.args.get("app")
    vulnerabilities = CACHED_CVES.get(app_name, [])
    filtered = [v for v in vulnerabilities if is_within_target_range(v["cve"]["published"])]
    sorted_filtered = sort_by_severity(filtered)
    return jsonify({"vulnerabilities": sorted_filtered})


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")

        conn = sqlite3.connect("users.db")
        c = conn.cursor()
        c.execute("SELECT * FROM users WHERE username=? AND password=?", (username, password))
        user = c.fetchone()
        conn.close()

        if user:
            session.permanent = True
            session["logged_in"] = True
            return redirect(url_for("home"))
        else:
            flash("Invalid username or password")
            return render_template("login.html")

    return render_template("login.html")


@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")

        conn = sqlite3.connect("users.db")
        c = conn.cursor()
        try:
            c.execute("INSERT INTO users (username, password) VALUES (?, ?)", (username, password))
            conn.commit()
            flash("Signup successful. Please log in.")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            flash("Username already exists")
            return redirect(url_for("signup"))
        finally:
            conn.close()

    return render_template("signup.html")


@app.route("/logout")
def logout():
    session.pop("logged_in", None)
    return redirect(url_for("login"))


if __name__ == "__main__":
    if os.environ.get("WERKZEUG_RUN_MAIN") == "true":
        fetch_and_cache_cves()
        scheduler = BackgroundScheduler()
        scheduler.add_job(fetch_and_cache_cves, 'interval', hours=24)
        scheduler.start()

    app.run(host="0.0.0.0", port=5000, debug=True)
