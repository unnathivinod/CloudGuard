CloudGuard — CVE Email Dashboard

CloudGuard is a Flask-based CVE monitoring dashboard that tracks recent Common Vulnerabilities and Exposures (CVEs) for selected applications using the National Vulnerability Database (NVD) API.

The application provides authenticated access to a web dashboard, allows CVEs to be filtered by application, severity, and date, and sends scheduled HTML email notifications when new vulnerabilities are found.

Features
- CVE Search using the NVD API
- Severity-based filtering for Critical, High, and other severity levels
- Configurable date filtering
- Application-specific CVE tracking
- User authentication with login and signup
- Password hashing using werkzeug.security
- Daily email notifications with formatted HTML summaries
- SQLite database for user credentials and authentication sessions
- CVE data caching and filtering
- Docker support
How It Works

CloudGuard retrieves CVE information from the NVD API for a configurable list of applications.

The retrieved data is processed, cached, and filtered before being displayed on the dashboard.

Users can view information such as:

CVE ID
Severity
Description
Publication date
Affected application

The system can also send daily email notifications when new CVEs are identified for the selected applications.

Authentication

CloudGuard provides a user authentication system consisting of:

User signup
User login
Password hashing using werkzeug.security
Session-based access control
SQLite-based credential storage

Passwords are stored as hashes rather than plain-text passwords.

Email Notifications

CloudGuard sends formatted HTML email notifications through Gmail SMTP.

An alert can include:

Application name
CVE ID
CVE link
Severity
Publication date
Vulnerability description

The application is designed to work with a Gmail App Password rather than a regular Gmail password.

Security note: Never commit real email passwords, app passwords, API keys, or other credentials to a public repository.

Configuration

The application's config.json controls configuration such as:

Applications being tracked
Email configuration
Date range

The SQLite database is used for signup/login functionality and authentication sessions.

For a public deployment, credentials should be supplied through secure environment variables or another secrets-management mechanism rather than committed directly to the repository.

Tech Stack
Technology	Purpose
Python	Application logic
Flask	Web application framework
SQLite	Database and authentication storage
NVD API	CVE data source
HTML	Web interface
JavaScript	Client-side functionality
Gmail SMTP	Email notifications
Docker	Containerization
Project Structure
CloudGuard/
│
├── app.py
├── config.json
├── init_db.py
├── requirements.txt
├── Dockerfile
├── users.db
│
└── templates/
    ├── index.html
    ├── login.html
    └── signup.html
Running Locally
1. Clone the repository
git clone https://github.com/unnathivinod/CloudGuard.git
cd CloudGuard
2. Install dependencies
pip install -r requirements.txt
3. Configure the application

Update the required settings in config.json.

Do not commit real credentials or passwords to a public repository.

4. Start the Flask application
python app.py
5. Open the dashboard

Visit:

http://localhost:5000

For access from another device on the same network, the application can be accessed using the host machine's IP address and port 5000.

Docker

CloudGuard also includes a Dockerfile for containerized execution.

Build the image:

docker build -t cloudguard .

Run the container:

docker run -p 5000:5000 cloudguard

Then access:

http://localhost:5000
Security

CloudGuard uses several security-related mechanisms:

Password hashing with werkzeug.security
Session-based authentication
Authentication-protected dashboard access
Gmail App Password support for SMTP authentication

When deploying the application publicly, credentials and other secrets should be stored outside the source code.

Project Status

Completed

CloudGuard implements CVE tracking, authenticated dashboard access, filtering, data processing, and scheduled email notifications.

Author

Unnathi Vinod