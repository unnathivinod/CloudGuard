# Use the official Python base image
FROM python:3.11-slim

# Set the working directory inside the container
WORKDIR /app

# Copy your local files into the container
COPY . .

# Install Python dependencies
RUN pip install --no-cache-dir --default-timeout=100 -r requirements.txt

# Run your Flask app
CMD ["python", "app.py"]docker ps


COPY requirements.txt .  
RUN pip install --no-cache-dir --default-timeout=100 -r requirements.txt
COPY . .

