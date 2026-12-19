# Secure Login System

A small Flask web application demonstrating secure user registration, login, protected sessions, and logout.

## Features

- User registration and login
- Password hashing with **bcrypt** (plaintext passwords are never stored)
- Username and password validation
- Parameterized SQLite queries to help prevent SQL injection
- CSRF protection on forms
- Session-based authentication and protected dashboard
- Logout clears the session
- Basic rate limiting on registration and login
- Security response headers and HTTP-only, SameSite session cookies

## Requirements

- Python 3.10 or newer
- pip

## Run locally

1. Open a terminal in this project folder.
2. Create and activate a virtual environment:

   **Windows**
   ```bash
   py -m venv .venv
   .venv\Scripts\activate
   ```

   **macOS / Linux**
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   ```

3. Install dependencies:

   ```bash
   pip install -r requirements.txt
   ```

4. Set a unique secret key (recommended):

   **Windows PowerShell**
   ```powershell
   $env:SECRET_KEY = "replace-with-a-long-random-secret"
   ```

   **macOS / Linux**
   ```bash
   export SECRET_KEY="replace-with-a-long-random-secret"
   ```

5. Start the app:

   ```bash
   python app.py
   ```

6. Open `http://127.0.0.1:5000` in your browser and create an account.

## Deployment notes

For a real HTTPS deployment, set `COOKIE_SECURE=1`, provide a strong `SECRET_KEY` through the hosting provider's environment variables, disable debug mode, and use a production WSGI server such as Gunicorn. Do not commit `.env`, `users.db`, or real secrets to GitHub.

## Security scope

This is an educational starter project, not a complete production identity platform. Before production use, add HTTPS-only deployment, account recovery, email verification, monitoring, backup strategy, and a carefully reviewed 2FA flow. Rate limiting here uses the default in-memory storage; configure shared persistent storage (such as Redis) when running multiple workers.
