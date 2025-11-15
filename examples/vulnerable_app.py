"""
Example vulnerable application to test the OWASP Top 10 scanner
WARNING: This code contains intentional vulnerabilities for testing purposes
DO NOT use this code in production!
"""
import hashlib
import pickle
import os
import sqlite3
import requests
from flask import Flask, request, session

app = Flask(__name__)

# A05: Security Misconfiguration - Debug mode enabled
app.config['DEBUG'] = True

# A05: Security Misconfiguration - Weak secret key
app.config['SECRET_KEY'] = 'secret'

# A02: Cryptographic Failures - Hardcoded credentials
DATABASE_PASSWORD = "admin123"
API_KEY = "sk_live_1234567890abcdef"


# A01: Broken Access Control - Missing authorization check
@app.route('/delete_user/<user_id>')
def delete_user(user_id):
    """Delete user without checking if requester has permission"""
    db = sqlite3.connect('users.db')
    cursor = db.cursor()
    # A03: Injection - SQL injection vulnerability
    cursor.execute(f"DELETE FROM users WHERE id = {user_id}")
    db.commit()
    return "User deleted"


# A07: Authentication Failures - Weak password validation
@app.route('/register', methods=['POST'])
def register():
    username = request.form['username']
    password = request.form['password']

    # A07: Weak password policy
    if len(password) < 4:
        return "Password too short"

    # A02: Cryptographic Failures - Using MD5 for password hashing
    password_hash = hashlib.md5(password.encode()).hexdigest()

    db = sqlite3.connect('users.db')
    cursor = db.cursor()
    # A03: SQL Injection via string formatting
    cursor.execute(f"INSERT INTO users (username, password) VALUES ('{username}', '{password_hash}')")
    db.commit()

    return "User registered"


# A07: Authentication Failures - No session regeneration
@app.route('/login', methods=['POST'])
def login():
    username = request.form['username']
    password = request.form['password']

    db = sqlite3.connect('users.db')
    cursor = db.cursor()
    # A03: SQL Injection
    query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
    cursor.execute(query)
    user = cursor.fetchone()

    if user:
        # A07: Session fixation - no session regeneration
        session['user_id'] = user[0]
        return "Login successful"

    # A09: Logging Failures - No logging of failed login attempts
    return "Login failed"


# A10: SSRF - Server-Side Request Forgery
@app.route('/fetch_url')
def fetch_url():
    url = request.args.get('url')
    # A10: No URL validation, allows SSRF
    response = requests.get(url)
    return response.text


# A10: SSRF - Webhook with user input
@app.route('/webhook')
def set_webhook():
    webhook_url = request.args.get('webhook')
    # A10: SSRF vulnerability
    requests.post(webhook_url, data={'event': 'test'})
    return "Webhook set"


# A03: Command Injection
@app.route('/ping')
def ping():
    host = request.args.get('host')
    # A03: OS Command injection
    result = os.system(f"ping -c 1 {host}")
    return f"Ping result: {result}"


# A03: Code Injection
@app.route('/calc')
def calculator():
    expr = request.args.get('expr')
    # A03: Dangerous use of eval
    result = eval(expr)
    return f"Result: {result}"


# A06: Vulnerable Components - Unsafe deserialization
@app.route('/load_data', methods=['POST'])
def load_data():
    data = request.data
    # A06 & A08: Insecure deserialization with pickle
    obj = pickle.loads(data)
    return str(obj)


# A04: Insecure Design - No rate limiting on sensitive endpoint
@app.route('/reset_password', methods=['POST'])
def reset_password():
    email = request.form.get('email')
    # A04: No rate limiting, vulnerable to brute force
    # A08: Predictable reset token
    reset_token = hashlib.md5(email.encode()).hexdigest()
    return f"Reset token: {reset_token}"


# A02: Cryptographic Failures - HTTP connection
def fetch_external_data():
    # A02: Using HTTP instead of HTTPS
    response = requests.get("http://api.example.com/data")
    return response.json()


# A02: Cryptographic Failures - Disabled SSL verification
def insecure_request():
    # A02: SSL verification disabled
    response = requests.get("https://api.example.com/data", verify=False)
    return response.json()


# A09: Logging Failures - Exception without logging
def process_payment(amount):
    try:
        # Process payment logic
        result = 100 / amount
        return result
    except:
        # A09: Silent exception handling
        pass


# A09: Logging Failures - Logging sensitive data
def log_user_action(user, password):
    # A09: Logging password
    print(f"User {user} logged in with password {password}")


# A04: Insecure Design - No input validation
@app.route('/update_price', methods=['POST'])
def update_price():
    product_id = request.form.get('product_id')
    # A04: No validation - can accept negative prices
    new_price = request.form.get('price')

    db = sqlite3.connect('products.db')
    cursor = db.cursor()
    cursor.execute(f"UPDATE products SET price = {new_price} WHERE id = {product_id}")
    db.commit()

    return "Price updated"


# A01: Broken Access Control - Direct file access
@app.route('/download')
def download_file():
    filename = request.args.get('file')
    # A01: Path traversal vulnerability
    file_path = f"/uploads/{filename}"
    with open(file_path, 'r') as f:
        return f.read()


if __name__ == '__main__':
    # A05: Running with debug mode
    app.run(debug=True, host='0.0.0.0')
