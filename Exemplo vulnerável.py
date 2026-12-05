# EXAMPLE FILE — DO NOT USE IN PRODUCTION.
# Every line below is intentionally vulnerable, so nox-shield can
# demonstrate its rules. No real credential appears here: the values
# are fake placeholders that look like secrets (AKIA... is a fake
# example key, "hunter2" style values are not real).
import hashlib
import os
import pickle
import random
import sqlite3
import subprocess

import requests

# SEC001 / SEC014 — hardcoded secrets (FAKE values, for demonstration only)
API_KEY = "sk-demo-fake-key-1234567890"
PASSWORD = "hunter2-fake-demo"
SECRET_KEY = "demo-secret-key-not-real"

# SEC002 — AWS key pattern (FAKE example key, not a real credential)
AWS_KEY = "AKIAIOSFODNN7EXAMPLE"

# SEC008 — weak hash
print(hashlib.md5(b"password").hexdigest())

# SEC009 — weak randomness for a token
token = random.choice("abcdefghijklmnopqrstuvwxyz0123456789")  # token for password reset

# SEC010 — eval
result = eval("1 + 1")

# SEC011 — TLS verification disabled
requests.get("https://example.com", verify=False)

# SEC015 — plain HTTP
requests.get("http://example.com/api")

# SEC016 — unverified SSL context
import ssl
ctx = ssl._create_unverified_context()

# SEC005 — command injection
os.system("ls " + "user_input")
subprocess.run("ls", shell=True)

# SEC007 — unsafe deserialisation
pickle.loads(b"fake-data")

# SEC003 — SQL injection (string-built query)
conn = sqlite3.connect(":memory:")
user_id = "1 OR 1=1"
conn.execute(f"SELECT * FROM users WHERE id = '{user_id}'")

# SEC012 — debug on
app_debug = True
DEBUG = True
debug = True

# SEC013 — CORS wide open
from flask import Flask
from flask_cors import CORS
app = Flask(__name__)
CORS(app, origins="*")

# SEC006 — path traversal (user input in a file path)
with open(input("file: ")) as f:
    data = f.read()

# SEC004 — XSS (unescaped user data in HTML)
from markupsafe import mark_safe
html = mark_safe("<b>" + "user_input" + "</b>")

# SEC017 — sensitive data in a log
print(f"user password is {PASSWORD}")

# SEC018 — password in a URL
DB_URL = "postgres://admin:hunter2-fake@db.example.com/app"
