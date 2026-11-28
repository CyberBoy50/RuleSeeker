"""fixtures/clean.py — clean demo file.

RuleSeeker should report ZERO findings on this file.
Secrets come from the environment, crypto is SHA-256, debug is off.
"""

import hashlib
import os

API_KEY = os.environ.get("API_KEY")
PASSWORD = os.environ.get("PASSWORD")
SECRET = os.environ.get("APP_SECRET")
DEBUG = False

digest = hashlib.sha256(b"hello").hexdigest()


def run():
    app.run(debug=False)
