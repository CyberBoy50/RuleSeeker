# fixtures/vulnerable.py — DELIBERATELY VULNERABLE demo file.
# Every secret below is an OBVIOUS PLACEHOLDER made only of the letter "A"
# (or a clearly fake word). Never put real keys in code.
# RuleSeeker should report all 12 built-in rules on this file.

import hashlib
from Crypto.Cipher import DES

STRIPE_KEY = "sk_live_AAAAAAAAAAAAAAAA"
AWS_KEY = "AKIAAAAAAAAAAAAAAAAA"
aws_secret_access_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
API_KEY = "AAAAAAAAAAAAAAAA"
password = "AAAAAAAAAAAAAAAA"
secret = "AAAAAAAAAAAAAAAA"
Authorization = "Bearer AAAAAAAAAAAAAAAAAAAA"
DEBUG = True

# -----BEGIN RSA PRIVATE KEY-----
# (header line only — no key material in this file)

digest_md5 = hashlib.md5(password.encode()).hexdigest()
digest_sha1 = hashlib.sha1(password.encode()).hexdigest()
cipher = DES.new(b"AAAAAAAA", DES.MODE_ECB)


def run():
    app.run(debug=True)
