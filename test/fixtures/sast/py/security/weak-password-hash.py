# ruleid: stelnyx.py.security.weak-password-hash
hashlib.md5(password.encode()).hexdigest()

# ruleid: stelnyx.py.security.weak-password-hash
hashlib.sha1(user_password).digest()

# ok: stelnyx.py.security.weak-password-hash
hashlib.pbkdf2_hmac("sha256", password, salt, 100000)

# ok: stelnyx.py.security.weak-password-hash
hashlib.md5(file_bytes).hexdigest()
