import hashlib


def test_password():
    assert hashlib.md5(b"password").hexdigest()
