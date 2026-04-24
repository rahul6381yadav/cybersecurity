import hashlib
import os

def hash_password(password):
    salt = os.urandom(16)
    hashed = hashlib.sha256(salt + password.encode()).hexdigest()
    return salt, hashed

def verify_password(password, salt, stored_hash):
    return hashlib.sha256(salt + password.encode()).hexdigest() == stored_hash