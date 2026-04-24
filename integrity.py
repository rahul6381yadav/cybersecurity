import hmac
import hashlib

def generate_mac(key, message):
    return hmac.new(key, message, hashlib.sha256).digest()

def verify_mac(key, message, mac):
    return hmac.compare_digest(generate_mac(key, message), mac)