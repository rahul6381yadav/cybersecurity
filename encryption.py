from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import os


def _normalize_aes_key(key: bytes) -> bytes:
    if not isinstance(key, (bytes, bytearray)):
        raise TypeError("key must be bytes")
    key = bytes(key)
    if len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 16/24/32 bytes")
    return key


def encrypt_data(key: bytes, plaintext):
    """Encrypt plaintext using AES-CTR.

    Returns (nonce, ciphertext). Nonce is 16 bytes.
    """
    key = _normalize_aes_key(key)

    if isinstance(plaintext, str):
        plaintext_bytes = plaintext.encode("utf-8")
    else:
        plaintext_bytes = bytes(plaintext)

    nonce = os.urandom(16)
    cipher = Cipher(algorithms.AES(key), modes.CTR(nonce))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(plaintext_bytes) + encryptor.finalize()
    return nonce, ciphertext


def decrypt_data(key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    key = _normalize_aes_key(key)
    cipher = Cipher(algorithms.AES(key), modes.CTR(nonce))
    decryptor = cipher.decryptor()
    return decryptor.update(ciphertext) + decryptor.finalize()


def rsa_encrypt_key(rsa_pub, aes_key: bytes) -> bytes:
    """Encrypt an AES session key using RSA-OAEP(SHA-256)."""
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives import hashes

    if not isinstance(aes_key, (bytes, bytearray)):
        raise TypeError("aes_key must be bytes")

    return rsa_pub.encrypt(
        bytes(aes_key),
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def rsa_decrypt_key(rsa_priv, enc_key: bytes) -> bytes:
    """Decrypt an AES session key using RSA-OAEP(SHA-256)."""
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives import hashes

    return rsa_priv.decrypt(
        enc_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
