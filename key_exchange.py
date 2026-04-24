from typing import Tuple

from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def generate_dh_keys():
    parameters = dh.generate_parameters(generator=2, key_size=2048, backend=default_backend())
    private_key = parameters.generate_private_key()
    public_key = private_key.public_key()
    return private_key, public_key, parameters


def generate_shared_key(private_key, peer_public_key) -> bytes:
    return private_key.exchange(peer_public_key)


def derive_session_keys(dh_shared_secret: bytes, aes_session_key: bytes) -> Tuple[bytes, bytes]:
    """Derive (enc_key, mac_key) from DH shared secret + RSA-shared AES session key."""
    if not isinstance(dh_shared_secret, (bytes, bytearray)):
        raise TypeError("dh_shared_secret must be bytes")
    if not isinstance(aes_session_key, (bytes, bytearray)):
        raise TypeError("aes_session_key must be bytes")

    ikm = bytes(dh_shared_secret) + bytes(aes_session_key)
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=64,
        salt=None,
        info=b"drone-secure-protocol-v1",
    )
    okm = hkdf.derive(ikm)
    return okm[:32], okm[32:]
