import base64
import hashlib
import json
import os

from authentication import hash_password, verify_password
from encryption import decrypt_data, encrypt_data, rsa_decrypt_key, rsa_encrypt_key
from integrity import generate_mac, verify_mac
from key_exchange import derive_session_keys, generate_dh_keys, generate_shared_key
from replay import (
    generate_timestamp,
    is_replay,
    is_timestamp_in_window,
    mark_timestamp_used,
    reset_timestamps,
)
from signature import generate_rsa_keys, sign_message, verify_signature


def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))


def _canonical_bytes(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _signed_fields(packet: dict) -> dict:
    return {
        "drone_id": packet["drone_id"],
        "timestamp": packet["timestamp"],
        "nonce": packet["nonce"],
        "ciphertext": packet["ciphertext"],
        "enc_session_key": packet["enc_session_key"],
    }


def process_packet(packet: dict, *, server_rsa_priv, drone_sign_pub, dh_shared_secret_server: bytes) -> bytes:
    if not is_timestamp_in_window(packet["timestamp"], window_seconds=30):
        raise ValueError("stale/out-of-window timestamp")

    aes_session_key = rsa_decrypt_key(server_rsa_priv, _b64d(packet["enc_session_key"]))
    enc_key, mac_key = derive_session_keys(dh_shared_secret_server, aes_session_key)

    signed_bytes = _canonical_bytes(_signed_fields(packet))

    verify_signature(drone_sign_pub, signed_bytes, _b64d(packet["signature"]))

    if not verify_mac(mac_key, signed_bytes, _b64d(packet["mac"])):
        raise ValueError("MAC verification failed")

    message_id = f"{packet['drone_id']}:{packet['timestamp']}:{packet['nonce']}"
    if is_replay(message_id):
        raise ValueError("replay detected")
    mark_timestamp_used(message_id)

    plaintext = decrypt_data(enc_key, _b64d(packet["nonce"]), _b64d(packet["ciphertext"]))
    return plaintext


def main():
    """Simulates secure Drone -> Ground Station communication.

    Features covered:
      - Password hashing+salting authentication
      - Diffie–Hellman key exchange (shared secret)
      - Hybrid encryption: RSA-OAEP to wrap AES session key, AES-CTR for data
      - Digital signature (RSA-PSS)
      - Integrity via HMAC-SHA256
      - Replay protection via timestamp (bound into MAC+signature)
    """

    reset_timestamps()
    print(" Secure Drone Communication Start\n")

    # ---------------- SERVER REGISTRATION (stores only salt+hash) ----------------
    drone_id = "DR001"
    password = "drone123"
    salt, stored_hash = hash_password(password)
    server_user_db = {drone_id: (salt, stored_hash)}

    # ---------------- AUTH (server verifies) ----------------
    salt_s, stored_hash_s = server_user_db[drone_id]
    if not verify_password(password, salt_s, stored_hash_s):
        print(" Authentication failed")
        return
    print(" Authentication successful")

    # ---------------- KEY EXCHANGE (DH) ----------------
    drone_priv, drone_pub, params = generate_dh_keys()
    server_priv = params.generate_private_key()
    server_pub = server_priv.public_key()

    dh_shared_drone = generate_shared_key(drone_priv, server_pub)
    dh_shared_server = generate_shared_key(server_priv, drone_pub)
    if dh_shared_drone != dh_shared_server:
        print(" Key exchange failed")
        return
    print(" Shared DH secret established")
    print("   DH secret fingerprint (SHA-256):", hashlib.sha256(dh_shared_server).hexdigest())

    # ---------------- RSA KEYS ----------------
    # Drone uses RSA keypair for signing. Server uses RSA keypair for decrypting AES session key.
    drone_sign_priv, drone_sign_pub = generate_rsa_keys()
    server_rsa_priv, server_rsa_pub = generate_rsa_keys()

    # ---------------- DRONE PREPARES MESSAGE ----------------
    telemetry = {
        "drone_id": drone_id,
        "latitude": 12.97,
        "longitude": 77.59,
        "speed": 45,
    }

    aes_session_key = os.urandom(32)  # 256-bit AES session key
    enc_session_key = rsa_encrypt_key(server_rsa_pub, aes_session_key)
    print(" AES session key wrapped with RSA (bytes):", len(enc_session_key))

    enc_key_drone, mac_key_drone = derive_session_keys(dh_shared_drone, aes_session_key)

    plaintext = json.dumps(telemetry, sort_keys=True, separators=(",", ":"))
    nonce, ciphertext = encrypt_data(enc_key_drone, plaintext)
    print(" Telemetry encrypted (ciphertext bytes):", len(ciphertext))

    timestamp = generate_timestamp()

    packet = {
        "drone_id": drone_id,
        "timestamp": timestamp,
        "nonce": _b64e(nonce),
        "ciphertext": _b64e(ciphertext),
        "enc_session_key": _b64e(enc_session_key),
    }

    signed_bytes = _canonical_bytes(_signed_fields(packet))
    packet["mac"] = _b64e(generate_mac(mac_key_drone, signed_bytes))
    packet["signature"] = _b64e(sign_message(drone_sign_priv, signed_bytes))

    print(" Data sent securely\n")

    # ================= SERVER SIDE =================
    try:
        decrypted = process_packet(
            packet,
            server_rsa_priv=server_rsa_priv,
            drone_sign_pub=drone_sign_pub,
            dh_shared_secret_server=dh_shared_server,
        )
        print(" Signature verified")
        print(" MAC verified")
        print("\n Final Decrypted Data:")
        print(decrypted.decode("utf-8"))
    except Exception as e:
        print(f" Server rejected message: {e}")
        return

    # ---------------- BONUS: REPLAY ATTACK SIMULATION ----------------
    print("\n--- Simulating Replay Attack ---")
    try:
        _ = process_packet(
            packet,
            server_rsa_priv=server_rsa_priv,
            drone_sign_pub=drone_sign_pub,
            dh_shared_secret_server=dh_shared_server,
        )
        print(" Replay attack not detected!")
    except Exception as e:
        print(f" Replay attack detected and blocked: {e}")


if __name__ == "__main__":
    main()
