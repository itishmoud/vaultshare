import base64
import hashlib
import os
import secrets

from cryptography.fernet import Fernet

DEV_FALLBACK_MASTER_KEY = base64.urlsafe_b64encode(
    hashlib.sha256(b"dev-only-insecure-vaultshare-master-key").digest()
).decode("utf-8")


def get_master_key() -> bytes:
    raw_key = os.getenv("MASTER_KEY") or DEV_FALLBACK_MASTER_KEY
    key_bytes = raw_key.encode("utf-8")
    Fernet(key_bytes)
    return key_bytes


def get_master_fernet() -> Fernet:
    return Fernet(get_master_key())


def encrypt_secret(plaintext: str) -> tuple[str, str]:
    dek = Fernet.generate_key()
    encrypted_payload = Fernet(dek).encrypt(plaintext.encode("utf-8")).decode("utf-8")
    wrapped_dek = get_master_fernet().encrypt(dek).decode("utf-8")
    return encrypted_payload, wrapped_dek


def decrypt_secret(encrypted_payload: str, wrapped_dek: str) -> str:
    dek = get_master_fernet().decrypt(wrapped_dek.encode("utf-8"))
    return Fernet(dek).decrypt(encrypted_payload.encode("utf-8")).decode("utf-8")


def hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_share_token() -> tuple[str, str]:
    raw_token = secrets.token_urlsafe(32)
    return raw_token, hash_token(raw_token)
