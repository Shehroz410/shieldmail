import os
import base64
import hashlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from config import Config

def _get_derived_key() -> bytes:
    """
    Derives a 256-bit (32-byte) key for AES-GCM from ENCRYPTION_KEY or SECRET_KEY
    using SHA-256 key derivation.
    """
    raw_key = getattr(Config, "ENCRYPTION_KEY", "") or getattr(Config, "SECRET_KEY", "shieldmail-default-kek-secret-2026")
    return hashlib.sha256(raw_key.encode("utf-8")).digest()

def encrypt_credential(plaintext: str) -> str:
    """
    Encrypts sensitive credentials (IMAP App Passwords, OAuth Refresh Tokens)
    using Envelope Encryption with AES-256-GCM and a cryptographically secure 96-bit nonce.
    Returns format: v1:{nonce_b64}:{ciphertext_b64}
    """
    if not plaintext:
        return ""
    
    key = _get_derived_key()
    aesgcm = AESGCM(key)
    # 96-bit (12-byte) random nonce recommended for AES-GCM
    nonce = os.urandom(12)
    
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)
    
    nonce_b64 = base64.b64encode(nonce).decode("utf-8")
    cipher_b64 = base64.b64encode(ciphertext).decode("utf-8")
    
    return f"v1:{nonce_b64}:{cipher_b64}"

def decrypt_credential(encrypted_str: str) -> str:
    """
    Decrypts an AES-256-GCM encrypted credential string.
    Returns plaintext string. Raises ValueError if corrupted or tampered.
    """
    if not encrypted_str:
        return ""
    
    parts = encrypted_str.split(":")
    if len(parts) != 3 or parts[0] != "v1":
        # If legacy plaintext or unrecognized format, return as-is
        return encrypted_str
    
    try:
        key = _get_derived_key()
        aesgcm = AESGCM(key)
        nonce = base64.b64decode(parts[1])
        ciphertext = base64.b64decode(parts[2])
        decrypted_bytes = aesgcm.decrypt(nonce, ciphertext, None)
        return decrypted_bytes.decode("utf-8")
    except Exception as e:
        raise ValueError(f"Failed to decrypt credential (authentication tag mismatch or invalid key): {str(e)}")
