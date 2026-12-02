import hashlib
import secrets

from cryptography.fernet import Fernet, InvalidToken

from app.core.config import get_settings

API_KEY_PREFIX = "hk_live_"
SIGNING_SECRET_PREFIX = "whsec_"


def hash_api_key(raw_key: str) -> str:
    """Compute a deterministic 64-char SHA-256 hex digest for an API key."""
    if not raw_key:
        raise ValueError("API key must not be empty")
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def verify_api_key(raw_key: str, stored_hash: str) -> bool:
    """Verify a raw Bearer API key against a stored SHA-256 hash in constant time."""
    if not raw_key or not stored_hash:
        return False
    computed_hash = hash_api_key(raw_key)
    return secrets.compare_digest(computed_hash, stored_hash)


def generate_api_key() -> tuple[str, str, str]:
    """Generate a new tenant API key and return (raw_key, key_prefix, key_hash)."""
    raw_key = f"{API_KEY_PREFIX}{secrets.token_urlsafe(32)}"
    key_prefix = raw_key[:12]
    key_hash = hash_api_key(raw_key)
    return raw_key, key_prefix, key_hash


def generate_signing_secret() -> str:
    """Generate a high-entropy outbound HMAC signing secret."""
    return f"{SIGNING_SECRET_PREFIX}{secrets.token_urlsafe(32)}"


def _get_fernet() -> Fernet:
    """Construct a Fernet cipher from the configured ENCRYPTION_KEY."""
    settings = get_settings()
    return Fernet(settings.ENCRYPTION_KEY.encode("utf-8"))


def encrypt_secret(plaintext: str) -> str:
    """Encrypt a plaintext signing secret for safe PostgreSQL storage."""
    if not plaintext:
        raise ValueError("Secret to encrypt must not be empty")
    token = _get_fernet().encrypt(plaintext.encode("utf-8"))
    return token.decode("utf-8")


def decrypt_secret(ciphertext: str) -> str:
    """Decrypt a stored signing secret back into plaintext for HMAC signing."""
    if not ciphertext:
        raise ValueError("Ciphertext to decrypt must not be empty")
    try:
        plaintext_bytes = _get_fernet().decrypt(ciphertext.encode("utf-8"))
    except InvalidToken as exc:
        raise ValueError("Invalid or corrupted encrypted secret") from exc
    return plaintext_bytes.decode("utf-8")