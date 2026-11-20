import base64
import hashlib

from cryptography.fernet import Fernet, InvalidToken


def _cipher(secret: str) -> Fernet:
    return Fernet(base64.urlsafe_b64encode(hashlib.sha256(("job-context:" + secret).encode()).digest()))


def seal(value: str, secret: str) -> str:
    return _cipher(secret).encrypt(value.encode()).decode()


def unseal(value: str, secret: str) -> str:
    try:
        return _cipher(secret).decrypt(value.encode()).decode()
    except InvalidToken as exc:
        raise RuntimeError("Encrypted connection context cannot be read with the configured service secret") from exc
