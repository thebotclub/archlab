"""Commitment scheme (review M8): publish sha256(salt || canonical(doc)) only; reveal salt+doc at publication.
Same priority evidence for private and public projects, nothing disclosed until the owner publishes."""
import hmac, os
from .canonical import canonical, sha256_hex

SALT_BYTES = 32

def commit(doc: dict, salt: bytes | None = None) -> tuple[str, bytes]:
    salt = os.urandom(SALT_BYTES) if salt is None else salt
    if len(salt) != SALT_BYTES:
        raise ValueError("salt must be 32 bytes")
    return sha256_hex(salt + canonical(doc)), salt

def verify_reveal(doc: dict, salt: bytes, commitment: str) -> bool:
    return hmac.compare_digest(sha256_hex(salt + canonical(doc)), commitment)
