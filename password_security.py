import hashlib
import secrets


# OWASP (2023) recommended parameters for scrypt:
# Preferred:          N=2^17, r=8, p=1  (requires ~128 MB peak RAM)
# Memory-constrained: N=2^14, r=8, p=5  (requires ~16 MB peak RAM, same attack cost)
# The memory-constrained variant is used here for broad compatibility.
SCRYPT_N = 2**14
SCRYPT_R = 8
SCRYPT_P = 5
SALT_LENGTH = 16
KEY_LENGTH = 32
ENCODED_PARAMETERS = f"n={SCRYPT_N},r={SCRYPT_R},p={SCRYPT_P}"


def hash_password(password: str, *, use_salt: bool = True) -> str:
    """Derive an scrypt hash and encode its parameters, salt, and key."""
    if not password:
        raise ValueError("Password cannot be empty.")

    salt = secrets.token_bytes(SALT_LENGTH) if use_salt else b""
    key = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=KEY_LENGTH,
    )
    salt_text = salt.hex() if salt else "-"
    return f"scrypt${ENCODED_PARAMETERS}${salt_text}${key.hex()}"


def verify_password(password: str, encoded_hash: str) -> bool:
    """Check a password against this module's encoded scrypt format."""
    if not password:
        return False

    try:
        parts = encoded_hash.split("$")
        if len(parts) != 4:
            return False
        algorithm, parameters, salt_text, key_text = parts
        if algorithm != "scrypt" or parameters != ENCODED_PARAMETERS:
            return False

        salt = b"" if salt_text == "-" else bytes.fromhex(salt_text)
        expected_key = bytes.fromhex(key_text)
        if (salt and len(salt) != SALT_LENGTH) or len(expected_key) != KEY_LENGTH:
            return False

        actual_key = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=SCRYPT_N,
            r=SCRYPT_R,
            p=SCRYPT_P,
            dklen=KEY_LENGTH,
        )
    except (AttributeError, TypeError, ValueError):
        return False

    return secrets.compare_digest(actual_key, expected_key)