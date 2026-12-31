import base64
import binascii

ML_DSA_65_PUBLIC_KEY_SIZE = 1952
MAX_BASE64_PUBLIC_KEY_LENGTH = 4096


def validate_non_blank(value: str, field_name: str, max_length: int) -> str:
    stripped = value.strip()
    if not stripped:
        raise ValueError(f"{field_name} must not be blank")
    if len(stripped) > max_length:
        raise ValueError(f"{field_name} must be at most {max_length} characters")
    return stripped


def validate_mldsa65_public_key(value: str) -> str:
    if not value or len(value) > MAX_BASE64_PUBLIC_KEY_LENGTH:
        raise ValueError(
            f"public_key must be between 1 and {MAX_BASE64_PUBLIC_KEY_LENGTH} characters"
        )
    try:
        decoded = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("public_key must be valid Base64") from exc

    if len(decoded) != ML_DSA_65_PUBLIC_KEY_SIZE:
        raise ValueError(
            f"public_key must decode to exactly {ML_DSA_65_PUBLIC_KEY_SIZE} bytes for ML-DSA-65"
        )
    return value
