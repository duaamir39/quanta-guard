import base64

from app.services.signature import (
    generate_keypair,
    sign_message,
    verify_signature,
)


def test_valid_signature():
    public_key, secret_key = generate_keypair()
    message = b"Quanta Guard authentication test"

    signature = sign_message(message, secret_key)

    assert verify_signature(message, signature, public_key) is True


def test_tampered_message():
    public_key, secret_key = generate_keypair()
    message = b"Quanta Guard authentication test"

    signature = sign_message(message, secret_key)

    assert verify_signature(
        b"Modified message",
        signature,
        public_key,
    ) is False


def test_invalid_signature():
    public_key, _ = generate_keypair()

    invalid_signature = base64.b64decode(
        base64.b64encode(b"invalid")
    )

    assert verify_signature(
        b"Quanta Guard",
        invalid_signature,
        public_key,
    ) is False