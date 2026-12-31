import logging

import oqs

logger = logging.getLogger(__name__)

ALGORITHM = "ML-DSA-65"


def generate_keypair():
    with oqs.Signature(ALGORITHM) as signer:
        public_key = signer.generate_keypair()
        secret_key = signer.export_secret_key()

    return public_key, secret_key


def sign_message(message: bytes, secret_key: bytes) -> bytes:
    with oqs.Signature(ALGORITHM, secret_key=secret_key) as signer:
        return signer.sign(message)


def verify_signature(
    message: bytes,
    signature: bytes,
    public_key: bytes,
) -> bool:
    try:
        with oqs.Signature(ALGORITHM) as verifier:
            return verifier.verify(message, signature, public_key)
    except Exception:
        logger.exception("ML-DSA-65 signature verification error")
        return False