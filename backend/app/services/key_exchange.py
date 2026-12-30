import oqs

ALGORITHM = "ML-KEM-768"


def generate_keypair():
    with oqs.KeyEncapsulation(ALGORITHM) as kem:
        public_key = kem.generate_keypair()
        secret_key = kem.export_secret_key()

    return public_key, secret_key


def encapsulate(public_key: bytes):
    with oqs.KeyEncapsulation(ALGORITHM) as kem:
        ciphertext, shared_secret = kem.encap_secret(public_key)

    return ciphertext, shared_secret


def decapsulate(ciphertext: bytes, secret_key: bytes):
    with oqs.KeyEncapsulation(
        ALGORITHM,
        secret_key=secret_key
    ) as kem:
        return kem.decap_secret(ciphertext)