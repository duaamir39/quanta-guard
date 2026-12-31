from app.services.key_exchange import (
    decapsulate,
    encapsulate,
    generate_keypair,
)


def test_ml_kem_keypair_generation():
    public_key, secret_key = generate_keypair()

    assert isinstance(public_key, bytes)
    assert isinstance(secret_key, bytes)
    assert len(public_key) > 0
    assert len(secret_key) > 0
    assert public_key != secret_key


def test_ml_kem_encapsulate_decapsulate_round_trip():
    public_key, secret_key = generate_keypair()

    ciphertext, sender_secret = encapsulate(public_key)
    receiver_secret = decapsulate(ciphertext, secret_key)

    assert isinstance(ciphertext, bytes)
    assert len(ciphertext) > 0
    assert len(sender_secret) > 0
    assert receiver_secret == sender_secret


def test_ml_kem_wrong_secret_key_produces_different_secret():
    public_key, _ = generate_keypair()
    _, other_secret_key = generate_keypair()

    ciphertext, sender_secret = encapsulate(public_key)
    wrong_secret = decapsulate(ciphertext, other_secret_key)

    # ML-KEM uses implicit rejection: decapsulation with the wrong secret key
    # returns a pseudorandom value that does not match the sender's secret.
    assert wrong_secret != sender_secret
