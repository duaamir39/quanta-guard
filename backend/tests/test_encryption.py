import pytest
from cryptography.exceptions import InvalidTag

from app.services.encryption import (
    decrypt_message,
    derive_key,
    encrypt_message,
)


def test_derive_key_is_deterministic_and_32_bytes():
    shared_secret = b"shared-secret-material-for-test"
    salt = b"test-salt-value"

    key_1 = derive_key(shared_secret, salt)
    key_2 = derive_key(shared_secret, salt)

    assert isinstance(key_1, bytes)
    assert len(key_1) == 32
    assert key_1 == key_2


def test_derive_key_differs_with_different_salt():
    shared_secret = b"shared-secret-material-for-test"

    key_1 = derive_key(shared_secret, b"salt-one")
    key_2 = derive_key(shared_secret, b"salt-two")

    assert key_1 != key_2


def test_aes_gcm_encrypt_decrypt_round_trip():
    key = derive_key(b"shared-secret", b"salt")
    plaintext = b"Quanta Guard post-quantum payload"

    nonce, ciphertext = encrypt_message(key, plaintext)
    decrypted = decrypt_message(key, nonce, ciphertext)

    assert len(nonce) == 12
    assert ciphertext != plaintext
    assert decrypted == plaintext


def test_aes_gcm_decrypt_with_wrong_key_fails():
    key = derive_key(b"shared-secret-one", b"salt")
    wrong_key = derive_key(b"shared-secret-two", b"salt")
    plaintext = b"Quanta Guard post-quantum payload"

    nonce, ciphertext = encrypt_message(key, plaintext)

    with pytest.raises(InvalidTag):
        decrypt_message(wrong_key, nonce, ciphertext)


def test_aes_gcm_decrypt_with_tampered_ciphertext_fails():
    key = derive_key(b"shared-secret", b"salt")
    plaintext = b"Quanta Guard post-quantum payload"

    nonce, ciphertext = encrypt_message(key, plaintext)
    tampered = bytes([ciphertext[0] ^ 0xFF]) + ciphertext[1:]

    with pytest.raises(InvalidTag):
        decrypt_message(key, nonce, tampered)


def test_aes_gcm_decrypt_with_tampered_nonce_fails():
    key = derive_key(b"shared-secret", b"salt")
    plaintext = b"Quanta Guard post-quantum payload"

    nonce, ciphertext = encrypt_message(key, plaintext)
    tampered_nonce = bytes([nonce[0] ^ 0xFF]) + nonce[1:]

    with pytest.raises(InvalidTag):
        decrypt_message(key, tampered_nonce, ciphertext)
