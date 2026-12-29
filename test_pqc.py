import oqs

# ML-KEM: dono taraf ek hi khufia chabi banti hai
with oqs.KeyEncapsulation("ML-KEM-768") as service:
    public_key = service.generate_keypair()
    with oqs.KeyEncapsulation("ML-KEM-768") as device:
        ciphertext, device_secret = device.encap_secret(public_key)
    service_secret = service.decap_secret(ciphertext)
print("ML-KEM match:", device_secret == service_secret)

# ML-DSA: device dastakhat karta hai, service check karti hai
message = b"hello quanta guard"
with oqs.Signature("ML-DSA-65") as signer:
    signer_public = signer.generate_keypair()
    signature = signer.sign(message)

with oqs.Signature("ML-DSA-65") as verifier:
    print("Asli message:", verifier.verify(message, signature, signer_public))
    print("Badla hua message:", verifier.verify(b"hacked", signature, signer_public))