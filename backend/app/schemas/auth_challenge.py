from datetime import datetime

from pydantic import BaseModel


class ChallengeResponse(BaseModel):
    device_id: str
    challenge_id: str
    nonce: str
    kem_public_key: str
    expires_at_unix: int
    expires_at: datetime
    service_signature: str


class ServiceIdentityResponse(BaseModel):
    algorithm: str
    public_key: str
    fingerprint_sha256: str
