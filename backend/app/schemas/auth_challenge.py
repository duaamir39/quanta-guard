from datetime import datetime
from pydantic import BaseModel


class ChallengeResponse(BaseModel):
    device_id: str
    nonce: str
    expires_at: datetime

    model_config = {"from_attributes": True}