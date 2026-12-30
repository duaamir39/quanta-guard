
from pydantic import BaseModel, Field


class AuthorizationRequest(BaseModel):
    device_id: str = Field(min_length=1, max_length=100)
    network: str = Field(min_length=1, max_length=100)
    port: int = Field(ge=1, le=65535)


class AuthorizationResponse(BaseModel):
    authorized: bool
    reason: str
    role: str | None = None
