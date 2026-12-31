from pydantic import BaseModel, Field, field_validator

from app.services.protocol import normalize_ip, normalize_mac


class AuthorizationRequest(BaseModel):
    mac_address: str = Field(min_length=17, max_length=17)
    ip_address: str = Field(min_length=2, max_length=45)
    network: str = Field(min_length=1, max_length=100)
    port: int = Field(ge=1, le=65535)

    @field_validator("mac_address")
    @classmethod
    def check_mac(cls, value: str) -> str:
        return normalize_mac(value)

    @field_validator("ip_address")
    @classmethod
    def check_ip(cls, value: str) -> str:
        return normalize_ip(value)


class AuthorizationResponse(BaseModel):
    authorized: bool
    reason: str
    role: str | None = None
    device_id: str | None = None
