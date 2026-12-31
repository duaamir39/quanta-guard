from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.schemas.validators import validate_mldsa65_public_key, validate_non_blank


class DeviceBase(BaseModel):
    device_id: str = Field(min_length=1, max_length=100)
    device_name: str = Field(min_length=1, max_length=150)

    @field_validator("device_id")
    @classmethod
    def check_device_id(cls, value: str) -> str:
        return validate_non_blank(value, "device_id", 100)

    @field_validator("device_name")
    @classmethod
    def check_device_name(cls, value: str) -> str:
        return validate_non_blank(value, "device_name", 150)


class DeviceCreate(DeviceBase):
    public_key: str = Field(min_length=1, max_length=4096)

    @field_validator("public_key")
    @classmethod
    def check_public_key(cls, value: str) -> str:
        return validate_mldsa65_public_key(value)


class DeviceRoleUpdate(BaseModel):
    role: str = Field(min_length=1, max_length=50)

    @field_validator("role")
    @classmethod
    def check_role(cls, value: str) -> str:
        return validate_non_blank(value, "role", 50)


class DeviceReEnrollRequest(BaseModel):
    public_key: str = Field(min_length=1, max_length=4096)
    role: str | None = Field(default=None, min_length=1, max_length=50)

    @field_validator("public_key")
    @classmethod
    def check_public_key(cls, value: str) -> str:
        return validate_mldsa65_public_key(value)

    @field_validator("role")
    @classmethod
    def check_role(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return validate_non_blank(value, "role", 50)


class DeviceResponse(DeviceBase):
    id: int
    role: str
    is_approved: bool
    is_revoked: bool
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)
