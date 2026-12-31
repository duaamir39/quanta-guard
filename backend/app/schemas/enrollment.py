from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.schemas.validators import validate_mldsa65_public_key, validate_non_blank


class EnrollmentPreRegisterRequest(BaseModel):
    device_id: str = Field(min_length=1, max_length=100)
    expires_in_seconds: int = Field(default=600, ge=60, le=86400)

    @field_validator("device_id")
    @classmethod
    def check_device_id(cls, value: str) -> str:
        return validate_non_blank(value, "device_id", 100)


class EnrollmentPreRegisterResponse(BaseModel):
    device_id: str
    enrollment_code: str
    expires_at: datetime


class EnrollmentCreate(BaseModel):
    device_id: str = Field(min_length=1, max_length=100)
    device_name: str = Field(min_length=1, max_length=150)
    public_key: str = Field(min_length=1, max_length=4096)
    enrollment_code: str = Field(min_length=1, max_length=128)

    @field_validator("device_id")
    @classmethod
    def check_device_id(cls, value: str) -> str:
        return validate_non_blank(value, "device_id", 100)

    @field_validator("device_name")
    @classmethod
    def check_device_name(cls, value: str) -> str:
        return validate_non_blank(value, "device_name", 150)

    @field_validator("public_key")
    @classmethod
    def check_public_key(cls, value: str) -> str:
        return validate_mldsa65_public_key(value)

    @field_validator("enrollment_code")
    @classmethod
    def check_enrollment_code(cls, value: str) -> str:
        return validate_non_blank(value, "enrollment_code", 128)


class EnrollmentApproveRequest(BaseModel):
    role: str = Field(min_length=1, max_length=50)

    @field_validator("role")
    @classmethod
    def check_role(cls, value: str) -> str:
        return validate_non_blank(value, "role", 50)


class EnrollmentRejectRequest(BaseModel):
    reason: str | None = Field(default=None, max_length=500)

    @field_validator("reason")
    @classmethod
    def check_reason(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        return stripped or None


class EnrollmentResponse(BaseModel):
    id: int
    device_id: str
    device_name: str
    status: str
    rejection_reason: str | None = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)
