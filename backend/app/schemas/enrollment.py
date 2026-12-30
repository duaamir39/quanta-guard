from datetime import datetime

from pydantic import BaseModel, ConfigDict


class EnrollmentCreate(BaseModel):
    device_id: str
    device_name: str
    public_key: str


class EnrollmentResponse(BaseModel):
    id: int
    device_id: str
    device_name: str
    status: str
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)
