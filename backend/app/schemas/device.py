from datetime import datetime

from pydantic import BaseModel, ConfigDict


class DeviceBase(BaseModel):
    device_id: str
    device_name: str


class DeviceCreate(DeviceBase):
    public_key: str


class DeviceResponse(DeviceBase):
    id: int
    is_approved: bool
    is_revoked: bool
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)
