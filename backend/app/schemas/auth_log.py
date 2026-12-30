from datetime import datetime

from pydantic import BaseModel, ConfigDict


class AuthLogResponse(BaseModel):
    id: int
    device_id: str | None
    event_type: str
    status: str
    reason: str | None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)
