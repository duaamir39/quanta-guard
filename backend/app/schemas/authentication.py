from pydantic import BaseModel


class AuthenticationRequest(BaseModel):
    device_id: str
    nonce: str
    signature: str


class AuthenticationResponse(BaseModel):
    authenticated: bool
    message: str