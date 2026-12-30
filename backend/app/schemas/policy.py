from ipaddress import ip_network

from pydantic import BaseModel, ConfigDict, Field, field_validator


class PolicyCreate(BaseModel):
    role: str = Field(min_length=1, max_length=50)
    description: str | None = None
    allowed_networks: list[str] = Field(default_factory=list)
    allowed_ports: list[int] = Field(default_factory=list)
    is_active: bool = True

    @field_validator("allowed_networks")
    @classmethod
    def validate_networks(cls, networks):
        for network in networks:
            try:
                ip_network(network, strict=False)
            except ValueError:
                raise ValueError(f"Invalid network: {network}")
        return networks

    @field_validator("allowed_ports")
    @classmethod
    def validate_ports(cls, ports):
        if any(port < 1 or port > 65535 for port in ports):
            raise ValueError("Ports must be between 1 and 65535")
        return ports


class PolicyUpdate(BaseModel):
    description: str | None = None
    allowed_networks: list[str] | None = None
    allowed_ports: list[int] | None = None
    is_active: bool | None = None


class PolicyStatusUpdate(BaseModel):
    is_active: bool


class PolicyResponse(BaseModel):
    id: int
    role: str
    description: str | None
    allowed_networks: list[str]
    allowed_ports: list[int]
    is_active: bool

    model_config = ConfigDict(from_attributes=True)
