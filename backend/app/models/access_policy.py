
from sqlalchemy import String, Boolean, Text, JSON
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


class AccessPolicy(Base):
    __tablename__ = "access_policies"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)

    role: Mapped[str] = mapped_column(
        String(50), unique=True, nullable=False
    )

    description: Mapped[str] = mapped_column(Text, nullable=True)

    allowed_networks: Mapped[list] = mapped_column(
        JSON, default=list, nullable=False
    )

    allowed_ports: Mapped[list] = mapped_column(
        JSON, default=list, nullable=False
    )

    is_active: Mapped[bool] = mapped_column(
        Boolean, default=True, nullable=False
    )
