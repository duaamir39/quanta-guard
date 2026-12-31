from sqlalchemy import DateTime, ForeignKey, Index, String, text
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.sql import func

from app.core.database import Base


class AuthSession(Base):
    __tablename__ = "auth_sessions"

    __table_args__ = (
        Index(
            "uq_auth_sessions_active_mac",
            "mac_address",
            unique=True,
            postgresql_where=text("revoked_at IS NULL"),
        ),
        Index(
            "uq_auth_sessions_active_ip",
            "ip_address",
            unique=True,
            postgresql_where=text("revoked_at IS NULL"),
        ),
    )

    id: Mapped[int] = mapped_column(primary_key=True, index=True)

    session_id: Mapped[str] = mapped_column(
        String(36),
        unique=True,
        index=True,
        nullable=False,
    )

    device_id: Mapped[str] = mapped_column(
        String(100),
        ForeignKey("devices.device_id"),
        index=True,
        nullable=False,
    )

    mac_address: Mapped[str] = mapped_column(
        String(17),
        index=True,
        nullable=False,
    )

    ip_address: Mapped[str] = mapped_column(
        String(45),
        index=True,
        nullable=False,
    )

    challenge_id: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("auth_challenges.challenge_id", ondelete="SET NULL"),
        unique=True,
        nullable=True,
    )

    token_hash: Mapped[str] = mapped_column(
        String(64),
        unique=True,
        nullable=False,
    )

    issued_at: Mapped[DateTime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )

    expires_at: Mapped[DateTime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )

    revoked_at: Mapped[DateTime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
