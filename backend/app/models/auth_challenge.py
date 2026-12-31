from sqlalchemy import BigInteger, DateTime, ForeignKey, LargeBinary, String
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.sql import func

from app.core.database import Base


class AuthChallenge(Base):
    __tablename__ = "auth_challenges"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)

    challenge_id: Mapped[str] = mapped_column(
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

    nonce: Mapped[str] = mapped_column(
        String(128),
        unique=True,
        nullable=False,
    )

    kem_public_key: Mapped[bytes] = mapped_column(
        LargeBinary,
        nullable=False,
    )

    kem_secret_key_enc: Mapped[bytes | None] = mapped_column(
        LargeBinary,
        nullable=True,
    )

    expires_at_unix: Mapped[int] = mapped_column(
        BigInteger,
        nullable=False,
    )

    expires_at: Mapped[DateTime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )

    used_at: Mapped[DateTime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    created_at: Mapped[DateTime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
    )
