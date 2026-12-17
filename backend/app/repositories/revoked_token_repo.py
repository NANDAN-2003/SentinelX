"""JWT revocation blocklist repository."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.models.revoked_token import RevokedToken


class RevokedTokenRepository:
    """Manages persisted JWT jti blocklist entries."""

    def __init__(self, db: Session) -> None:
        self.db = db

    def is_revoked(self, jti: str) -> bool:
        stmt = select(RevokedToken.id).where(RevokedToken.jti == jti)
        return self.db.scalar(stmt) is not None

    def revoke(self, jti: str, username: str, expires_at: datetime) -> RevokedToken:
        now = datetime.now(timezone.utc)
        # Opportunistically prune expired blocklist rows to keep SQLite compact
        self.db.execute(delete(RevokedToken).where(RevokedToken.expires_at < now))

        existing = self.db.scalar(select(RevokedToken).where(RevokedToken.jti == jti))
        if existing is not None:
            self.db.commit()
            return existing

        entry = RevokedToken(
            jti=jti,
            username=username,
            expires_at=expires_at,
            revoked_at=now,
        )
        self.db.add(entry)
        self.db.commit()
        self.db.refresh(entry)
        return entry
