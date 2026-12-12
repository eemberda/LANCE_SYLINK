from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator


class UnifiedAlert(BaseModel):
    """Normalized alert schema shared by all sensor parsers and correlator."""

    model_config = ConfigDict(extra="forbid")

    timestamp: datetime
    sensor: Literal["FIREWALL", "IDS", "NDR"]
    src_ip: str
    src_port: Optional[int] = Field(default=None, ge=0, le=65535)
    dst_ip: str
    dst_port: Optional[int] = Field(default=None, ge=0, le=65535)
    protocol: Optional[str] = None
    signature: str = Field(min_length=1)
    severity: int = Field(ge=1, le=10)
    raw_id: Optional[str] = None

    @field_validator("timestamp")
    @classmethod
    def ensure_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            # Assume UTC for naive timestamps to keep pipeline deterministic.
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)

    @field_validator("src_ip", "dst_ip")
    @classmethod
    def strip_ip(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("IP address must not be empty")
        return value

    @field_validator("protocol")
    @classmethod
    def normalize_protocol(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        value = value.strip().upper()
        return value or None

    @field_validator("signature")
    @classmethod
    def normalize_signature(cls, value: str) -> str:
        value = " ".join(value.split())
        if not value:
            raise ValueError("signature must not be empty")
        return value
