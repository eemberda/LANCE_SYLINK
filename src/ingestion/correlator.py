from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Iterable, List, Optional, Sequence

from data.schema.alert_schema import UnifiedAlert


@dataclass
class AlertSession:
    """A correlated time window of alerts for a host pair."""

    session_id: str
    host_pair: frozenset[str]
    start: datetime
    end: datetime
    alerts: List[UnifiedAlert] = field(default_factory=list)

    @property
    def sensors(self) -> List[str]:
        return sorted({a.sensor for a in self.alerts})

    @property
    def max_severity(self) -> int:
        return max((a.severity for a in self.alerts), default=0)

    def to_dict(self) -> dict:
        return {
            "session_id": self.session_id,
            "host_pair": sorted(self.host_pair),
            "start": self.start.isoformat().replace("+00:00", "Z"),
            "end": self.end.isoformat().replace("+00:00", "Z"),
            "sensors": self.sensors,
            "alert_count": len(self.alerts),
            "alerts": [a.model_dump(mode="json") for a in self.alerts],
        }


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _host_pair_key(alert: UnifiedAlert) -> frozenset[str]:
    """Bidirectional host-pair key so inbound and outbound flows stay together."""
    return frozenset({alert.src_ip, alert.dst_ip})


def correlate_alerts(
    alerts: Sequence[UnifiedAlert],
    window_minutes: int = 30,
    slide_minutes: Optional[int] = None,
    min_events_per_window: int = 2,
    require_multi_sensor_when_available: bool = True,
) -> list[AlertSession]:
    """Group alerts into overlapping time-aligned sessions per bidirectional host pair.

    Args:
        alerts: Unified alerts from any sensors.
        window_minutes: Window size in minutes.
        slide_minutes: Slide step in minutes. Defaults to window_minutes (tumbling) if None.
            For the LANCE pipeline use 10-minute slides as configured.
        min_events_per_window: Minimum alerts required to emit a window.
        require_multi_sensor_when_available: If the input contains >1 sensor type overall,
            drop windows that contain only a single sensor.
    """
    if not alerts:
        return []

    if slide_minutes is None:
        slide_minutes = window_minutes
    if window_minutes <= 0 or slide_minutes <= 0:
        raise ValueError("window_minutes and slide_minutes must be positive")
    if min_events_per_window < 1:
        raise ValueError("min_events_per_window must be >= 1")

    # Normalize and sort strictly ascending by timestamp (stable for ties).
    normalized: List[UnifiedAlert] = []
    for a in alerts:
        # Ensure UTC timestamps; UnifiedAlert already validates but be defensive.
        if a.timestamp.tzinfo is None:
            a = a.model_copy(update={"timestamp": a.timestamp.replace(tzinfo=timezone.utc)})
        else:
            a = a.model_copy(update={"timestamp": a.timestamp.astimezone(timezone.utc)})
        normalized.append(a)
    normalized.sort(key=lambda a: (a.timestamp, a.sensor, a.src_ip, a.dst_ip, a.signature))

    overall_sensors = {a.sensor for a in normalized}
    multi_sensor_available = len(overall_sensors) > 1

    # Group by bidirectional host pair.
    groups: dict[frozenset[str], List[UnifiedAlert]] = {}
    for alert in normalized:
        key = _host_pair_key(alert)
        groups.setdefault(key, []).append(alert)

    sessions: list[AlertSession] = []
    window_delta = timedelta(minutes=window_minutes)
    slide_delta = timedelta(minutes=slide_minutes)

    for host_pair, pair_alerts in groups.items():
        if not pair_alerts:
            continue
        pair_alerts.sort(key=lambda a: a.timestamp)
        window_start = pair_alerts[0].timestamp
        last_ts = pair_alerts[-1].timestamp

        # Slide windows over the pair's timeline.
        seen_signatures: set[tuple] = set()
        while window_start <= last_ts:
            window_end = window_start + window_delta
            window_alerts = [a for a in pair_alerts if window_start <= a.timestamp <= window_end]

            if len(window_alerts) >= min_events_per_window:
                window_sensors = {a.sensor for a in window_alerts}
                if not (require_multi_sensor_when_available and multi_sensor_available and len(window_sensors) < 2):
                    # Deduplicate identical windows (can happen with sparse events / slide).
                    sig = tuple((a.timestamp.isoformat(), a.sensor, a.src_ip, a.dst_ip, a.signature) for a in window_alerts)
                    if sig not in seen_signatures:
                        seen_signatures.add(sig)
                        pair_label = "-".join(sorted(host_pair)).replace(":", "_").replace(".", "_")
                        start_label = window_start.strftime("%Y%m%dT%H%M%SZ")
                        session_id = f"sess_{pair_label}_{start_label}_{len(sessions)+1:04d}"
                        sessions.append(
                            AlertSession(
                                session_id=session_id,
                                host_pair=host_pair,
                                start=window_start,
                                end=window_end,
                                alerts=window_alerts,
                            )
                        )

            window_start = window_start + slide_delta

    # Sort sessions deterministically for downstream prompt generation.
    sessions.sort(key=lambda s: (s.start, sorted(s.host_pair), s.session_id))
    return sessions
