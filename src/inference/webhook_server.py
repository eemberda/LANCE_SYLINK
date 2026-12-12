from __future__ import annotations

import os
import uuid
from collections import deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional

import yaml
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from data.schema.alert_schema import UnifiedAlert
from src.dataset.prompt_builder import SYSTEM_PROMPT, format_session_prompt
from src.ingestion.correlator import AlertSession, correlate_alerts
from src.ingestion.mappers import MAPPER_REGISTRY, map_log
from src.ingestion.parsers import parse_firewall_log, parse_ids_log, parse_ndr_log
from src.inference.engine import LANCEEngine, MockLANCEEngine

APP_TITLE = "LANCE SYLink 8B SOC Webhook"
CONFIG_PATH = Path(os.environ.get("LANCE_CONFIG", "config/config.yaml"))


def load_config(path: Path = CONFIG_PATH) -> Dict[str, Any]:
    if not path.exists():
        return {}
    with path.open("r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _detect_and_parse(record: Dict[str, Any]) -> UnifiedAlert:
    """Best-effort detection of sensor type or source-specific mapper for a raw alert record."""
    # Explicit source mapper hint (e.g. juniper_srx340, nginx, modsecurity, ufw, fail2ban, laravel, django, iis)
    source_hint = str(record.get("source") or record.get("log_source") or record.get("source_type") or "").strip().lower()
    if source_hint in MAPPER_REGISTRY:
        return map_log(source_hint, record)

    # Explicit sensor hint
    sensor_hint = str(record.get("sensor") or "").upper()
    if sensor_hint == "FIREWALL":
        return parse_firewall_log(record)
    if sensor_hint == "IDS":
        return parse_ids_log(record)
    if sensor_hint == "NDR":
        return parse_ndr_log(record)

    # Heuristics
    if isinstance(record.get("rule"), dict) or isinstance(record.get("alert"), dict) or "suricata" in str(record.get("event_type", "")).lower():
        return parse_ids_log(record)
    if "id.orig_h" in record or "id.resp_h" in record or "bytes_out" in record or "ja3" in record or "beacon" in str(record.get("signature", "")).lower():
        return parse_ndr_log(record)
    if "action" in record or "dport" in record or "sport" in record or "firewall" in str(record.get("source", "")).lower():
        return parse_firewall_log(record)

    # Fallback: try parsers in order
    errors = []
    for parser in (parse_ids_log, parse_firewall_log, parse_ndr_log):
        try:
            return parser(record)
        except Exception as e:  # noqa: BLE001
            errors.append(str(e))
    raise ValueError(f"Unable to parse alert record; errors: {errors}")


class IngestRequest(BaseModel):
    alert: Dict[str, Any]


class IngestResponse(BaseModel):
    status: str
    buffered_alerts: int
    triggered_correlation: bool
    sessions_analyzed: int = 0
    analyses: List[Dict[str, Any]] = Field(default_factory=list)


class AnalyzeRequest(BaseModel):
    alerts: List[Dict[str, Any]]
    window_minutes: Optional[int] = None
    slide_minutes: Optional[int] = None
    min_events_per_window: Optional[int] = None


class AnalyzeResponse(BaseModel):
    session_id: str
    backbone_model: str
    window_utc: List[str]
    sensors_correlated: List[str]
    retrospective_kill_chain: List[Dict[str, Any]]
    predicted_next_techniques: List[Dict[str, Any]]


class RollingAlertBuffer:
    """In-memory rolling buffer retaining the last N minutes of telemetry."""

    def __init__(self, retention_minutes: int = 60) -> None:
        self.retention = timedelta(minutes=retention_minutes)
        self._items: Deque[UnifiedAlert] = deque()

    def add(self, alert: UnifiedAlert) -> None:
        self._evict()
        self._items.append(alert)
        self._evict()

    def _evict(self) -> None:
        cutoff = _now_utc() - self.retention
        while self._items and self._items[0].timestamp < cutoff:
            self._items.popleft()

    def snapshot(self) -> List[UnifiedAlert]:
        self._evict()
        return list(self._items)

    def __len__(self) -> int:
        self._evict()
        return len(self._items)


def _build_engine(config: Dict[str, Any]) -> LANCEEngine:
    # Allow an explicit mock mode for local testing / dry runs.
    if os.environ.get("LANCE_MOCK", "").lower() in {"1", "true", "yes"}:
        return MockLANCEEngine(config_path=str(CONFIG_PATH))
    inf = config.get("inference", {})
    if inf.get("backend", "ollama") == "mock":
        return MockLANCEEngine(config_path=str(CONFIG_PATH))
    return LANCEEngine(config_path=str(CONFIG_PATH))


def _session_analysis(session: AlertSession, engine: LANCEEngine, model_label: str) -> Dict[str, Any]:
    prompt = format_session_prompt(session)
    result = engine.analyze_prompt(prompt, system=SYSTEM_PROMPT)

    # Build retrospective kill chain in the spec's response shape.
    retrospective = []
    for item in result.observed_lifecycle:
        retrospective.append({
            "timestamp": item.timestamp or "",
            "sensor": item.sensor or "",
            "technique_id": item.technique_id,
            "technique_name": item.technique_name,
        })
    # If model didn't return observed lifecycle, provide a minimal fallback from raw alerts.
    if not retrospective:
        for a in session.alerts:
            retrospective.append({
                "timestamp": a.timestamp.astimezone(timezone.utc).strftime("%H:%M:%S"),
                "sensor": a.sensor,
                "technique_id": "T0000",
                "technique_name": "Unmapped",
                "signature": a.signature,
            })

    predicted = []
    for p in result.predicted_next_techniques:
        entry = {
            "rank": p.rank,
            "technique_id": p.technique_id,
            "technique_name": p.technique_name,
            "confidence": p.confidence,
        }
        if p.justification:
            entry["justification"] = p.justification
        if p.mitigation_action:
            entry["mitigation_action"] = p.mitigation_action
        predicted.append(entry)

    return {
        "session_id": session.session_id or f"sess_{uuid.uuid4().hex[:12]}",
        "backbone_model": model_label,
        "window_utc": [
            session.start.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            session.end.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        ],
        "sensors_correlated": session.sensors,
        "retrospective_kill_chain": retrospective,
        "predicted_next_techniques": predicted,
    }


def create_app(config_path: Path = CONFIG_PATH) -> FastAPI:
    config = load_config(config_path)
    corr = config.get("correlation", {})
    window_minutes = int(corr.get("window_minutes", 30))
    slide_minutes = int(corr.get("slide_minutes", 10))
    min_events = int(corr.get("min_events_per_window", 2))

    app = FastAPI(title=APP_TITLE)
    app.state.config = config
    app.state.buffer = RollingAlertBuffer(retention_minutes=60)
    app.state.engine = _build_engine(config)
    model_label = "SYLink-8B-LANCE"

    @app.get("/health")
    def health() -> Dict[str, Any]:
        return {"status": "ok", "backend": getattr(app.state.engine, "backend", "unknown"), "buffered_alerts": len(app.state.buffer)}

    @app.post("/ingest", response_model=IngestResponse)
    def ingest(req: IngestRequest) -> IngestResponse:
        try:
            alert = _detect_and_parse(req.alert)
        except Exception as e:  # noqa: BLE001
            raise HTTPException(status_code=400, detail=f"Invalid alert: {e}") from e

        app.state.buffer.add(alert)
        triggered = alert.severity >= 7
        analyses: List[Dict[str, Any]] = []
        sessions_analyzed = 0

        if triggered:
            alerts = app.state.buffer.snapshot()
            sessions = correlate_alerts(
                alerts,
                window_minutes=window_minutes,
                slide_minutes=slide_minutes,
                min_events_per_window=min_events,
            )
            # Analyze sessions that include this alert's host pair (most relevant first)
            alert_pair = frozenset({alert.src_ip, alert.dst_ip})
            relevant = [s for s in sessions if s.host_pair == alert_pair] or sessions
            for session in relevant[-3:]:  # cap to avoid runaway inference
                try:
                    analyses.append(_session_analysis(session, app.state.engine, model_label))
                    sessions_analyzed += 1
                except Exception:
                    # Keep ingestion resilient; individual analysis failures shouldn't drop buffer state.
                    continue

        return IngestResponse(
            status="ok",
            buffered_alerts=len(app.state.buffer),
            triggered_correlation=triggered,
            sessions_analyzed=sessions_analyzed,
            analyses=analyses,
        )

    @app.post("/analyze")
    def analyze(req: AnalyzeRequest) -> Any:
        if not req.alerts:
            raise HTTPException(status_code=400, detail="alerts must not be empty")

        parsed: List[UnifiedAlert] = []
        for record in req.alerts:
            try:
                parsed.append(_detect_and_parse(record))
            except Exception as e:  # noqa: BLE001
                raise HTTPException(status_code=400, detail=f"Invalid alert record: {e}") from e

        sessions = correlate_alerts(
            parsed,
            window_minutes=req.window_minutes or window_minutes,
            slide_minutes=req.slide_minutes or slide_minutes,
            min_events_per_window=req.min_events_per_window if req.min_events_per_window is not None else min_events,
        )
        if not sessions:
            # Fall back to a single session spanning all parsed alerts so API still returns analysis.
            start = min(a.timestamp for a in parsed)
            end = max(a.timestamp for a in parsed)
            pair = frozenset({parsed[0].src_ip, parsed[0].dst_ip})
            sessions = [AlertSession(session_id=f"sess_{uuid.uuid4().hex[:10]}", host_pair=pair, start=start, end=end, alerts=sorted(parsed, key=lambda a: a.timestamp))]

        # Return analysis for the most recent / most severe session as primary, plus others.
        sessions.sort(key=lambda s: (s.max_severity, s.end), reverse=True)
        primary = sessions[0]
        result = _session_analysis(primary, app.state.engine, model_label)

        # If multiple sessions, include them (useful for SOC). But keep primary shape top-level.
        if len(sessions) > 1:
            result["additional_sessions"] = [
                _session_analysis(s, app.state.engine, model_label) for s in sessions[1:5]
            ]
        return result

    return app


app = create_app()


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("src.inference.webhook_server:app", host="0.0.0.0", port=8000, reload=False)
