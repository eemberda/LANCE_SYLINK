from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from data.schema.alert_schema import UnifiedAlert
from src.ingestion.parsers import _as_int, _clamp_severity, _first, _parse_timestamp


def _clean_signature(value: Any, default: str) -> str:
    text = str(value).strip() if value is not None else ""
    text = " ".join(text.split())
    return text or default


def _normalize_ip(value: Any, field: str) -> str:
    ip = str(value).strip() if value is not None else ""
    if not ip:
        raise ValueError(f"{field} is required")
    return ip


def _src_dst_from_record(record: Dict[str, Any]) -> tuple[str, str]:
    src = _first(
        record.get("src_ip"), record.get("src"), record.get("source_ip"), record.get("client_ip"), record.get("remote_addr"),
        (record.get("source") or {}).get("ip") if isinstance(record.get("source"), dict) else None,
        (record.get("client") or {}).get("ip") if isinstance(record.get("client"), dict) else None,
    )
    dst = _first(
        record.get("dst_ip"), record.get("dst"), record.get("destination_ip"), record.get("server_ip"), record.get("host_ip"),
        (record.get("destination") or {}).get("ip") if isinstance(record.get("destination"), dict) else None,
        (record.get("server") or {}).get("ip") if isinstance(record.get("server"), dict) else None,
    )
    if not src or not dst:
        raise ValueError("Record must include source and destination IPs (src_ip/dst_ip or common aliases)")
    return _normalize_ip(src, "src_ip"), _normalize_ip(dst, "dst_ip")


def _common_ports_proto(record: Dict[str, Any]) -> tuple[Optional[int], Optional[int], Optional[str]]:
    src_port = _as_int(_first(record.get("src_port"), record.get("sport"), record.get("spt"), record.get("source_port"),
                              (record.get("source") or {}).get("port") if isinstance(record.get("source"), dict) else None))
    dst_port = _as_int(_first(record.get("dst_port"), record.get("dport"), record.get("dpt"), record.get("destination_port"), record.get("service_port"),
                              (record.get("destination") or {}).get("port") if isinstance(record.get("destination"), dict) else None))
    proto = _first(record.get("protocol"), record.get("proto"), record.get("transport"))
    return src_port, dst_port, (str(proto).upper() if proto else None)


def _base_alert(record: Dict[str, Any], *, sensor: str, default_signature: str, default_severity: int) -> UnifiedAlert:
    ts = _first(record.get("timestamp"), record.get("time"), record.get("@timestamp"), record.get("event_time"), record.get("datetime"))
    if ts is None:
        raise ValueError("Record missing timestamp")
    src_ip, dst_ip = _src_dst_from_record(record)
    src_port, dst_port, protocol = _common_ports_proto(record)
    signature = _clean_signature(_first(record.get("signature"), record.get("message"), record.get("msg"), record.get("event")), default_signature)
    severity = _clamp_severity(_first(record.get("severity"), record.get("level"), record.get("priority")), default=default_severity)
    raw_id = _first(record.get("raw_id"), record.get("id"), record.get("uid"), record.get("event_id"))
    return UnifiedAlert(
        timestamp=_parse_timestamp(ts),
        sensor=sensor,  # type: ignore[arg-type]
        src_ip=src_ip,
        src_port=src_port,
        dst_ip=dst_ip,
        dst_port=dst_port,
        protocol=protocol,
        signature=signature,
        severity=severity,
        raw_id=str(raw_id) if raw_id is not None else None,
    )


def map_juniper_srx340_log(record: Dict[str, Any]) -> UnifiedAlert:
    """Map Juniper SRX340 syslog/structured event (RT_FLOW/apptrack/etc.) to UnifiedAlert.

    Expected common fields: timestamp, src_ip/src, dst_ip/dst, src_port/sport, dst_port/dport,
    protocol/proto, action, policy, reason, msg/message.
    """
    action = _first(record.get("action"), record.get("msg"), record.get("message"), record.get("event"), "Juniper SRX340 event")
    parts = [str(action).strip()]
    if record.get("policy"):
        parts.append(f"policy={record['policy']}")
    if record.get("reason"):
        parts.append(f"reason={record['reason']}")
    if record.get("zone_src") or record.get("zone_dst"):
        parts.append(f"zones={record.get('zone_src','?')}->{record.get('zone_dst','?')}")
    signature = _clean_signature(" ".join(parts), "Juniper SRX340 firewall event")

    sev = _clamp_severity(_first(record.get("severity"), record.get("level")), default=5)
    sig_l = signature.lower()
    if any(k in sig_l for k in ("deny", "denied", "block", "reject", "threat", "attack", "scan", "flood")):
        sev = max(sev, 6)

    base = _base_alert({**record, "signature": signature, "severity": sev}, sensor="FIREWALL", default_signature="Juniper SRX340 firewall event", default_severity=sev)
    return base


def map_ufw_log(record: Dict[str, Any] | str) -> UnifiedAlert:
    """Map UFW log (structured dict or raw UFW syslog line) to UnifiedAlert."""
    if isinstance(record, str):
        record = parse_ufw_line(record)

    action = _first(record.get("action"), record.get("msg"), record.get("message"), "UFW firewall event")
    signature = _clean_signature(action, "UFW firewall event")
    sev = _clamp_severity(_first(record.get("severity"), record.get("level")), default=5)
    sig_l = signature.lower()
    if "block" in sig_l or "deny" in sig_l:
        sev = max(sev, 5)
    if "limit" in sig_l:
        sev = max(sev, 6)
    return _base_alert({**record, "signature": signature, "severity": sev}, sensor="FIREWALL", default_signature="UFW firewall event", default_severity=sev)


_UFW_KV_RE = re.compile(r"\b([A-Z]{2,})=([^\s]+)")


def parse_ufw_line(line: str, *, timestamp: Optional[str] = None, host_ip: str = "0.0.0.0") -> Dict[str, Any]:
    """Parse a raw UFW kernel/syslog line into a mapping dict for map_ufw_log.

    If timestamp is not embedded/known, pass `timestamp`; otherwise current UTC is used.
    """
    raw = line.strip()
    kv = {k: v for k, v in _UFW_KV_RE.findall(raw)}
    action = "UFW BLOCK" if "UFW BLOCK" in raw.upper() else ("UFW ALLOW" if "UFW ALLOW" in raw.upper() else "UFW event")
    ts = timestamp or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    return {
        "timestamp": ts,
        "src_ip": kv.get("SRC"),
        "dst_ip": kv.get("DST", host_ip),
        "src_port": _as_int(kv.get("SPT")),
        "dst_port": _as_int(kv.get("DPT")),
        "protocol": kv.get("PROTO"),
        "action": f"{action} inbound connection" + (f" to port {kv.get('DPT')}" if kv.get("DPT") else ""),
        "signature": f"{action} SRC={kv.get('SRC','?')} DST={kv.get('DST',host_ip)} DPT={kv.get('DPT','?')} PROTO={kv.get('PROTO','?')}",
        "severity": 6 if "BLOCK" in action.upper() else 3,
        "raw_id": None,
        "raw": raw,
    }


def map_fail2ban_log(record: Dict[str, Any]) -> UnifiedAlert:
    """Map Fail2ban ban/unban/found event to UnifiedAlert."""
    jail = _first(record.get("jail"), record.get("filter"), "unknown-jail")
    action = _first(record.get("action"), record.get("event"), record.get("message"), record.get("msg"), "Fail2ban event")
    ip = _first(record.get("src_ip"), record.get("ip"), record.get("client_ip"), record.get("remote"))
    # Fail2ban events are about the offending client; destination is the protected host/service.
    dst = _first(record.get("dst_ip"), record.get("server_ip"), record.get("host_ip"), "127.0.0.1")
    service = _first(record.get("service"), record.get("jail"), "service")
    signature = _clean_signature(f"Fail2ban {action} ip={ip} jail={jail} service={service}", "Fail2ban event")

    sev = _clamp_severity(_first(record.get("severity"), record.get("level")), default=6)
    action_l = str(action).lower()
    if "ban" in action_l:
        sev = max(sev, 7)
    elif "unban" in action_l:
        sev = min(sev, 4)
    elif "found" in action_l:
        sev = max(sev, 5)

    norm = {
        **record,
        "timestamp": _first(record.get("timestamp"), record.get("time"), record.get("@timestamp")),
        "src_ip": ip,
        "dst_ip": dst,
        "dst_port": _first(record.get("dst_port"), record.get("port"), record.get("dport")),
        "protocol": _first(record.get("protocol"), "TCP"),
        "signature": signature,
        "severity": sev,
    }
    return _base_alert(norm, sensor="IDS", default_signature="Fail2ban event", default_severity=sev)


def map_modsecurity_log(record: Dict[str, Any]) -> UnifiedAlert:
    """Map ModSecurity (WAF) audit/event record to UnifiedAlert (IDS)."""
    rule_id = _first(record.get("rule_id"), record.get("id"), (record.get("rule") or {}).get("id") if isinstance(record.get("rule"), dict) else None)
    msg = _first(record.get("message"), record.get("msg"), record.get("signature"),
                 (record.get("rule") or {}).get("message") if isinstance(record.get("rule"), dict) else None,
                 "ModSecurity rule triggered")
    uri = _first(record.get("uri"), record.get("url"), record.get("path"), record.get("request_uri"))
    method = _first(record.get("method"), record.get("request_method"))
    parts = ["ModSecurity"]
    if rule_id:
        parts.append(str(rule_id))
    parts.append(str(msg))
    if method or uri:
        parts.append(f"({method or 'REQ'} {uri or '-'})")
    signature = _clean_signature(" ".join(parts), "ModSecurity WAF alert")

    # ModSecurity severity is often 0-7 (0 critical) or 1-10 depending on source.
    raw_sev = _first(record.get("severity"), record.get("rule_severity"), (record.get("rule") or {}).get("severity") if isinstance(record.get("rule"), dict) else None)
    sev = _clamp_severity(raw_sev, default=7)
    try:
        if raw_sev is not None and 0 <= int(raw_sev) <= 7:
            # Map 0..7 (critical..debug-ish) to 10..3
            sev = max(1, min(10, 10 - int(raw_sev)))
    except (TypeError, ValueError):
        pass

    norm = {**record, "signature": signature, "severity": sev, "dst_port": _first(record.get("dst_port"), record.get("port"), 443)}
    return _base_alert(norm, sensor="IDS", default_signature="ModSecurity WAF alert", default_severity=sev)


def map_nginx_log(record: Dict[str, Any]) -> UnifiedAlert:
    """Map a pre-filtered Nginx security event to UnifiedAlert.

    Do not feed raw access logs directly; pass suspicious/auth-failure/exploit events.
    """
    method = _first(record.get("method"), record.get("request_method"), "-")
    uri = _first(record.get("uri"), record.get("path"), record.get("request_uri"), record.get("request"), "-")
    status = _first(record.get("status"), record.get("status_code"), record.get("response_code"))
    msg = _first(record.get("signature"), record.get("message"), record.get("msg"), "Nginx suspicious request")
    signature = _clean_signature(f"Nginx {msg} ({method} {uri}" + (f" status={status}" if status else "") + ")", "Nginx security event")
    sev = _clamp_severity(_first(record.get("severity"), record.get("level")), default=6)
    try:
        if status is not None and int(status) in (401, 403):
            sev = max(sev, 6)
    except (TypeError, ValueError):
        pass
    norm = {**record, "signature": signature, "severity": sev, "dst_port": _first(record.get("dst_port"), record.get("server_port"), record.get("port"), 443)}
    return _base_alert(norm, sensor="IDS", default_signature="Nginx security event", default_severity=sev)


def map_iis_log(record: Dict[str, Any]) -> UnifiedAlert:
    """Map a pre-filtered IIS (W3C) security event to UnifiedAlert."""
    method = _first(record.get("cs-method"), record.get("method"), "-")
    uri = _first(record.get("cs-uri-stem"), record.get("uri"), record.get("path"), "-")
    status = _first(record.get("sc-status"), record.get("status"), record.get("status_code"))
    msg = _first(record.get("signature"), record.get("message"), record.get("msg"), "IIS suspicious request")
    signature = _clean_signature(f"IIS {msg} ({method} {uri}" + (f" status={status}" if status else "") + ")", "IIS security event")
    sev = _clamp_severity(_first(record.get("severity"), record.get("level")), default=6)
    norm = {
        **record,
        "src_ip": _first(record.get("src_ip"), record.get("c-ip"), record.get("client_ip")),
        "dst_ip": _first(record.get("dst_ip"), record.get("s-ip"), record.get("server_ip"), record.get("host_ip")),
        "dst_port": _first(record.get("dst_port"), record.get("s-port"), record.get("port"), 443),
        "signature": signature,
        "severity": sev,
    }
    return _base_alert(norm, sensor="IDS", default_signature="IIS security event", default_severity=sev)


def map_laravel_log(record: Dict[str, Any]) -> UnifiedAlert:
    """Map a Laravel (Monolog/app) security event to UnifiedAlert."""
    channel = _first(record.get("channel"), record.get("env"), "laravel")
    level = _first(record.get("level_name"), record.get("level"), record.get("severity_name"))
    ctx = record.get("context") if isinstance(record.get("context"), dict) else {}
    msg = _first(record.get("message"), record.get("msg"), record.get("signature"), "Laravel security event")
    route = _first(record.get("url"), record.get("path"), ctx.get("url"), ctx.get("path"))
    user = _first(record.get("user"), ctx.get("user_id"), ctx.get("email"))
    parts = [f"Laravel[{channel}] {msg}"]
    if route:
        parts.append(f"route={route}")
    if user:
        parts.append(f"user={user}")
    signature = _clean_signature(" ".join(parts), "Laravel security event")

    # Map common Laravel log levels to severity
    sev_default = 6
    if isinstance(level, str):
        lvl = level.lower()
        if lvl in ("emergency", "alert", "critical"):
            sev_default = 9
        elif lvl == "error":
            sev_default = 7
        elif lvl == "warning":
            sev_default = 6
        elif lvl in ("notice", "info"):
            sev_default = 4
    sev = _clamp_severity(_first(record.get("severity"), level), default=sev_default)

    norm = {
        **record,
        "src_ip": _first(record.get("src_ip"), record.get("ip"), ctx.get("ip"), ctx.get("remote_ip")),
        "dst_ip": _first(record.get("dst_ip"), record.get("server_ip"), record.get("host_ip"), "127.0.0.1"),
        "dst_port": _first(record.get("dst_port"), record.get("port"), 443),
        "signature": signature,
        "severity": sev,
    }
    return _base_alert(norm, sensor="IDS", default_signature="Laravel security event", default_severity=sev)


def map_django_log(record: Dict[str, Any]) -> UnifiedAlert:
    """Map a Django/Python security event to UnifiedAlert."""
    logger = _first(record.get("logger"), record.get("name"), "django")
    level = _first(record.get("levelname"), record.get("level"), record.get("severity"))
    msg = _first(record.get("message"), record.get("msg"), record.get("signature"), "Django security event")
    path = _first(record.get("path"), record.get("request_path"), record.get("url"))
    method = _first(record.get("method"), record.get("request_method"))
    user = _first(record.get("user"), record.get("username"))
    status = _first(record.get("status_code"), record.get("status"))
    parts = [f"Django[{logger}] {msg}"]
    if method or path:
        parts.append(f"({method or 'REQ'} {path or '-'})")
    if status:
        parts.append(f"status={status}")
    if user:
        parts.append(f"user={user}")
    signature = _clean_signature(" ".join(parts), "Django security event")

    sev_default = 6
    if isinstance(level, str):
        lvl = level.upper()
        if lvl in ("CRITICAL", "FATAL"):
            sev_default = 9
        elif lvl == "ERROR":
            sev_default = 7
        elif lvl == "WARNING":
            sev_default = 6
        elif lvl in ("INFO", "DEBUG"):
            sev_default = 4
    sev = _clamp_severity(level if isinstance(level, int) else None, default=sev_default)

    norm = {
        **record,
        "src_ip": _first(record.get("src_ip"), record.get("remote_addr"), record.get("ip"), record.get("client_ip")),
        "dst_ip": _first(record.get("dst_ip"), record.get("server_ip"), record.get("host_ip"), "127.0.0.1"),
        "dst_port": _first(record.get("dst_port"), record.get("port"), 443),
        "signature": signature,
        "severity": sev,
    }
    return _base_alert(norm, sensor="IDS", default_signature="Django security event", default_severity=sev)


MAPPER_REGISTRY = {
    "juniper_srx340": map_juniper_srx340_log,
    "juniper_srx": map_juniper_srx340_log,
    "srx340": map_juniper_srx340_log,
    "nginx": map_nginx_log,
    "iis": map_iis_log,
    "modsecurity": map_modsecurity_log,
    "ufw": map_ufw_log,
    "fail2ban": map_fail2ban_log,
    "laravel": map_laravel_log,
    "php_laravel": map_laravel_log,
    "django": map_django_log,
    "django_python": map_django_log,
}


def map_log(source: str, record: Dict[str, Any] | str) -> UnifiedAlert:
    """Dispatch a source-specific record to the appropriate mapper."""
    key = (source or "").strip().lower().replace("-", "_").replace(" ", "_")
    mapper = MAPPER_REGISTRY.get(key)
    if mapper is None:
        raise ValueError(f"Unsupported source '{source}'. Supported: {sorted(MAPPER_REGISTRY)}")
    return mapper(record)  # type: ignore[arg-type]
