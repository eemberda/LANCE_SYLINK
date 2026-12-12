from __future__ import annotations

import json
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
        record.get("c-ip"), record.get("SRC"),
    )
    dst = _first(
        record.get("dst_ip"), record.get("dst"), record.get("destination_ip"), record.get("server_ip"), record.get("host_ip"),
        (record.get("destination") or {}).get("ip") if isinstance(record.get("destination"), dict) else None,
        (record.get("server") or {}).get("ip") if isinstance(record.get("server"), dict) else None,
        record.get("s-ip"), record.get("DST"),
    )
    if not src or not dst:
        raise ValueError("Record must include source and destination IPs (src_ip/dst_ip or common aliases)")
    return _normalize_ip(src, "src_ip"), _normalize_ip(dst, "dst_ip")


def _common_ports_proto(record: Dict[str, Any]) -> tuple[Optional[int], Optional[int], Optional[str]]:
    src_port = _as_int(_first(record.get("src_port"), record.get("sport"), record.get("spt"), record.get("source_port"),
                              (record.get("source") or {}).get("port") if isinstance(record.get("source"), dict) else None,
                              record.get("SPT"), record.get("cs-port")))
    dst_port = _as_int(_first(record.get("dst_port"), record.get("dport"), record.get("dpt"), record.get("destination_port"), record.get("service_port"),
                              (record.get("destination") or {}).get("port") if isinstance(record.get("destination"), dict) else None,
                              record.get("DPT"), record.get("s-port")))
    proto = _first(record.get("protocol"), record.get("proto"), record.get("transport"), record.get("PROTO"))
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


def _maybe_json(record: Any) -> Any:
    if isinstance(record, str):
        s = record.strip()
        if s.startswith("{") and s.endswith("}"):
            try:
                return json.loads(s)
            except Exception:
                return record
    return record


# ------------------------ Juniper SRX340 ------------------------

_SRX_KV_RE = re.compile(r"\b([A-Za-z0-9_\-]+)=(\".*?\"|[^\s]+)")


def parse_juniper_srx340_line(line: str, *, default_timestamp: Optional[str] = None) -> Dict[str, Any]:
    """Best-effort parse for Juniper SRX RT_FLOW-style syslog lines."""
    raw = line.strip()
    kv = {k: v.strip('"') for k, v in _SRX_KV_RE.findall(raw)}
    ts = default_timestamp
    m = re.match(r"^(\d{4}-\d{2}-\d{2}T[^\s]+)", raw)
    if m:
        ts = m.group(1)
    if ts is None:
        m2 = re.match(r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})", raw)
        if m2:
            ts = f"{datetime.now(timezone.utc).year} {m2.group(1)}"
            try:
                ts = datetime.strptime(ts, "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc).isoformat().replace("+00:00", "Z")
            except Exception:
                ts = default_timestamp
    if ts is None:
        ts = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

    action = _first(kv.get("action"), "RT_FLOW event")
    return {
        "timestamp": ts,
        "src_ip": _first(kv.get("src"), kv.get("source-address"), kv.get("src_ip")),
        "src_port": _as_int(_first(kv.get("src-port"), kv.get("sport"), kv.get("source-port"))),
        "dst_ip": _first(kv.get("dst"), kv.get("destination-address"), kv.get("dst_ip")),
        "dst_port": _as_int(_first(kv.get("dst-port"), kv.get("dport"), kv.get("destination-port"))),
        "protocol": _first(kv.get("protocol"), kv.get("proto")),
        "action": action,
        "policy": _first(kv.get("policy-name"), kv.get("policy")),
        "reason": _first(kv.get("reason"), kv.get("msg")),
        "signature": f"Juniper SRX340 {action} src={kv.get('src','?')} dst={kv.get('dst','?')} dpt={kv.get('dst-port', kv.get('dport','?'))} policy={kv.get('policy-name', kv.get('policy','-'))}",
        "severity": 6 if str(action).lower() in ("deny", "drop", "reject") else 5,
        "raw": raw,
    }


def map_juniper_srx340_log(record: Dict[str, Any] | str) -> UnifiedAlert:
    """Map Juniper SRX340 syslog/structured event (RT_FLOW/apptrack/etc.) to UnifiedAlert."""
    record = _maybe_json(record)
    if isinstance(record, str):
        record = parse_juniper_srx340_line(record)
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

    return _base_alert({**record, "signature": signature, "severity": sev}, sensor="FIREWALL", default_signature="Juniper SRX340 firewall event", default_severity=sev)


# ------------------------ UFW ------------------------

_UFW_KV_RE = re.compile(r"\b([A-Z]{2,})=([^\s]+)")


def parse_ufw_line(line: str, *, timestamp: Optional[str] = None, host_ip: str = "0.0.0.0") -> Dict[str, Any]:
    """Parse a raw UFW kernel/syslog line into a mapping dict for map_ufw_log."""
    raw = line.strip()
    kv = {k: v for k, v in _UFW_KV_RE.findall(raw)}
    action = "UFW BLOCK" if "UFW BLOCK" in raw.upper() else ("UFW ALLOW" if "UFW ALLOW" in raw.upper() else "UFW event")
    ts = timestamp
    if ts is None:
        m = re.match(r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})", raw)
        if m:
            ts = f"{datetime.now(timezone.utc).year} {m.group(1)}"
            try:
                ts = datetime.strptime(ts, "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc).isoformat().replace("+00:00", "Z")
            except Exception:
                ts = None
    if ts is None:
        ts = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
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


def map_ufw_log(record: Dict[str, Any] | str) -> UnifiedAlert:
    """Map UFW log (structured dict or raw UFW syslog line) to UnifiedAlert."""
    record = _maybe_json(record)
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


# ------------------------ Fail2ban ------------------------

_FAIL2BAN_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},\d+)\s+fail2ban\.(?P<component>\S+)\s+\S+\s+\[(?P<jail>[^\]]+)\]\s+(?P<action>Ban|Unban|Found)\s+(?P<ip>[0-9a-fA-F:.]+)"
)


def parse_fail2ban_line(line: str, *, host_ip: str = "127.0.0.1") -> Dict[str, Any]:
    raw = line.strip()
    m = _FAIL2BAN_RE.search(raw)
    if not m:
        ipm = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", raw)
        return {
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "ip": ipm.group(1) if ipm else None,
            "dst_ip": host_ip,
            "jail": "unknown",
            "action": "event",
            "message": raw,
            "signature": f"Fail2ban event {raw[:120]}",
            "severity": 5,
        }
    ts = datetime.strptime(m.group("ts"), "%Y-%m-%d %H:%M:%S,%f").replace(tzinfo=timezone.utc)
    action = m.group("action")
    return {
        "timestamp": ts.isoformat().replace("+00:00", "Z"),
        "ip": m.group("ip"),
        "dst_ip": host_ip,
        "jail": m.group("jail"),
        "action": action,
        "message": raw,
        "signature": f"Fail2ban {action} ip={m.group('ip')} jail={m.group('jail')}",
        "severity": 7 if action.lower() == "ban" else (4 if action.lower() == "unban" else 5),
    }


def map_fail2ban_log(record: Dict[str, Any] | str) -> UnifiedAlert:
    """Map Fail2ban ban/unban/found event to UnifiedAlert."""
    record = _maybe_json(record)
    if isinstance(record, str):
        record = parse_fail2ban_line(record)
    jail = _first(record.get("jail"), record.get("filter"), "unknown-jail")
    action = _first(record.get("action"), record.get("event"), record.get("message"), record.get("msg"), "Fail2ban event")
    ip = _first(record.get("src_ip"), record.get("ip"), record.get("client_ip"), record.get("remote"))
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


# ------------------------ ModSecurity ------------------------

def parse_modsecurity_line(line: str) -> Dict[str, Any]:
    """Parse a ModSecurity JSON audit/event line (best effort)."""
    raw = line.strip()
    obj = json.loads(raw)
    if not isinstance(obj, dict):
        raise ValueError("ModSecurity JSON line must be an object")
    tx = obj.get("transaction") if isinstance(obj.get("transaction"), dict) else {}
    req = tx.get("request") if isinstance(tx.get("request"), dict) else {}
    msgs = obj.get("messages") if isinstance(obj.get("messages"), list) else []
    first_msg = msgs[0] if msgs and isinstance(msgs[0], dict) else {}
    details = first_msg.get("details") if isinstance(first_msg.get("details"), dict) else {}
    return {
        "timestamp": _first(tx.get("time_stamp"), obj.get("timestamp"), obj.get("time")),
        "src_ip": _first(tx.get("client_ip"), tx.get("remote_address"), obj.get("client_ip")),
        "dst_ip": _first(tx.get("host_ip"), obj.get("dst_ip"), obj.get("server_ip"), "127.0.0.1"),
        "dst_port": _first(tx.get("host_port"), req.get("port"), obj.get("dst_port"), 443),
        "method": _first(req.get("method"), obj.get("method")),
        "uri": _first(req.get("uri"), obj.get("uri"), obj.get("path")),
        "rule_id": _first(details.get("ruleId"), first_msg.get("ruleId"), obj.get("rule_id")),
        "message": _first(details.get("message"), first_msg.get("message"), obj.get("message"), "ModSecurity rule triggered"),
        "severity": _first(details.get("severity"), first_msg.get("severity"), obj.get("severity"), 2),
        "raw": raw,
    }


def map_modsecurity_log(record: Dict[str, Any] | str) -> UnifiedAlert:
    """Map ModSecurity (WAF) audit/event record to UnifiedAlert (IDS)."""
    record = _maybe_json(record)
    if isinstance(record, str):
        try:
            record = parse_modsecurity_line(record)
        except Exception:
            record = {"timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"), "src_ip": "0.0.0.0", "dst_ip": "127.0.0.1", "signature": record, "severity": 7}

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

    raw_sev = _first(record.get("severity"), record.get("rule_severity"), (record.get("rule") or {}).get("severity") if isinstance(record.get("rule"), dict) else None)
    sev = _clamp_severity(raw_sev, default=7)
    try:
        if raw_sev is not None and 0 <= int(raw_sev) <= 7:
            sev = max(1, min(10, 10 - int(raw_sev)))  # ModSec 0 critical -> 10
    except (TypeError, ValueError):
        pass

    norm = {**record, "signature": signature, "severity": sev, "dst_port": _first(record.get("dst_port"), record.get("port"), 443)}
    return _base_alert(norm, sensor="IDS", default_signature="ModSecurity WAF alert", default_severity=sev)


# ------------------------ Nginx / IIS ------------------------

_NGINX_COMBINED_RE = re.compile(
    r'^(?P<src>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>\S+) (?P<uri>\S+) (?P<proto>[^"]+)" (?P<status>\d{3}) (?P<size>\S+) "(?P<ref>[^"]*)" "(?P<ua>[^"]*)"'
)


def parse_nginx_access_line(line: str, *, server_ip: str = "127.0.0.1", server_port: int = 443) -> Dict[str, Any]:
    raw = line.strip()
    m = _NGINX_COMBINED_RE.match(raw)
    if not m:
        raise ValueError("Unsupported nginx log format (expected combined access log)")
    ts = datetime.strptime(m.group("ts"), "%d/%b/%Y:%H:%M:%S %z")
    status = int(m.group("status"))
    return {
        "timestamp": ts.isoformat().replace("+00:00", "Z"),
        "src_ip": m.group("src"),
        "dst_ip": server_ip,
        "dst_port": server_port,
        "method": m.group("method"),
        "uri": m.group("uri"),
        "status": status,
        "message": f"suspicious request {m.group('method')} {m.group('uri')} status={status}",
        "severity": 7 if status >= 500 else (6 if status in (401, 403) else 4),
        "raw": raw,
    }


def map_nginx_log(record: Dict[str, Any] | str) -> UnifiedAlert:
    """Map a pre-filtered Nginx security event (dict or combined access-log line) to UnifiedAlert."""
    record = _maybe_json(record)
    if isinstance(record, str):
        record = parse_nginx_access_line(record)
    method = _first(record.get("method"), record.get("request_method"), "-")
    uri = _first(record.get("uri"), record.get("path"), record.get("request_uri"), record.get("request"), "-")
    status = _first(record.get("status"), record.get("status_code"), record.get("response_code"))
    msg = _first(record.get("signature"), record.get("message"), record.get("msg"), "suspicious request")
    msg = str(msg)
    if msg.lower().startswith("nginx "):
        core = msg
    else:
        core = f"Nginx {msg}"
    suffix = f" ({method} {uri}" + (f" status={status}" if status else "") + ")"
    signature = _clean_signature(core + ("" if suffix.strip(" ()") in core else suffix), "Nginx security event")
    sev = _clamp_severity(_first(record.get("severity"), record.get("level")), default=6)
    try:
        if status is not None and int(status) in (401, 403):
            sev = max(sev, 6)
    except (TypeError, ValueError):
        pass
    norm = {**record, "signature": signature, "severity": sev, "dst_port": _first(record.get("dst_port"), record.get("server_port"), record.get("port"), 443)}
    return _base_alert(norm, sensor="IDS", default_signature="Nginx security event", default_severity=sev)


def parse_iis_w3c_line(line: str, *, fields: Optional[list[str]] = None, server_ip: str = "127.0.0.1") -> Dict[str, Any]:
    """Parse an IIS W3C log line.

    Provide `fields` (from the `#Fields:` header) for accurate mapping. If omitted,
    a common default is used.
    """
    raw = line.strip()
    if raw.startswith("#"):
        raise ValueError("IIS header line is not an event")
    cols = raw.split()
    default_fields = ["date", "time", "s-ip", "cs-method", "cs-uri-stem", "cs-uri-query", "s-port", "cs-username", "c-ip", "cs(User-Agent)", "sc-status", "sc-substatus", "sc-win32-status", "time-taken"]
    names = fields or default_fields
    data = {names[i]: cols[i] for i in range(min(len(names), len(cols)))}
    ts = f"{data.get('date','1970-01-01')} {data.get('time','00:00:00')}"
    try:
        timestamp = datetime.strptime(ts, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).isoformat().replace("+00:00", "Z")
    except Exception:
        timestamp = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    return {
        "timestamp": timestamp,
        "c-ip": data.get("c-ip"),
        "s-ip": data.get("s-ip", server_ip),
        "s-port": _as_int(data.get("s-port")),
        "cs-method": data.get("cs-method"),
        "cs-uri-stem": data.get("cs-uri-stem"),
        "sc-status": _as_int(data.get("sc-status")),
        "message": f"IIS request {data.get('cs-method','-')} {data.get('cs-uri-stem','-')} status={data.get('sc-status','-')}",
        "severity": 6 if str(data.get("sc-status")) in ("401", "403") else 4,
        "raw": raw,
    }


def map_iis_log(record: Dict[str, Any] | str, *, fields: Optional[list[str]] = None) -> UnifiedAlert:
    """Map a pre-filtered IIS (W3C) security event to UnifiedAlert."""
    record = _maybe_json(record)
    if isinstance(record, str):
        record = parse_iis_w3c_line(record, fields=fields)
    method = _first(record.get("cs-method"), record.get("method"), "-")
    uri = _first(record.get("cs-uri-stem"), record.get("uri"), record.get("path"), "-")
    status = _first(record.get("sc-status"), record.get("status"), record.get("status_code"))
    msg = str(_first(record.get("signature"), record.get("message"), record.get("msg"), "suspicious request"))
    core = msg if msg.lower().startswith("iis ") else f"IIS {msg}"
    suffix = f" ({method} {uri}" + (f" status={status}" if status else "") + ")"
    signature = _clean_signature(core + ("" if suffix.strip(" ()") in core else suffix), "IIS security event")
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


# ------------------------ Laravel / Django ------------------------

_LARAVEL_TEXT_RE = re.compile(r"^\[(?P<ts>[^\]]+)\]\s+(?P<env>\w+)\.(?P<level>\w+):\s+(?P<msg>.*)$")


def parse_laravel_line(line: str) -> Dict[str, Any]:
    raw = line.strip()
    try:
        obj = json.loads(raw)
        if isinstance(obj, dict):
            return obj
    except Exception:
        pass
    m = _LARAVEL_TEXT_RE.match(raw)
    if m:
        ipm = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", m.group("msg"))
        return {
            "timestamp": m.group("ts"),
            "channel": m.group("env"),
            "level_name": m.group("level"),
            "message": m.group("msg"),
            "src_ip": ipm.group(1) if ipm else "0.0.0.0",
            "dst_ip": "127.0.0.1",
        }
    ipm = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", raw)
    return {"timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"), "message": raw, "src_ip": ipm.group(1) if ipm else "0.0.0.0", "dst_ip": "127.0.0.1"}


def map_laravel_log(record: Dict[str, Any] | str) -> UnifiedAlert:
    """Map a Laravel (Monolog/app) security event to UnifiedAlert."""
    record = _maybe_json(record)
    if isinstance(record, str):
        record = parse_laravel_line(record)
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


_DJANGO_TEXT_RE = re.compile(r"^(?P<level>DEBUG|INFO|WARNING|ERROR|CRITICAL)\s+(?P<ts>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:,\d+)?)\s+(?P<logger>\S+)\s+(?P<msg>.*)$")


def parse_django_line(line: str) -> Dict[str, Any]:
    raw = line.strip()
    try:
        obj = json.loads(raw)
        if isinstance(obj, dict):
            return obj
    except Exception:
        pass
    m = _DJANGO_TEXT_RE.match(raw)
    ipm = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", raw)
    if m:
        ts = m.group("ts").replace(",", ".")
        return {
            "timestamp": ts.replace(" ", "T") + "Z" if "T" not in ts else ts,
            "levelname": m.group("level"),
            "logger": m.group("logger"),
            "message": m.group("msg"),
            "src_ip": ipm.group(1) if ipm else "0.0.0.0",
            "dst_ip": "127.0.0.1",
        }
    return {"timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"), "message": raw, "src_ip": ipm.group(1) if ipm else "0.0.0.0", "dst_ip": "127.0.0.1"}


def map_django_log(record: Dict[str, Any] | str) -> UnifiedAlert:
    """Map a Django/Python security event to UnifiedAlert."""
    record = _maybe_json(record)
    if isinstance(record, str):
        record = parse_django_line(record)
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
    """Dispatch a source-specific record (dict or raw log line) to the appropriate mapper."""
    key = (source or "").strip().lower().replace("-", "_").replace(" ", "_")
    mapper = MAPPER_REGISTRY.get(key)
    if mapper is None:
        raise ValueError(f"Unsupported source '{source}'. Supported: {sorted(MAPPER_REGISTRY)}")
    return mapper(record)  # type: ignore[arg-type]
