from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional

from data.schema.alert_schema import UnifiedAlert


def _parse_timestamp(value: Any) -> datetime:
    """Parse common timestamp formats into UTC datetime."""
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, (int, float)):
        # Assume epoch seconds; if it's ms-sized, convert.
        ts = float(value)
        if ts > 1e12:  # milliseconds
            ts = ts / 1000.0
        dt = datetime.fromtimestamp(ts, tz=timezone.utc)
    elif isinstance(value, str):
        raw = value.strip()
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        # Try ISO-8601 first
        try:
            dt = datetime.fromisoformat(raw)
        except ValueError:
            # Common fallback formats
            for fmt in (
                "%Y-%m-%d %H:%M:%S",
                "%Y-%m-%dT%H:%M:%S.%f%z",
                "%Y-%m-%dT%H:%M:%S%z",
                "%b %d %H:%M:%S %Y",
            ):
                try:
                    dt = datetime.strptime(value.strip(), fmt)
                    break
                except ValueError:
                    continue
            else:
                raise ValueError(f"Unsupported timestamp format: {value!r}")
    else:
        raise TypeError(f"Unsupported timestamp type: {type(value)!r}")

    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _as_int(value: Any) -> Optional[int]:
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _clamp_severity(value: Any, default: int = 5) -> int:
    try:
        sev = int(value)
    except (TypeError, ValueError):
        sev = default
    return max(1, min(10, sev))


def _first(*values: Any) -> Any:
    for v in values:
        if v is not None and v != "":
            return v
    return None


def parse_firewall_log(record: dict) -> UnifiedAlert:
    """Parse perimeter firewall logs (Juniper SRX, Palo Alto, SYLink Box/Pro, iptables/pfSense).

    Expected (flexible) keys:
      - timestamp / time / @timestamp / event_time
      - src_ip/src/srcaddr / source.ip
      - dst_ip/dst/dstaddr / destination.ip
      - src_port/sport/src_port / source.port
      - dst_port/dport/dst_port / destination.port
      - protocol/proto
      - action / msg / signature / event
      - severity / level
    """
    ts = _first(record.get("timestamp"), record.get("time"), record.get("@timestamp"), record.get("event_time"))
    if ts is None:
        raise ValueError("Firewall record missing timestamp")

    src_ip = _first(
        record.get("src_ip"), record.get("src"), record.get("srcaddr"),
        record.get("source_ip"), (record.get("source") or {}).get("ip") if isinstance(record.get("source"), dict) else None,
    )
    dst_ip = _first(
        record.get("dst_ip"), record.get("dst"), record.get("dstaddr"),
        record.get("destination_ip"), (record.get("destination") or {}).get("ip") if isinstance(record.get("destination"), dict) else None,
    )
    if not src_ip or not dst_ip:
        raise ValueError("Firewall record missing src_ip or dst_ip")

    src_port = _as_int(_first(record.get("src_port"), record.get("sport"), record.get("source_port"),
                              (record.get("source") or {}).get("port") if isinstance(record.get("source"), dict) else None))
    dst_port = _as_int(_first(record.get("dst_port"), record.get("dport"), record.get("destination_port"),
                              (record.get("destination") or {}).get("port") if isinstance(record.get("destination"), dict) else None))
    protocol = _first(record.get("protocol"), record.get("proto"), record.get("app_proto"))

    action = _first(record.get("action"), record.get("msg"), record.get("event"), record.get("signature"), "firewall event")
    # Normalize common firewall noise into a concise signature
    signature = str(action).strip()
    if record.get("reason"):
        signature = f"{signature} ({record['reason']})"

    severity = _clamp_severity(_first(record.get("severity"), record.get("level"), record.get("priority")), default=5)
    # Heuristic bumps for clearly dangerous actions
    sig_lower = signature.lower()
    if any(k in sig_lower for k in ("deny", "blocked", "drop", "scan", "flood", "exploit")):
        severity = max(severity, 5)

    return UnifiedAlert(
        timestamp=_parse_timestamp(ts),
        sensor="FIREWALL",
        src_ip=str(src_ip),
        src_port=src_port,
        dst_ip=str(dst_ip),
        dst_port=dst_port,
        protocol=str(protocol).upper() if protocol else None,
        signature=signature,
        severity=severity,
        raw_id=_first(record.get("id"), record.get("raw_id"), record.get("uid")),
    )


def parse_ids_log(record: dict) -> UnifiedAlert:
    """Parse Wazuh / Suricata / Snort JSON alerts.

    Handles common Wazuh envelope (rule.description, agent.ip, data.srcip/data.dstip)
    and Suricata EVE/fast-like JSON (alert.signature, src_ip, dest_ip).
    """
    ts = _first(record.get("timestamp"), record.get("@timestamp"), record.get("time"), record.get("event_time"))
    if ts is None:
        raise ValueError("IDS record missing timestamp")

    rule = record.get("rule") if isinstance(record.get("rule"), dict) else {}
    data = record.get("data") if isinstance(record.get("data"), dict) else {}
    agent = record.get("agent") if isinstance(record.get("agent"), dict) else {}
    alert = record.get("alert") if isinstance(record.get("alert"), dict) else {}

    src_ip = _first(
        record.get("src_ip"), data.get("srcip"), data.get("src_ip"), record.get("src"),
        (record.get("source") or {}).get("ip") if isinstance(record.get("source"), dict) else None,
    )
    dst_ip = _first(
        record.get("dst_ip"), data.get("dstip"), data.get("dst_ip"), record.get("dest_ip"), record.get("dst"),
        (record.get("destination") or {}).get("ip") if isinstance(record.get("destination"), dict) else None,
        agent.get("ip"),
    )
    # Wazuh sometimes reports agent as victim; if only agent ip exists, treat as dst.
    if not dst_ip and agent.get("ip"):
        dst_ip = agent.get("ip")
    if not src_ip or not dst_ip:
        raise ValueError("IDS record missing src_ip or dst_ip")

    src_port = _as_int(_first(record.get("src_port"), data.get("srcport"), data.get("src_port"),
                              (record.get("source") or {}).get("port") if isinstance(record.get("source"), dict) else None))
    dst_port = _as_int(_first(record.get("dst_port"), data.get("dstport"), data.get("dst_port"), record.get("dest_port"),
                              (record.get("destination") or {}).get("port") if isinstance(record.get("destination"), dict) else None))

    signature = _first(
        rule.get("description"),
        alert.get("signature"),
        record.get("signature"),
        record.get("message"),
        data.get("event"),
        "IDS alert",
    )

    # Severity: Wazuh rule.level is 0-15; Suricata severity 1-3 (1 highest). Normalize to 1-10.
    severity_raw = _first(rule.get("level"), alert.get("severity"), record.get("severity"), record.get("level"))
    if alert.get("severity") is not None and rule.get("level") is None:
        # Suricata: 1=high,2=medium,3=low
        try:
            s = int(alert["severity"])
            severity = {1: 9, 2: 6, 3: 3}.get(s, 5)
        except (TypeError, ValueError):
            severity = 5
    elif rule.get("level") is not None:
        try:
            lvl = int(rule["level"])
            # Map Wazuh 0-15 to 1-10
            severity = max(1, min(10, round((lvl / 15) * 10)))
        except (TypeError, ValueError):
            severity = 5
    else:
        severity = _clamp_severity(severity_raw, default=6)

    protocol = _first(record.get("protocol"), record.get("proto"), data.get("proto"), data.get("protocol"))

    return UnifiedAlert(
        timestamp=_parse_timestamp(ts),
        sensor="IDS",
        src_ip=str(src_ip),
        src_port=src_port,
        dst_ip=str(dst_ip),
        dst_port=dst_port,
        protocol=str(protocol).upper() if protocol else None,
        signature=str(signature),
        severity=severity,
        raw_id=_first(record.get("id"), record.get("raw_id"), rule.get("id"), alert.get("signature_id")),
    )


def parse_ndr_log(record: dict) -> UnifiedAlert:
    """Parse Zeek / DPI / NDR flow anomaly alerts.

    Supports Zeek-like records (id.orig_h/id.resp_h) and generic NDR JSON.
    """
    ts = _first(record.get("timestamp"), record.get("ts"), record.get("@timestamp"), record.get("time"))
    if ts is None:
        raise ValueError("NDR record missing timestamp")

    orig = record.get("id.orig_h") or record.get("orig_h")
    resp = record.get("id.resp_h") or record.get("resp_h")
    orig_p = record.get("id.orig_p") or record.get("orig_p")
    resp_p = record.get("id.resp_p") or record.get("resp_p")

    src_ip = _first(record.get("src_ip"), record.get("src"), orig,
                    (record.get("source") or {}).get("ip") if isinstance(record.get("source"), dict) else None)
    dst_ip = _first(record.get("dst_ip"), record.get("dst"), record.get("dest_ip"), resp,
                    (record.get("destination") or {}).get("ip") if isinstance(record.get("destination"), dict) else None)
    if not src_ip or not dst_ip:
        raise ValueError("NDR record missing src_ip or dst_ip")

    src_port = _as_int(_first(record.get("src_port"), record.get("sport"), orig_p,
                              (record.get("source") or {}).get("port") if isinstance(record.get("source"), dict) else None))
    dst_port = _as_int(_first(record.get("dst_port"), record.get("dport"), resp_p,
                              (record.get("destination") or {}).get("port") if isinstance(record.get("destination"), dict) else None))

    signature = _first(
        record.get("signature"),
        record.get("alert"),
        record.get("event"),
        record.get("notice"),
        record.get("msg"),
        "NDR flow anomaly",
    )
    # Add useful flow context when available
    extras = []
    if record.get("bytes_out"):
        extras.append(f"bytes_out={record['bytes_out']}")
    if record.get("bytes_in"):
        extras.append(f"bytes_in={record['bytes_in']}")
    if record.get("ja3"):
        extras.append(f"ja3={record['ja3']}")
    if record.get("sni"):
        extras.append(f"sni={record['sni']}")
    if extras and not any(x in str(signature) for x in extras):
        signature = f"{signature} ({', '.join(extras)})"

    severity = _clamp_severity(_first(record.get("severity"), record.get("score"), record.get("risk_score")), default=5)
    sig_lower = str(signature).lower()
    if any(k in sig_lower for k in ("beacon", "exfil", "c2", "anomal", "tunnel", "dns txt")):
        severity = max(severity, 7)

    protocol = _first(record.get("protocol"), record.get("proto"), record.get("service"))

    return UnifiedAlert(
        timestamp=_parse_timestamp(ts),
        sensor="NDR",
        src_ip=str(src_ip),
        src_port=src_port,
        dst_ip=str(dst_ip),
        dst_port=dst_port,
        protocol=str(protocol).upper() if protocol else None,
        signature=str(signature),
        severity=severity,
        raw_id=_first(record.get("uid"), record.get("id"), record.get("raw_id")),
    )
