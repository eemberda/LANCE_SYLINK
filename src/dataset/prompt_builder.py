from __future__ import annotations

import json
import random
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from data.schema.alert_schema import UnifiedAlert
from src.dataset.cti_extractor import (
    TACTIC_ORDER,
    TACTIC_RANK,
    _TELEMETRY_TEMPLATES,
    AttackChain,
    TechniqueStep,
    technique_to_telemetry,
)
from src.ingestion.correlator import AlertSession


SYSTEM_PROMPT = (
    "You are LANCE powered by SYLink 8B, an expert cyber forensics and threat intelligence correlation engine. "
    "Map multi-sensor security alerts to MITRE ATT&CK lifecycles and predict imminent adversary techniques accurately "
    "and concisely in valid JSON."
)


def _fmt_ts(dt: datetime) -> str:
    dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _fmt_hms(dt: datetime) -> str:
    dt = dt.astimezone(timezone.utc)
    return dt.strftime("%H:%M:%S")


def _fmt_port(port: Optional[int]) -> str:
    return str(port) if port is not None else "-"


def format_session_prompt(session: AlertSession) -> str:
    """Deterministic telemetry-to-narrative formatter."""
    start_utc = _fmt_ts(session.start)
    end_utc = _fmt_ts(session.end)
    lines: List[str] = [f"### Alert Sequence (Window: {start_utc} - {end_utc} UTC)"]
    for alert in sorted(session.alerts, key=lambda a: (a.timestamp, a.sensor, a.src_ip, a.dst_ip, a.signature)):
        line = (
            f"[{_fmt_hms(alert.timestamp)}] {alert.sensor:<8} | "
            f"Src: {alert.src_ip}:{_fmt_port(alert.src_port)} -> "
            f"Dst: {alert.dst_ip}:{_fmt_port(alert.dst_port)} | "
            f"Event: {alert.signature}"
        )
        lines.append(line)

    lines.append("")
    lines.append("### Task")
    lines.append("Analyze the multi-sensor alert sequence above.")
    lines.append("1. Reconstruct the observed attack lifecycle by mapping each event to its MITRE ATT&CK Technique ID and Name.")
    lines.append(
        "2. Predict the next 3 most likely MITRE ATT&CK techniques the adversary will execute, ranked by probability, with brief forensic justification."
    )
    return "\n".join(lines)


def _synthetic_alert_from_step(
    step: TechniqueStep,
    index: int,
    base_time: datetime,
    attacker_ip: str = "198.51.100.23",
    victim_ip: str = "10.0.5.20",
) -> UnifiedAlert:
    tel = technique_to_telemetry(step.technique_id, step.technique_name, step.tactic)
    # Vary ports slightly but deterministically; keep direction consistent per sensor type.
    dst_port = tel.get("dst_port")
    if dst_port is None and tel.get("sensor") == "FIREWALL":
        dst_port = 443
    # For C2/exfil/NDR outbound, flip direction (victim -> attacker)
    if tel.get("sensor") == "NDR" and step.tactic in ("command-and-control", "exfiltration"):
        src_ip, dst_ip = victim_ip, attacker_ip
        src_port = 49152 + index
        dst_p = dst_port or 443
    else:
        src_ip, dst_ip = attacker_ip, victim_ip
        src_port = 40000 + index
        dst_p = dst_port

    return UnifiedAlert(
        timestamp=base_time + timedelta(minutes=5 * index),
        sensor=tel["sensor"],
        src_ip=src_ip,
        src_port=src_port,
        dst_ip=dst_ip,
        dst_port=dst_p,
        protocol=tel.get("protocol", "TCP"),
        signature=tel["signature"],
        severity=int(tel.get("severity", 6)),
        raw_id=f"syn-{step.technique_id.lower().replace('.', '-')}-{index}",
    )


def session_from_chain_steps(
    steps: Sequence[TechniqueStep],
    start_time: Optional[datetime] = None,
    session_id: Optional[str] = None,
    attacker_ip: str = "198.51.100.23",
    victim_ip: str = "10.0.5.20",
) -> AlertSession:
    """Create a deterministic synthetic AlertSession from ordered ATT&CK steps."""
    if start_time is None:
        start_time = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
    alerts = [
        _synthetic_alert_from_step(step, i, start_time, attacker_ip=attacker_ip, victim_ip=victim_ip)
        for i, step in enumerate(steps)
    ]
    start = min(a.timestamp for a in alerts)
    end = max(a.timestamp for a in alerts)
    if session_id is None:
        session_id = f"synth_{steps[0].technique_id}_{steps[-1].technique_id}_{len(steps)}"
    return AlertSession(
        session_id=session_id,
        host_pair=frozenset({attacker_ip, victim_ip}),
        start=start,
        end=end,
        alerts=alerts,
    )


def _plausible_next_techniques(
    chain: AttackChain,
    observed_count: int,
    rng: random.Random,
) -> List[Dict[str, Any]]:
    """Return 3 predicted next techniques: ground-truth next + 2 CTI-plausible alternatives."""
    steps = chain.steps
    ground_truth = steps[observed_count]  # k is observed_count (1-based count), index is k
    gt_tactic = ground_truth.tactic
    gt_rank = TACTIC_RANK.get(gt_tactic, 99)

    # Candidate pool: techniques from other chains/known templates near the same tactic transition.
    # Prefer same tactic or next tactic steps not already observed and not the ground truth.
    observed_ids = {s.technique_id for s in steps[:observed_count]}
    candidates: List[TechniqueStep] = []
    for s in steps[observed_count + 1:]:
        if s.technique_id not in observed_ids and s.technique_id != ground_truth.technique_id:
            candidates.append(s)

    # Add semantically adjacent techniques from global templates (same or next tactic).
    for tid, meta in _TELEMETRY_TEMPLATES.items():
        if tid in observed_ids or tid == ground_truth.technique_id:
            continue
        tactic = meta.get("tactic", "unknown")
        rank = TACTIC_RANK.get(tactic, 99)
        # Adjacent: same tactic, next tactic, or within +2 of ground truth tactic
        if abs(rank - gt_rank) <= 2 or rank in (gt_rank, gt_rank + 1):
            # Avoid duplicates
            if all(c.technique_id != tid for c in candidates):
                name = meta["signature"].split("(")[0].strip()
                # Use nicer names for known IDs
                nice_names = {
                    "T1059": "Command and Scripting Interpreter",
                    "T1082": "System Information Discovery",
                    "T1003": "OS Credential Dumping",
                    "T1018": "Remote System Discovery",
                    "T1021": "Remote Services",
                    "T1021.002": "SMB/Windows Admin Shares",
                    "T1105": "Ingress Tool Transfer",
                    "T1071.001": "Application Layer Protocol: Web Protocols",
                    "T1041": "Exfiltration Over C2 Channel",
                    "T1068": "Exploitation for Privilege Escalation",
                    "T1053": "Scheduled Task/Job",
                    "T1078": "Valid Accounts",
                    "T1133": "External Remote Services",
                    "T1505.003": "Server Software Component: Web Shell",
                    "T1566.001": "Spearphishing Attachment",
                    "T1046": "Network Service Discovery",
                    "T1595": "Active Scanning",
                    "T1190": "Exploit Public-Facing Application",
                    "T1048": "Exfiltration Over Alternative Protocol",
                    "T1486": "Data Encrypted for Impact",
                }
                candidates.append(TechniqueStep(
                    technique_id=tid,
                    technique_name=nice_names.get(tid, name),
                    tactic=tactic,
                    sensor=meta.get("sensor", "IDS"),
                    signature_template=meta.get("signature", ""),
                ))

    # Deterministic selection: sort by tactic proximity then id
    def score(c: TechniqueStep) -> tuple:
        rank = TACTIC_RANK.get(c.tactic, 99)
        # prefer next tactics after observed
        return (abs(rank - (gt_rank + 1)), abs(rank - gt_rank), c.technique_id)

    candidates.sort(key=score)
    # Pick two distinct alternatives
    alts: List[TechniqueStep] = []
    for c in candidates:
        if c.technique_id == ground_truth.technique_id:
            continue
        if any(a.technique_id == c.technique_id for a in alts):
            continue
        alts.append(c)
        if len(alts) == 2:
            break
    # Fallbacks if not enough
    fallbacks = [
        TechniqueStep("T1082", "System Information Discovery", "discovery"),
        TechniqueStep("T1059", "Command and Scripting Interpreter", "execution"),
        TechniqueStep("T1003", "OS Credential Dumping", "credential-access"),
    ]
    for fb in fallbacks:
        if len(alts) >= 2:
            break
        if fb.technique_id != ground_truth.technique_id and all(a.technique_id != fb.technique_id for a in alts):
            alts.append(fb)

    predictions = [
        {
            "rank": 1,
            "technique_id": ground_truth.technique_id,
            "technique_name": ground_truth.technique_name,
            "confidence": "High",
            "justification": f"CTI sequence progression indicates {ground_truth.technique_id} ({ground_truth.technique_name}) commonly follows the observed stage.",
        },
        {
            "rank": 2,
            "technique_id": alts[0].technique_id,
            "technique_name": alts[0].technique_name,
            "confidence": "Medium",
            "justification": f"{alts[0].technique_id} is a semantically adjacent ATT&CK technique often seen in similar kill-chain transitions.",
        },
        {
            "rank": 3,
            "technique_id": alts[1].technique_id,
            "technique_name": alts[1].technique_name,
            "confidence": "Low",
            "justification": f"{alts[1].technique_id} remains plausible based on campaign-level CTI patterns but is less directly evidenced.",
        },
    ]
    return predictions


def build_completion(session: AlertSession, chain: AttackChain, observed_count: int) -> str:
    """Build the structured JSON + Markdown forensic report target."""
    observed = []
    for i, (alert, step) in enumerate(zip(session.alerts, chain.steps[:observed_count]), start=1):
        observed.append({
            "step": i,
            "timestamp": _fmt_hms(alert.timestamp),
            "sensor": alert.sensor,
            "signature": alert.signature,
            "technique_id": step.technique_id,
            "technique_name": step.technique_name,
            "tactic": step.tactic,
        })

    rng = random.Random(f"{chain.source_id}:{observed_count}")
    predictions = _plausible_next_techniques(chain, observed_count, rng)

    payload = {
        "observed_lifecycle": observed,
        "predicted_next_techniques": predictions,
    }

    # Markdown + JSON (structured, easy to parse)
    lines = ["## Forensic Analysis", "", "### Observed Lifecycle"]
    for item in observed:
        lines.append(
            f"- Step {item['step']} [{item['timestamp']}] {item['sensor']}: {item['technique_id']} {item['technique_name']} — {item['signature']}"
        )
    lines.append("")
    lines.append("### Predicted Next Techniques")
    for p in predictions:
        lines.append(
            f"{p['rank']}. {p['technique_id']} {p['technique_name']} (Confidence: {p['confidence']}) - {p['justification']}"
        )
    lines.append("")
    lines.append("### Structured Output")
    lines.append("```json")
    lines.append(json.dumps(payload, indent=2, ensure_ascii=False))
    lines.append("```")
    return "\n".join(lines)


def build_sft_dataset(
    attack_chains: Sequence[AttackChain],
    output_jsonl: str | Path,
    min_steps: int = 3,
    max_pairs: Optional[int] = None,
) -> List[Dict[str, Any]]:
    """Generate sliding prefix-to-next-step SFT pairs from attack chains.

    For a chain of N ordered steps (N >= min_steps), generate samples for k in [2, N-1]:
      - prompt: formatted alert sequence for steps 1..k
      - completion: structured forensic report with observed lifecycle and predicted next techniques
    """
    output_path = Path(output_jsonl)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    records: List[Dict[str, Any]] = []
    for chain in attack_chains:
        if len(chain.steps) < min_steps:
            continue
        for k in range(2, len(chain.steps)):  # k = number of observed steps; leaves at least 1 for prediction
            observed_steps = chain.steps[:k]
            session = session_from_chain_steps(
                observed_steps,
                start_time=datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc) + timedelta(hours=len(records) % 24),
                session_id=f"{chain.source_id}-k{k}",
            )
            prompt = format_session_prompt(session)
            completion = build_completion(session, chain, observed_count=k)
            rec = {
                "id": f"{chain.source_id}::k{k}",
                "source_chain": chain.source_id,
                "source_name": chain.name,
                "k": k,
                "n_steps": len(chain.steps),
                "system": SYSTEM_PROMPT,
                "prompt": prompt,
                "completion": completion,
            }
            records.append(rec)
            if max_pairs is not None and len(records) >= max_pairs:
                break
        if max_pairs is not None and len(records) >= max_pairs:
            break

    with output_path.open("w", encoding="utf-8") as f:
        for rec in records:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")

    return records
