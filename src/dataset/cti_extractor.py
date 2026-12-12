from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

# MITRE ATT&CK Enterprise kill-chain tactic progression (ordered).
TACTIC_ORDER: List[str] = [
    "reconnaissance",
    "resource-development",
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "defense-evasion",
    "credential-access",
    "discovery",
    "lateral-movement",
    "collection",
    "command-and-control",
    "exfiltration",
    "impact",
]
TACTIC_RANK = {t: i for i, t in enumerate(TACTIC_ORDER)}


@dataclass
class TechniqueStep:
    technique_id: str
    technique_name: str
    tactic: str
    description: str = ""
    sensor: str = "IDS"  # Suggested sensor for synthetic telemetry
    signature_template: str = ""


@dataclass
class AttackChain:
    """An ordered sequence of ATT&CK techniques for an intrusion-set/campaign."""

    source_id: str
    name: str
    source_type: str  # intrusion-set | campaign | synthetic
    steps: List[TechniqueStep] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "source_id": self.source_id,
            "name": self.name,
            "source_type": self.source_type,
            "steps": [
                {
                    "technique_id": s.technique_id,
                    "technique_name": s.technique_name,
                    "tactic": s.tactic,
                    "description": s.description,
                    "sensor": s.sensor,
                    "signature_template": s.signature_template,
                }
                for s in self.steps
            ],
        }


# Realistic multi-sensor telemetry templates per technique (used for synthetic/semi-synthetic windows).
# Each template: (sensor, signature, default_dst_port, protocol, severity)
_TELEMETRY_TEMPLATES: Dict[str, Dict[str, Any]] = {
    "T1046": {"sensor": "FIREWALL", "signature": "Inbound port scan detected against multiple services", "dst_port": 445, "protocol": "TCP", "severity": 5, "tactic": "discovery"},
    "T1595": {"sensor": "FIREWALL", "signature": "Active scanning/probing of public-facing services", "dst_port": 443, "protocol": "TCP", "severity": 4, "tactic": "reconnaissance"},
    "T1190": {"sensor": "IDS", "signature": "Exploit attempt against public-facing web application (RCE payload)", "dst_port": 443, "protocol": "TCP", "severity": 9, "tactic": "initial-access"},
    "T1133": {"sensor": "FIREWALL", "signature": "Suspicious external remote service login attempt", "dst_port": 22, "protocol": "TCP", "severity": 6, "tactic": "initial-access"},
    "T1566.001": {"sensor": "IDS", "signature": "Malicious spearphishing attachment execution indicator", "dst_port": 443, "protocol": "TCP", "severity": 7, "tactic": "initial-access"},
    "T1059": {"sensor": "IDS", "signature": "Suspicious command/script interpreter spawned by service process", "dst_port": None, "protocol": "TCP", "severity": 8, "tactic": "execution"},
    "T1059.001": {"sensor": "IDS", "signature": "PowerShell encoded command execution detected", "dst_port": None, "protocol": "TCP", "severity": 8, "tactic": "execution"},
    "T1505.003": {"sensor": "IDS", "signature": "Web shell file write/execution on web server", "dst_port": 443, "protocol": "TCP", "severity": 9, "tactic": "persistence"},
    "T1053": {"sensor": "IDS", "signature": "Suspicious scheduled task/cron persistence created", "dst_port": None, "protocol": "TCP", "severity": 7, "tactic": "persistence"},
    "T1068": {"sensor": "IDS", "signature": "Local privilege escalation exploit behavior detected", "dst_port": None, "protocol": "TCP", "severity": 9, "tactic": "privilege-escalation"},
    "T1078": {"sensor": "IDS", "signature": "Valid account used from unusual source/context", "dst_port": 3389, "protocol": "TCP", "severity": 7, "tactic": "defense-evasion"},
    "T1003": {"sensor": "IDS", "signature": "Credential dumping attempt against LSASS / SAM secrets", "dst_port": None, "protocol": "TCP", "severity": 10, "tactic": "credential-access"},
    "T1082": {"sensor": "IDS", "signature": "System information discovery commands executed (whoami/uname/systeminfo)", "dst_port": None, "protocol": "TCP", "severity": 5, "tactic": "discovery"},
    "T1018": {"sensor": "IDS", "signature": "Remote system discovery / internal network enumeration", "dst_port": 445, "protocol": "TCP", "severity": 6, "tactic": "discovery"},
    "T1021": {"sensor": "FIREWALL", "signature": "Lateral movement attempt via remote service (SMB/RDP/SSH)", "dst_port": 445, "protocol": "TCP", "severity": 8, "tactic": "lateral-movement"},
    "T1021.002": {"sensor": "FIREWALL", "signature": "SMB lateral movement to internal host", "dst_port": 445, "protocol": "TCP", "severity": 8, "tactic": "lateral-movement"},
    "T1071.001": {"sensor": "NDR", "signature": "Suspicious HTTP(S) beaconing to external endpoint (periodic C2 pattern)", "dst_port": 443, "protocol": "TCP", "severity": 8, "tactic": "command-and-control"},
    "T1071": {"sensor": "NDR", "signature": "Application-layer C2 channel observed", "dst_port": 443, "protocol": "TCP", "severity": 8, "tactic": "command-and-control"},
    "T1105": {"sensor": "NDR", "signature": "Ingress tool transfer / suspicious binary download from external host", "dst_port": 443, "protocol": "TCP", "severity": 7, "tactic": "command-and-control"},
    "T1041": {"sensor": "NDR", "signature": "Anomalous outbound data exfiltration over C2 channel (bytes_out spike)", "dst_port": 443, "protocol": "TCP", "severity": 10, "tactic": "exfiltration"},
    "T1048": {"sensor": "NDR", "signature": "Exfiltration over alternative protocol to external destination", "dst_port": 53, "protocol": "UDP", "severity": 9, "tactic": "exfiltration"},
    "T1486": {"sensor": "IDS", "signature": "Mass file encryption/ransomware impact behavior detected", "dst_port": None, "protocol": "TCP", "severity": 10, "tactic": "impact"},
}


def technique_to_telemetry(technique_id: str, technique_name: str = "", tactic: str = "") -> Dict[str, Any]:
    """Map an ATT&CK technique to a realistic multi-sensor telemetry template."""
    base = _TELEMETRY_TEMPLATES.get(technique_id)
    if base:
        out = dict(base)
        out["technique_name"] = technique_name or technique_id
        return out

    # Fallback heuristics based on tactic
    tactic_norm = (tactic or "").lower().strip()
    sensor = "IDS"
    dst_port = None
    protocol = "TCP"
    severity = 6
    sig = f"Observed activity consistent with {technique_name or technique_id}"
    if "reconnaissance" in tactic_norm or "discovery" in tactic_norm:
        sensor = "FIREWALL" if "reconnaissance" in tactic_norm else "IDS"
        severity = 5
    elif "initial-access" in tactic_norm:
        sensor = "IDS"
        dst_port = 443
        severity = 8
    elif "command-and-control" in tactic_norm or "exfiltration" in tactic_norm:
        sensor = "NDR"
        dst_port = 443
        severity = 8
    elif "lateral-movement" in tactic_norm:
        sensor = "FIREWALL"
        dst_port = 445
        severity = 8

    return {
        "sensor": sensor,
        "signature": sig,
        "dst_port": dst_port,
        "protocol": protocol,
        "severity": severity,
        "tactic": tactic_norm or "unknown",
        "technique_name": technique_name or technique_id,
    }


def _extract_external_id(attack_pattern: dict) -> Optional[str]:
    for ref in attack_pattern.get("external_references", []) or []:
        if ref.get("source_name") in ("mitre-attack", "mitre-attack-enterprise"):
            ext = ref.get("external_id")
            if ext and ext.startswith("T"):
                return ext
    return None


def _tactic_from_pattern(attack_pattern: dict) -> str:
    phases = attack_pattern.get("kill_chain_phases", []) or []
    for phase in phases:
        name = (phase.get("phase_name") or "").lower()
        if name in TACTIC_RANK:
            return name
    # fallback: return first phase name or unknown
    if phases:
        return (phases[0].get("phase_name") or "unknown").lower()
    return "unknown"


def load_stix_bundle(path: str | Path) -> dict:
    path = Path(path)
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def extract_attack_chains(bundle: dict, max_chains: Optional[int] = None) -> List[AttackChain]:
    """Extract ordered ATT&CK technique chains from a STIX 2.1 bundle.

    Uses intrusion-set and campaign objects plus 'uses' relationships to attack-patterns.
    Orders techniques by kill-chain tactic progression (TACTIC_ORDER), with stable tiebreakers.
    """
    objects = bundle.get("objects", []) or []
    by_id: Dict[str, dict] = {obj.get("id"): obj for obj in objects if obj.get("id")}

    attack_patterns: Dict[str, dict] = {
        oid: obj for oid, obj in by_id.items() if obj.get("type") == "attack-pattern"
    }

    # Map source (intrusion-set/campaign) -> list of attack-pattern ids via 'uses' relationships
    uses: Dict[str, List[str]] = {}
    for obj in objects:
        if obj.get("type") != "relationship":
            continue
        if (obj.get("relationship_type") or "").lower() != "uses":
            continue
        src = obj.get("source_ref")
        tgt = obj.get("target_ref")
        if not src or not tgt:
            continue
        if tgt in attack_patterns and (by_id.get(src, {}).get("type") in ("intrusion-set", "campaign")):
            uses.setdefault(src, []).append(tgt)

    chains: List[AttackChain] = []
    for src_id, pattern_ids in uses.items():
        src_obj = by_id.get(src_id, {})
        source_type = src_obj.get("type", "unknown")
        name = src_obj.get("name") or src_id

        steps: List[TechniqueStep] = []
        seen: set[str] = set()
        for pid in pattern_ids:
            pat = attack_patterns.get(pid)
            if not pat:
                continue
            tech_id = _extract_external_id(pat) or pat.get("name", pid)
            if tech_id in seen:
                continue
            seen.add(tech_id)
            tech_name = pat.get("name") or tech_id
            tactic = _tactic_from_pattern(pat)
            telemetry = technique_to_telemetry(tech_id, tech_name, tactic)
            steps.append(
                TechniqueStep(
                    technique_id=tech_id,
                    technique_name=tech_name,
                    tactic=tactic,
                    description=(pat.get("description") or "")[:300],
                    sensor=telemetry["sensor"],
                    signature_template=telemetry["signature"],
                )
            )

        # Order by kill-chain tactic progression, then technique id for determinism.
        steps.sort(key=lambda s: (TACTIC_RANK.get(s.tactic, 99), s.technique_id))

        if len(steps) >= 2:
            chains.append(AttackChain(source_id=src_id, name=name, source_type=source_type, steps=steps))

    # Deterministic ordering
    chains.sort(key=lambda c: (c.source_type, c.name, c.source_id))
    if max_chains is not None:
        chains = chains[:max_chains]
    return chains


def build_synthetic_attack_chains() -> List[AttackChain]:
    """Built-in synthetic chains covering common intrusion archetypes.

    Used when no STIX bundle is available, and also useful for tests/demos.
    """
    defs = [
        ("synthetic-web-intrusion", "Web Exploit to Exfiltration", "synthetic", [
            ("T1595", "Active Scanning", "reconnaissance"),
            ("T1190", "Exploit Public-Facing Application", "initial-access"),
            ("T1505.003", "Web Shell", "persistence"),
            ("T1059", "Command and Scripting Interpreter", "execution"),
            ("T1082", "System Information Discovery", "discovery"),
            ("T1003", "OS Credential Dumping", "credential-access"),
            ("T1021.002", "SMB/Windows Admin Shares", "lateral-movement"),
            ("T1071.001", "Web Protocols", "command-and-control"),
            ("T1041", "Exfiltration Over C2 Channel", "exfiltration"),
        ]),
        ("synthetic-phishing", "Phishing to C2 Beaconing", "synthetic", [
            ("T1566.001", "Spearphishing Attachment", "initial-access"),
            ("T1059.001", "PowerShell", "execution"),
            ("T1053", "Scheduled Task/Job", "persistence"),
            ("T1082", "System Information Discovery", "discovery"),
            ("T1003", "OS Credential Dumping", "credential-access"),
            ("T1071.001", "Web Protocols", "command-and-control"),
            ("T1041", "Exfiltration Over C2 Channel", "exfiltration"),
        ]),
        ("synthetic-remote-service", "Remote Service Compromise and Lateral Movement", "synthetic", [
            ("T1046", "Network Service Discovery", "discovery"),
            ("T1133", "External Remote Services", "initial-access"),
            ("T1078", "Valid Accounts", "defense-evasion"),
            ("T1018", "Remote System Discovery", "discovery"),
            ("T1021", "Remote Services", "lateral-movement"),
            ("T1105", "Ingress Tool Transfer", "command-and-control"),
            ("T1071.001", "Web Protocols", "command-and-control"),
        ]),
    ]
    chains: List[AttackChain] = []
    for sid, name, stype, steps_def in defs:
        steps = []
        for tid, tname, tactic in steps_def:
            tel = technique_to_telemetry(tid, tname, tactic)
            steps.append(TechniqueStep(
                technique_id=tid,
                technique_name=tname,
                tactic=tactic,
                sensor=tel["sensor"],
                signature_template=tel["signature"],
            ))
        chains.append(AttackChain(source_id=sid, name=name, source_type=stype, steps=steps))
    return chains
