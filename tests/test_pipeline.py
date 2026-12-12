from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

# Ensure project root is importable
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from data.schema.alert_schema import UnifiedAlert
from src.dataset.cti_extractor import build_synthetic_attack_chains, extract_attack_chains
from src.dataset.prompt_builder import build_sft_dataset, format_session_prompt, session_from_chain_steps
from src.ingestion.correlator import correlate_alerts
from src.ingestion.parsers import parse_firewall_log, parse_ids_log, parse_ndr_log


def test_multi_sensor_fusion_parses_and_correlates_bidirectional_host_pair():
    firewall_raw = {
        "timestamp": "2026-12-12T14:02:10Z",
        "src": "198.51.100.23",
        "sport": 51514,
        "dst": "10.0.5.20",
        "dport": 443,
        "proto": "TCP",
        "action": "deny",
        "severity": 6,
        "msg": "Inbound port scan detected against multiple services",
    }
    ids_raw = {
        "timestamp": "2026-12-12T14:09:33Z",
        "rule": {"id": "41001", "level": 12, "description": "Exploit attempt against public-facing web application (RCE payload)"},
        "data": {"srcip": "198.51.100.23", "dstip": "10.0.5.20", "srcport": "51520", "dstport": "443", "proto": "TCP"},
        "agent": {"ip": "10.0.5.20"},
        "id": "ids-001",
    }
    ndr_raw = {
        "ts": "2026-12-12T14:18:45Z",
        "id.orig_h": "10.0.5.20",
        "id.orig_p": 49188,
        "id.resp_h": "198.51.100.23",
        "id.resp_p": 443,
        "proto": "tcp",
        "service": "https",
        "signature": "Suspicious HTTP(S) beaconing to external endpoint (periodic C2 pattern)",
        "bytes_out": 40960,
        "severity": 8,
        "uid": "ndr-001",
    }

    fw = parse_firewall_log(firewall_raw)
    ids = parse_ids_log(ids_raw)
    ndr = parse_ndr_log(ndr_raw)

    assert isinstance(fw, UnifiedAlert)
    assert isinstance(ids, UnifiedAlert)
    assert isinstance(ndr, UnifiedAlert)
    assert fw.sensor == "FIREWALL"
    assert ids.sensor == "IDS"
    assert ndr.sensor == "NDR"

    # All normalize to UTC datetimes
    assert fw.timestamp.tzinfo is not None
    assert ids.timestamp.tzinfo is not None
    assert ndr.timestamp.tzinfo is not None

    sessions = correlate_alerts([fw, ids, ndr], window_minutes=30, slide_minutes=10, min_events_per_window=2)
    assert sessions, "Expected at least one correlated session"

    # Should merge into a single bidirectional host-pair session
    merged = [s for s in sessions if set(s.host_pair) == {"198.51.100.23", "10.0.5.20"}]
    assert merged, "Expected session for the bidirectional host pair"
    target = max(merged, key=lambda s: len(s.alerts))
    assert len(target.alerts) == 3
    assert set(target.sensors) == {"FIREWALL", "IDS", "NDR"}
    # Confirm both directions are present (inbound recon and outbound C2)
    directions = {(a.src_ip, a.dst_ip) for a in target.alerts}
    assert ("198.51.100.23", "10.0.5.20") in directions
    assert ("10.0.5.20", "198.51.100.23") in directions


def test_prompt_determinism_exact_timestamps_aligned_columns_no_json_noise():
    fw = parse_firewall_log({
        "timestamp": "2026-12-12T14:02:10Z",
        "src_ip": "198.51.100.23",
        "src_port": 51514,
        "dst_ip": "10.0.5.20",
        "dst_port": 443,
        "protocol": "TCP",
        "action": "Inbound port scan detected against multiple services",
        "severity": 5,
    })
    ids = parse_ids_log({
        "timestamp": "2026-12-12T14:09:33Z",
        "src_ip": "198.51.100.23",
        "src_port": 51520,
        "dst_ip": "10.0.5.20",
        "dst_port": 443,
        "protocol": "TCP",
        "rule": {"level": 10, "description": "Exploit attempt against public-facing web application (RCE payload)"},
    })
    session = correlate_alerts([fw, ids], window_minutes=30, slide_minutes=10, min_events_per_window=2)[0]

    prompt1 = format_session_prompt(session)
    prompt2 = format_session_prompt(session)

    assert prompt1 == prompt2, "Prompt must be deterministic"
    assert "### Alert Sequence (Window: 2026-12-12T14:02:10Z - 2026-12-12T14:32:10Z UTC)" in prompt1
    assert "[14:02:10] FIREWALL | Src: 198.51.100.23:51514 -> Dst: 10.0.5.20:443 | Event: Inbound port scan detected against multiple services" in prompt1
    assert "[14:09:33] IDS      | Src: 198.51.100.23:51520 -> Dst: 10.0.5.20:443 | Event: Exploit attempt against public-facing web application (RCE payload)" in prompt1
    assert "### Task" in prompt1
    assert "Predict the next 3 most likely MITRE ATT&CK techniques" in prompt1
    # No raw JSON noise in prompt
    assert "{" not in prompt1
    assert "}" not in prompt1
    assert '"timestamp"' not in prompt1


def test_cti_dataset_integrity_parses_stix_and_generates_leak_free_pairs(tmp_path: Path):
    # Minimal synthetic STIX 2.1 bundle (intrusion-set + attack-patterns + uses relationships)
    bundle = {
        "type": "bundle",
        "id": "bundle--00000000-0000-0000-0000-000000000001",
        "objects": [
            {
                "type": "intrusion-set",
                "id": "intrusion-set--11111111-1111-1111-1111-111111111111",
                "name": "Test Intrusion Set",
            },
            {
                "type": "campaign",
                "id": "campaign--22222222-2222-2222-2222-222222222222",
                "name": "Test Campaign",
            },
            {
                "type": "attack-pattern",
                "id": "attack-pattern--a0000000-0000-0000-0000-000000000001",
                "name": "Active Scanning",
                "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "reconnaissance"}],
                "external_references": [{"source_name": "mitre-attack", "external_id": "T1595"}],
            },
            {
                "type": "attack-pattern",
                "id": "attack-pattern--a0000000-0000-0000-0000-000000000002",
                "name": "Exploit Public-Facing Application",
                "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "initial-access"}],
                "external_references": [{"source_name": "mitre-attack", "external_id": "T1190"}],
            },
            {
                "type": "attack-pattern",
                "id": "attack-pattern--a0000000-0000-0000-0000-000000000003",
                "name": "Command and Scripting Interpreter",
                "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}],
                "external_references": [{"source_name": "mitre-attack", "external_id": "T1059"}],
            },
            {
                "type": "attack-pattern",
                "id": "attack-pattern--a0000000-0000-0000-0000-000000000004",
                "name": "Web Protocols",
                "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "command-and-control"}],
                "external_references": [{"source_name": "mitre-attack", "external_id": "T1071.001"}],
            },
            # Relationships (uses)
            {"type": "relationship", "relationship_type": "uses", "source_ref": "intrusion-set--11111111-1111-1111-1111-111111111111", "target_ref": "attack-pattern--a0000000-0000-0000-0000-000000000003"},
            {"type": "relationship", "relationship_type": "uses", "source_ref": "intrusion-set--11111111-1111-1111-1111-111111111111", "target_ref": "attack-pattern--a0000000-0000-0000-0000-000000000001"},
            {"type": "relationship", "relationship_type": "uses", "source_ref": "intrusion-set--11111111-1111-1111-1111-111111111111", "target_ref": "attack-pattern--a0000000-0000-0000-0000-000000000004"},
            {"type": "relationship", "relationship_type": "uses", "source_ref": "intrusion-set--11111111-1111-1111-1111-111111111111", "target_ref": "attack-pattern--a0000000-0000-0000-0000-000000000002"},
            # Campaign uses (separate chain)
            {"type": "relationship", "relationship_type": "uses", "source_ref": "campaign--22222222-2222-2222-2222-222222222222", "target_ref": "attack-pattern--a0000000-0000-0000-0000-000000000002"},
            {"type": "relationship", "relationship_type": "uses", "source_ref": "campaign--22222222-2222-2222-2222-222222222222", "target_ref": "attack-pattern--a0000000-0000-0000-0000-000000000003"},
            {"type": "relationship", "relationship_type": "uses", "source_ref": "campaign--22222222-2222-2222-2222-222222222222", "target_ref": "attack-pattern--a0000000-0000-0000-0000-000000000004"},
        ],
    }

    chains = extract_attack_chains(bundle)
    assert len(chains) == 2
    names = {c.name for c in chains}
    assert "Test Intrusion Set" in names
    assert "Test Campaign" in names

    # Intrusion set should be ordered by kill-chain tactic progression
    intrusion = next(c for c in chains if c.name == "Test Intrusion Set")
    ordered_ids = [s.technique_id for s in intrusion.steps]
    assert ordered_ids == ["T1595", "T1190", "T1059", "T1071.001"]

    # Build SFT pairs
    out = tmp_path / "sft.jsonl"
    records = build_sft_dataset(chains, out)
    assert out.exists()
    assert len(records) > 0

    # Validate record structure and prefix-to-next-step semantics
    for rec in records:
        assert "prompt" in rec and "completion" in rec
        assert "k" in rec and "n_steps" in rec
        assert rec["k"] >= 2
        assert rec["k"] < rec["n_steps"]
        # Completion must contain the observed lifecycle and predictions
        assert "observed_lifecycle" in rec["completion"]
        assert "predicted_next_techniques" in rec["completion"]
        # Ground-truth next step (rank 1) should be present in completion JSON
        completion = rec["completion"]
        assert '"rank": 1' in completion

    # Leakage-free split by campaign/source (not random window shuffle)
    by_source = {}
    for r in records:
        by_source.setdefault(r["source_chain"], []).append(r)
    # Simulate campaign-level split: hold out one whole source
    held_out_source = "campaign--22222222-2222-2222-2222-222222222222"
    train = [r for r in records if r["source_chain"] != held_out_source]
    val = [r for r in records if r["source_chain"] == held_out_source]
    assert train and val
    train_sources = {r["source_chain"] for r in train}
    val_sources = {r["source_chain"] for r in val}
    assert train_sources.isdisjoint(val_sources), "Train/val split must not leak by source/campaign"

    # Also verify on-disk JSONL is valid
    lines = out.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == len(records)
    for line in lines:
        obj = json.loads(line)
        assert obj["prompt"]
        assert obj["completion"]


def test_chat_template_and_tokenizer_compatibility_no_hardcoded_gemma_tokens():
    # Verify the training script uses tokenizer.apply_chat_template and does not hardcode Gemma tokens.
    source = (ROOT / "src" / "training" / "train_qlora.py").read_text(encoding="utf-8")
    assert "apply_chat_template" in source
    assert "DataCollatorForCompletionOnlyLM" in source
    # No hardcoded Gemma turn markers
    forbidden = ["<start_of_turn>", "<end_of_turn>", "gemma"]
    lower = source.lower()
    for token in forbidden:
        assert token.lower() not in lower, f"Found hardcoded Gemma token/pattern: {token}"

    # Functional check: format_chat_example uses tokenizer.apply_chat_template
    from src.training.train_qlora import format_chat_example

    class FakeTokenizer:
        def __init__(self):
            self.calls = []

        def apply_chat_template(self, messages, tokenize=False, add_generation_prompt=False):
            self.calls.append({
                "messages": messages,
                "tokenize": tokenize,
                "add_generation_prompt": add_generation_prompt,
            })
            # ChatML-style output (representative of SYLink-compatible tokenizers)
            parts = []
            for m in messages:
                parts.append(f"<|im_start|>{m['role']}\n{m['content']}<|im_end|>")
            return "\n".join(parts)

    tok = FakeTokenizer()
    example = {
        "system": "SYS",
        "prompt": "USER PROMPT",
        "completion": "ASSISTANT COMPLETION",
    }
    rendered = format_chat_example(example, tok)
    assert len(tok.calls) == 1
    assert tok.calls[0]["tokenize"] is False
    assert tok.calls[0]["add_generation_prompt"] is False
    msgs = tok.calls[0]["messages"]
    assert msgs[0]["role"] == "system" and msgs[0]["content"] == "SYS"
    assert msgs[1]["role"] == "user" and msgs[1]["content"] == "USER PROMPT"
    assert msgs[2]["role"] == "assistant" and msgs[2]["content"] == "ASSISTANT COMPLETION"
    assert "<|im_start|>assistant" in rendered
    assert "ASSISTANT COMPLETION" in rendered


def test_end_to_end_dry_run_analyze_returns_valid_json():
    # Use mock engine via environment so no real model is required.
    os.environ["LANCE_MOCK"] = "1"
    try:
        from fastapi.testclient import TestClient
        from src.inference.webhook_server import create_app

        app = create_app(config_path=ROOT / "config" / "config.yaml")
        client = TestClient(app)

        payload = {
            "alerts": [
                {
                    "sensor": "FIREWALL",
                    "timestamp": "2026-12-12T14:02:10Z",
                    "src_ip": "198.51.100.23",
                    "src_port": 51514,
                    "dst_ip": "10.0.5.20",
                    "dst_port": 443,
                    "protocol": "TCP",
                    "action": "Inbound port scan detected against multiple services",
                    "severity": 5,
                },
                {
                    "sensor": "IDS",
                    "timestamp": "2026-12-12T14:09:33Z",
                    "rule": {"level": 12, "description": "Exploit attempt against public-facing web application (RCE payload)"},
                    "data": {"srcip": "198.51.100.23", "dstip": "10.0.5.20", "srcport": "51520", "dstport": "443", "proto": "TCP"},
                },
                {
                    "sensor": "NDR",
                    "timestamp": "2026-12-12T14:18:45Z",
                    "id.orig_h": "10.0.5.20",
                    "id.orig_p": 49188,
                    "id.resp_h": "198.51.100.23",
                    "id.resp_p": 443,
                    "proto": "tcp",
                    "signature": "Suspicious HTTP(S) beaconing to external endpoint (periodic C2 pattern)",
                    "bytes_out": 40960,
                    "severity": 8,
                },
            ]
        }

        resp = client.post("/analyze", json=payload)
        assert resp.status_code == 200, resp.text
        data = resp.json()

        # Validate top-level shape
        assert "session_id" in data
        assert data["backbone_model"] == "SYLink-8B-LANCE"
        assert isinstance(data["window_utc"], list) and len(data["window_utc"]) == 2
        assert set(data["sensors_correlated"]) == {"FIREWALL", "IDS", "NDR"}

        # Retrospective kill chain
        assert isinstance(data["retrospective_kill_chain"], list)
        assert len(data["retrospective_kill_chain"]) >= 1
        for item in data["retrospective_kill_chain"]:
            assert "technique_id" in item
            assert "technique_name" in item

        # Predicted next techniques
        assert isinstance(data["predicted_next_techniques"], list)
        assert len(data["predicted_next_techniques"]) == 3
        ranks = [p["rank"] for p in data["predicted_next_techniques"]]
        assert ranks == [1, 2, 3]
        for p in data["predicted_next_techniques"]:
            assert p["technique_id"].startswith("T")
            assert p["technique_name"]
            assert p["confidence"] in {"High", "Medium", "Low"}

        # Ensure it's JSON-serializable (already is) and contains both required keys
        json.dumps(data)
    finally:
        os.environ.pop("LANCE_MOCK", None)
