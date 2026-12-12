# LANCE (SYLink 8B Edition)

LANCE (**Lifecycle Analysis with Neural Correlation Engine**) is a local-first SOC pipeline for:

1. **Retrospective reconstruction**: map multi-sensor alerts to MITRE ATT&CK techniques.
2. **Proactive prediction**: predict the next 3 likely MITRE ATT&CK techniques.

This implementation follows the provided SYLink 8B specification and uses:
- Multi-sensor ingestion (Firewall / IDS / NDR)
- Time-aligned bidirectional host-pair correlation
- CTI-grounded (MITRE ATT&CK STIX) SFT dataset generation
- QLoRA fine-tuning hooks for `sylink/sylink-8b`
- Local inference via Ollama (default) or Hugging Face/PEFT
- FastAPI webhook for SOC ingestion/analysis

## Reference / Citation

This project is based on the architecture described in:

> Ying-Dar Lin et al., *"LLM-Driven Alert Correlation and Lifecycle Prediction With Threat Intelligence for Attack Forensics,"* IEEE, 2026.

If you use or adapt this implementation in academic work, please cite the original paper.

## Project Layout

```text
.
├── config/config.yaml                 # Correlation, model, training, inference settings
├── data/
│   ├── raw/                           # Raw logs / STIX bundles (input)
│   ├── processed/                     # Generated JSONL SFT datasets
│   └── schema/alert_schema.py         # UnifiedAlert Pydantic schema
├── src/
│   ├── ingestion/                     # Parsers + source mappers + sliding-window correlator
│   ├── dataset/                       # CTI extraction + prompt/SFT builder
│   ├── training/                      # QLoRA train + GGUF export helpers
│   └── inference/                     # LANCE engine + FastAPI webhook
├── tests/test_pipeline.py             # Acceptance tests
├── Modelfile                          # Ollama model definition
└── requirements.txt
```

## Prerequisites

- Python 3.10+ (3.11 recommended)
- OS: Linux, macOS, or Windows (the Python pipeline is cross-platform)
- For API/dry-run/tests: packages in `requirements.txt` (core: `pydantic`, `pyyaml`, `fastapi`, `httpx`, `pytest`)
- For training/export (optional, GPU recommended):
  - `torch`, `transformers`, `datasets`, `peft`, `trl`, `bitsandbytes`, `accelerate`
  - SYLink 8B base model access (HF path or local checkpoint)
  - `llama.cpp` (for GGUF conversion/quantization)
- For local inference (default backend): [Ollama](https://ollama.com/) running locally

> Linux note: QLoRA training is typically easiest on Linux with an NVIDIA CUDA GPU. `bitsandbytes` has the best support on Linux.

## Platform Options (Training/Inference)

### Local machine with NVIDIA GPU (recommended for training)

Best for full QLoRA training + local inference.

1. Install Python 3.10+ and NVIDIA drivers/CUDA-compatible PyTorch.
2. Clone/copy this project and install deps (`pip install -r requirements.txt`).
3. Ensure the SYLink 8B base model is available (`config/config.yaml` -> `model.base_model_id`, default `sylink/sylink-8b`) or download it locally.
4. Generate SFT data (Section 2), then run training (Section 3).
5. (Optional) Merge/export GGUF and run Ollama locally (Sections 4-5).

Tip: 12GB+ VRAM is recommended for 4-bit QLoRA training; 8GB+ VRAM/RAM can work for quantized inference.

### Google Colab (GPU)

Useful for training/export when you don't have a local GPU. Colab is not ideal for long-running Ollama webhooks, but it works well for dataset generation, QLoRA training, and GGUF export.

1. Create a Colab notebook with a GPU runtime (Runtime -> Change runtime type -> GPU).
2. Upload/clone this repo into Colab (or mount Google Drive).
3. Install dependencies:

```bash
!pip -q install -r requirements.txt
```

4. (If needed) authenticate to Hugging Face for model download:

```python
# from huggingface_hub import login
# login("YOUR_HF_TOKEN")
```

5. Generate dataset and run training (use the Python snippet from Section 2, or a quick notebook cell):

```python
from src.dataset.cti_extractor import build_synthetic_attack_chains
from src.dataset.prompt_builder import build_sft_dataset

chains = build_synthetic_attack_chains()
build_sft_dataset(chains, "data/processed/sft_train.jsonl")
```

```bash
!python -m src.training.train_qlora --config config/config.yaml --train-file data/processed/sft_train.jsonl --eval-file data/processed/sft_eval.jsonl
```

6. Export/merge (Section 4). If using `llama.cpp` in Colab, clone/build it in the runtime first and pass `--llama-cpp-dir`.
7. Download the resulting adapter/GGUF from Colab (or save to Google Drive) for local Ollama deployment.

### Local machine (CPU-only / no training GPU)

Use this for development, parsing/correlation, dataset generation, and API dry-runs.

- You can run tests and the mock webhook without a GPU/model (`LANCE_MOCK=1`).
- Real training on CPU is not practical for SYLink 8B.
- For real inference without a local NVIDIA GPU, prefer a prebuilt GGUF + Ollama on a capable machine, or train in Colab and deploy the quantized model locally.

## Setup

From the project root:

### Linux / macOS (bash/zsh)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### Windows (PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

(If you only want to run tests/dry-run, installing the core packages is sufficient.)

## Configuration

Edit `config/config.yaml` to control:

- `correlation.*`: window size, slide interval, min events, grouping keys
- `model.*`: base model (`sylink/sylink-8b`), QLoRA/training params
- `inference.*`: backend (`ollama` / `transformers`), Ollama URL/model, decoding params

Useful environment variables:
- `LANCE_CONFIG`: path to config YAML (default: `config/config.yaml`)
- `LANCE_MOCK=1`: force mock inference (no model required; useful for dry-run/tests)
  - Linux/macOS: `export LANCE_MOCK=1`
  - Windows (PowerShell): `$env:LANCE_MOCK="1"`

## 1) Ingest & Correlate Alerts (Python)

The parsers normalize raw sensor logs into a common `UnifiedAlert` schema, and the correlator merges them into bidirectional host-pair sessions.

```python
from src.ingestion.parsers import parse_firewall_log, parse_ids_log, parse_ndr_log
from src.ingestion.correlator import correlate_alerts

alerts = [
    parse_firewall_log({...}),
    parse_ids_log({...}),
    parse_ndr_log({...}),
]

sessions = correlate_alerts(alerts, window_minutes=30, slide_minutes=10, min_events_per_window=2)
for s in sessions:
    print(s.session_id, s.sensors, len(s.alerts))
```

Notes:
- Correlation groups by bidirectional host pair (`src_ip`, `dst_ip`) so inbound and outbound traffic stay in the same session.
- Windows are overlapping (default 30 min window, 10 min slide).

### Source-specific mapper helpers

For common sources, use `src/ingestion/mappers.py` to convert source records into `UnifiedAlert` objects (or use `source`/`log_source` in API payloads).

Supported mappers (accept **structured dicts** and, for common formats, **raw log lines**):
- `map_juniper_srx340_log(record_or_line)` (aliases: `juniper_srx`, `srx340`) — parses SRX RT_FLOW-style key/value syslog lines
- `map_ufw_log(record_or_line)` (+ `parse_ufw_line()`) — parses raw UFW kernel/syslog lines
- `map_fail2ban_log(record_or_line)` (+ `parse_fail2ban_line()`) — parses Fail2ban action lines (`Ban`/`Unban`/`Found`)
- `map_modsecurity_log(record_or_line)` — parses ModSecurity JSON audit/event lines (best effort)
- `map_nginx_log(record_or_line)` — parses Nginx combined access-log lines (best used on pre-filtered security events)
- `map_iis_log(record_or_line, fields=None)` (+ `parse_iis_w3c_line()`) — parses IIS W3C lines (pass `#Fields` for accuracy)
- `map_laravel_log(record_or_line)` — parses Laravel JSON lines or `[env.LEVEL]` text lines
- `map_django_log(record_or_line)` — parses Django/Python JSON or text log lines
- `map_log(source, record_or_line)` dispatcher

Example (structured dicts):

```python
from src.ingestion.mappers import (
    map_juniper_srx340_log, map_ufw_log, map_fail2ban_log,
    map_modsecurity_log, map_nginx_log, map_iis_log, map_laravel_log, map_django_log,
)
from src.ingestion.correlator import correlate_alerts

alerts = [
    map_juniper_srx340_log({
        "timestamp": "2026-12-12T14:00:10Z", "src_ip": "198.51.100.23", "src_port": 51514,
        "dst_ip": "10.0.5.20", "dst_port": 22, "protocol": "TCP",
        "action": "RT_FLOW_SESSION_DENY", "policy": "untrust-to-trust", "reason": "policy deny"
    }),
    map_modsecurity_log({
        "timestamp": "2026-12-12T14:09:33Z", "src_ip": "198.51.100.23", "dst_ip": "10.0.5.20",
        "dst_port": 443, "method": "POST", "uri": "/login", "rule_id": "942100",
        "message": "SQL Injection Attempt", "severity": 2
    }),
    map_django_log({
        "timestamp": "2026-12-12T14:10:00Z", "remote_addr": "198.51.100.23", "host_ip": "10.0.5.20",
        "levelname": "WARNING", "message": "Repeated login failures", "path": "/admin/login/", "method": "POST", "status_code": 401
    }),
]

sessions = correlate_alerts(alerts, window_minutes=30, slide_minutes=10, min_events_per_window=2)
```

Example (raw log lines, best-effort):

```python
from src.ingestion.mappers import (
    map_juniper_srx340_log, map_ufw_log, map_fail2ban_log,
    map_nginx_log, map_iis_log, map_laravel_log, map_django_log,
)

alerts = [
    map_juniper_srx340_log("2026-12-12T14:02:10Z RT_FLOW_SESSION_DENY src=198.51.100.23 dst=10.0.5.20 src-port=51514 dst-port=22 protocol=tcp policy-name=untrust-to-trust"),
    map_ufw_log("Dec 12 14:02:10 host kernel: [UFW BLOCK] IN=eth0 SRC=198.51.100.23 DST=10.0.5.20 PROTO=TCP SPT=51514 DPT=22"),
    map_fail2ban_log("2026-12-12 14:10:00,123 fail2ban.actions [sshd] Ban 198.51.100.23"),
    map_nginx_log('198.51.100.23 - - [12/Dec/2026:14:09:33 +0000] "POST /login HTTP/1.1" 401 123 "-" "Mozilla/5.0"'),
    map_iis_log("2026-12-12 14:09:33 10.0.5.20 POST /login.aspx - 443 - 198.51.100.23 Mozilla/5.0 401 0 0 15"),
    map_laravel_log("[2026-12-12 14:10:00] production.WARNING: Auth failure burst for 198.51.100.23"),
    map_django_log("WARNING 2026-12-12 14:10:00 django.security Repeated login failures from 198.51.100.23"),
]
```

Notes for these sources:
- **Juniper SRX340 / UFW**: map as `FIREWALL` events (deny/block/probe/scan).
- **ModSecurity / Fail2ban / Nginx / IIS / Laravel / Django**: usually map as `IDS`-style security events.
- **Nginx/IIS/Laravel/Django**: feed pre-filtered security events (auth failures, WAF hits, suspicious requests, exploit traces), not raw verbose access logs.

## 2) Build CTI-Grounded SFT Data

### Option A: From a MITRE ATT&CK STIX 2.1 bundle

Place `enterprise-attack.json` (or another STIX bundle) in `data/raw/`, then:

```python
from src.dataset.cti_extractor import load_stix_bundle, extract_attack_chains
from src.dataset.prompt_builder import build_sft_dataset

bundle = load_stix_bundle("data/raw/enterprise-attack.json")
chains = extract_attack_chains(bundle)  # ordered by ATT&CK kill-chain tactic progression
records = build_sft_dataset(chains, "data/processed/sft_train.jsonl")
print(f"Generated {len(records)} SFT pairs")
```

### Option B: Quick synthetic dataset (no STIX file required)

```python
from src.dataset.cti_extractor import build_synthetic_attack_chains
from src.dataset.prompt_builder import build_sft_dataset

chains = build_synthetic_attack_chains()
records = build_sft_dataset(chains, "data/processed/sft_sample.jsonl")
print(f"Generated {len(records)} SFT pairs")
```

Each record contains:
- `prompt`: deterministic alert-sequence narrative
- `completion`: structured JSON + Markdown forensic report (`observed_lifecycle` + `predicted_next_techniques`)
- metadata (`source_chain`, `k`, `n_steps`) for campaign-level train/val splitting (prevents leakage)

## 3) Fine-Tune SYLink 8B (QLoRA)

Prepare train/eval JSONL files (split by intrusion campaign/source, not random window shuffle), then run:

```powershell
python -m src.training.train_qlora --config config/config.yaml --train-file data/processed/sft_train.jsonl --eval-file data/processed/sft_eval.jsonl
```

What the script does:
- Loads SYLink 8B in 4-bit NF4 (QLoRA)
- Applies the tokenizer's native chat template (`apply_chat_template`)
- Computes loss on assistant response tokens only
- Applies LoRA to attention + MLP projection modules
- Saves adapter to `./models/lance-sylink-8b-lora` (or config `output_dir`)

## 4) Merge + Export GGUF + Create Ollama Model

### Merge adapter and export (requires `llama.cpp`)

Linux/macOS (bash):

```bash
python -m src.training.export_gguf \
  --base-model sylink/sylink-8b \
  --adapter-dir ./models/lance-sylink-8b-lora \
  --merged-dir ./models/lance-sylink-8b-merged \
  --llama-cpp-dir ../llama.cpp \
  --gguf-out ./models/lance-sylink-8b-q4_k_m.gguf \
  --write-modelfile
```

Windows (PowerShell):

```powershell
python -m src.training.export_gguf `
  --base-model sylink/sylink-8b `
  --adapter-dir ./models/lance-sylink-8b-lora `
  --merged-dir ./models/lance-sylink-8b-merged `
  --llama-cpp-dir ../llama.cpp `
  --gguf-out ./models/lance-sylink-8b-q4_k_m.gguf `
  --write-modelfile
```

### Build the Ollama model

```powershell
ollama create lance-sylink:8b -f Modelfile
```

The provided `Modelfile` defaults to the local GGUF (`FROM ./models/lance-sylink-8b-q4_k_m.gguf`).  
For a zero-training bootstrap (base SYLink prompt-layer only), edit `Modelfile` to use:

```dockerfile
FROM sylink/sylink:8b
```

## 5) Run the Webhook / Inference API

### Dry-run (no Ollama/model required)

Linux/macOS:

```bash
export LANCE_MOCK=1
python -m src.inference.webhook_server
```

Windows (PowerShell):

```powershell
$env:LANCE_MOCK="1"
python -m src.inference.webhook_server
```

### Real inference (Ollama backend)

1. Ensure Ollama is running and the model exists (`lance-sylink:8b`).
2. Confirm `config/config.yaml` uses `inference.backend: "ollama"`.
3. Start the API:

```bash
python -m src.inference.webhook_server
```

The server starts on `http://localhost:8000` by default.

## API Usage

### `POST /analyze` (batch analysis)

Sends a batch of raw multi-sensor alerts, correlates them, prompts LANCE, and returns structured JSON.

Linux/macOS (curl):

```bash
curl -X POST http://localhost:8000/analyze \
  -H "Content-Type: application/json" \
  -d '{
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
        "severity": 5
      },
      {
        "sensor": "IDS",
        "timestamp": "2026-12-12T14:09:33Z",
        "rule": {"level": 12, "description": "Exploit attempt against public-facing web application (RCE payload)"},
        "data": {"srcip": "198.51.100.23", "dstip": "10.0.5.20", "srcport": "51520", "dstport": "443", "proto": "TCP"}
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
        "severity": 8
      }
    ]
  }'
```

Windows (PowerShell):

```powershell
$body = @{
  alerts = @(
    @{
      sensor="FIREWALL"; timestamp="2026-12-12T14:02:10Z"; src_ip="198.51.100.23"; src_port=51514;
      dst_ip="10.0.5.20"; dst_port=443; protocol="TCP"; action="Inbound port scan detected against multiple services"; severity=5
    },
    @{
      sensor="IDS"; timestamp="2026-12-12T14:09:33Z";
      rule=@{level=12; description="Exploit attempt against public-facing web application (RCE payload)"};
      data=@{srcip="198.51.100.23"; dstip="10.0.5.20"; srcport="51520"; dstport="443"; proto="TCP"}
    },
    @{
      sensor="NDR"; timestamp="2026-12-12T14:18:45Z"; "id.orig_h"="10.0.5.20"; "id.orig_p"=49188;
      "id.resp_h"="198.51.100.23"; "id.resp_p"=443; proto="tcp";
      signature="Suspicious HTTP(S) beaconing to external endpoint (periodic C2 pattern)"; bytes_out=40960; severity=8
    }
  )
} | ConvertTo-Json -Depth 8

Invoke-RestMethod -Method Post -Uri http://localhost:8000/analyze -ContentType "application/json" -Body $body
```

Response includes:
- `session_id`, `window_utc`, `sensors_correlated`
- `retrospective_kill_chain` (mapped ATT&CK techniques)
- `predicted_next_techniques` (top 3 with confidence/justification)

You can also pass a `source` (or `log_source`) field to use the built-in mappers directly, e.g. `"source":"juniper_srx340"`, `"source":"modsecurity"`, `"source":"nginx"`, `"source":"django"`.

### `POST /ingest` (rolling buffer ingestion)

Accepts one alert at a time, stores it in a 60-minute in-memory rolling buffer, and triggers correlation when `severity >= 7`.

```powershell
$alert = @{
  alert = @{
    sensor="IDS"; timestamp="2026-12-12T14:09:33Z";
    rule=@{level=12; description="Exploit attempt against public-facing web application (RCE payload)"};
    data=@{srcip="198.51.100.23"; dstip="10.0.5.20"; srcport="51520"; dstport="443"; proto="TCP"}
  }
} | ConvertTo-Json -Depth 8

Invoke-RestMethod -Method Post -Uri http://localhost:8000/ingest -ContentType "application/json" -Body $alert
```

### `GET /health`

Simple health/status endpoint (backend mode and buffered alert count).

## Testing

Run the acceptance tests:

```powershell
python -m pytest -q tests/test_pipeline.py
```

The tests verify:
- Multi-sensor parsing + bidirectional host-pair correlation
- Deterministic prompt formatting (timestamps/alignment/no raw JSON noise)
- STIX parsing + SFT pair generation + campaign-level split (no leakage)
- Tokenizer/chat-template usage in training code (no hardcoded Gemma tokens)
- End-to-end `/analyze` dry-run (mock backend)

## Notes / Limitations

- The mock backend (`LANCE_MOCK=1`) is deterministic and intended for pipeline validation; use a real SYLink 8B model for meaningful forensic predictions.
- Real QLoRA training and HF inference require GPU-capable dependencies and model weights.
- The webhook buffer is in-memory (process-local) and intended as a lightweight reference implementation. For production, persist alerts and add auth/rate-limiting/observability as needed.