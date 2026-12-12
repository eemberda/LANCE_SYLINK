# LANCE Implementation Specification (SYLink 8B Edition)

**Reference Study:** *"LLM-Driven Alert Correlation and Lifecycle Prediction With Threat Intelligence for Attack Forensics"* (Ying-Dar Lin et al., IEEE, 2026)

**Target Architecture:** **LANCE** (Lifecycle Analysis with Neural Correlation Engine) adapted to **SYLink 8B**

**Target Environment:** Local Linux/macOS/Windows workstation or on-premise SOC server with GPU acceleration (12GB–16GB+ VRAM recommended for 4-bit QLoRA training and FP16/Q4_K_M inference)

---

## 1. System Objective & Architecture Overview

Build an end-to-end, local-first security alert correlation and attack lifecycle prediction pipeline. Instead of a general-purpose foundation model, this implementation leverages **SYLink 8B** (`sylink/sylink:8b`), a domain-specialized 8-billion-parameter cybersecurity LLM pre-trained on MITRE ATT&CK, CVEs, and SOC telemetry.

The system ingests heterogeneous security telemetry (Firewall, Host IDS/SIEM, Network Detection & Response), normalizes events into chronological natural-language narratives, and uses a QLoRA-fine-tuned **SYLink 8B** backbone grounded in Cyber Threat Intelligence (CTI) to perform two tasks simultaneously:

1. **Retrospective Reconstruction:** Map observed multi-sensor alerts to sequential MITRE ATT&CK techniques.
2. **Proactive Lifecycle Prediction:** Predict the top-$3$ most probable next MITRE ATT&CK techniques before lateral movement or exfiltration completes.

### Directory Structure to Generate

Create the following workspace layout:

```text
lance-forensics-sylink/
├── config/
│   └── config.yaml                 # Sliding window sizes, paths, SYLink 8B hyperparameters
├── data/
│   ├── raw/                        # Sample firewall, Wazuh/IDS, NDR logs & STIX CTI JSON
│   ├── processed/                  # Correlated session windows & instruction-tuning JSONL
│   └── schema/
│       └── alert_schema.py         # Pydantic validation schemas for unified alerts
├── src/
│   ├── ingestion/
│   │   ├── parsers.py              # Vendor-specific log normalizers (Firewall, IDS, NDR)
│   │   └── correlator.py           # Time-aligned sliding-window sessionizer
│   ├── dataset/
│   │   ├── cti_extractor.py        # MITRE CTI STIX bundle -> ATT&CK chain parser
│   │   └── prompt_builder.py       # Telemetry-to-narrative formatter & SFT pair generator
│   ├── training/
│   │   ├── train_qlora.py          # PEFT/TRL 4-bit QLoRA fine-tuning script for SYLink 8B
│   │   └── export_gguf.py          # LoRA merge + llama.cpp Q4_K_M quantization helper
│   └── inference/
│       ├── engine.py               # Local inference wrapper (Transformers or Ollama API)
│       └── webhook_server.py       # FastAPI real-time SOC webhook & response formatter
├── tests/
│   └── test_pipeline.py            # End-to-end synthetic alert test suite
├── Modelfile                       # Ollama deployment configuration for sylink-lance:8b
└── requirements.txt                # Pinned Python dependencies
```

---

## 2. Phase 1: Dependencies & Configuration

### Step 2.1: Create `requirements.txt`

Install core libraries for data validation, STIX CTI parsing, 4-bit QLoRA fine-tuning, and FastAPI webhook serving:

```text
pydantic>=2.7.0
pyyaml>=6.0.1
pandas>=2.2.0
stix2>=3.0.1
mitreattack-python>=3.0.0
torch>=2.3.0
transformers>=4.49.0
datasets>=2.19.0
accelerate>=0.30.0
peft>=0.11.0
trl>=0.8.6
bitsandbytes>=0.43.1
fastapi>=0.111.0
uvicorn>=0.30.0
httpx>=0.27.0
pytest>=8.2.0
```

### Step 2.2: Create `config/config.yaml`

Define central parameters tuned for **SYLink 8B** (supporting local Hugging Face weights or Ollama `sylink/sylink:8b`):

```yaml
correlation:
  window_minutes: 30
  slide_minutes: 10
  min_events_per_window: 2
  group_by_keys: ["src_ip", "dst_ip"]

model:
  base_model_id: "sylink/sylink-8b"       # Or local path to SYLink 8B HF checkpoint
  ollama_base_tag: "sylink/sylink:8b"    # Official Ollama tag for base zero-shot / Modelfile
  max_seq_length: 4096
  use_4bit_qlora: true
  lora:
    r: 16
    lora_alpha: 32
    lora_dropout: 0.05
    target_modules:
      - "q_proj"
      - "k_proj"
      - "v_proj"
      - "o_proj"
      - "gate_proj"
      - "up_proj"
      - "down_proj"
  training:
    batch_size: 2
    gradient_accumulation_steps: 8
    learning_rate: 1.5e-4
    num_epochs: 3
    lr_scheduler_type: "cosine"
    warmup_ratio: 0.05
    output_dir: "./models/lance-sylink-8b-lora"

inference:
  backend: "ollama"                      # Options: "ollama" | "transformers"
  ollama_url: "http://localhost:11434/api/generate"
  ollama_model: "lance-sylink:8b"
  temperature: 0.1
  top_p: 0.9
```

---

## 3. Phase 2: Multi-Sensor Ingestion & Time-Aligned Correlation

### Step 3.1: Unified Alert Schema (`data/schema/alert_schema.py`)

Implement a strict Pydantic schema so every sensor type normalizes into identical fields before correlation:

* `timestamp`: `datetime` (UTC ISO-8601)
* `sensor`: `Literal["FIREWALL", "IDS", "NDR"]`
* `src_ip`: `str`
* `src_port`: `Optional[int]`
* `dst_ip`: `str`
* `dst_port`: `Optional[int]`
* `protocol`: `Optional[str]`
* `signature`: `str` (Concise human-readable event summary)
* `severity`: `int` (Normalized 1–10 scale)
* `raw_id`: `Optional[str]`

### Step 3.2: Vendor Log Normalizers (`src/ingestion/parsers.py`)

Implement parser functions that strip noisy vendor metadata and extract core forensic signals:

1. `parse_firewall_log(record: dict) -> UnifiedAlert`: Parses perimeter firewall logs (e.g., Juniper SRX, Palo Alto, SYLink Box/Pro, iptables/pfSense) extracting denied/screened flows, port scans, and SYN flood events.
2. `parse_ids_log(record: dict) -> UnifiedAlert`: Parses Wazuh / Suricata / Snort JSON alerts (`rule.description`, `agent.ip`, `data.srcip`, `data.dstip`).
3. `parse_ndr_log(record: dict) -> UnifiedAlert`: Parses Zeek / DPI / NDR flow anomaly alerts (e.g., anomalous outbound byte spikes, beaconing intervals, unusual TLS SNI/JA3).

### Step 3.3: Sliding-Window Session Correlator (`src/ingestion/correlator.py`)

Implement `correlate_alerts(alerts: list[UnifiedAlert], window_minutes: int) -> list[AlertSession]`:

1. Sort all alerts strictly ascending by `timestamp`.
2. Group alerts into bidirectional host-pair sessions (`frozenset({src_ip, dst_ip})`) or pivot around internal victim hosts so inbound reconnaissance (`attacker -> victim`) and outbound C2 callbacks (`victim -> attacker`) remain in the **same** session window.
3. Slice each host-pair stream into overlapping windows of `window_minutes` (default 30 min).
4. Filter out windows with fewer than `min_events_per_window` or windows containing only a single sensor if multi-sensor context is available.

---

## 4. Phase 3: CTI Semantic Grounding & Prompt Engineering

### Step 4.1: MITRE CTI Sequence Extractor (`src/dataset/cti_extractor.py`)

The LANCE study proves that training on raw telemetry alone yields ~27.8% prediction accuracy, whereas grounding training sequences in CTI attack chains boosts accuracy to ~64.8%. Because SYLink 8B already possesses strong baseline cybersecurity vocabulary (MITRE ATT&CK and CVE concepts), CTI sequence grounding specifically calibrates its **temporal transition probabilities** across multi-stage campaigns:

1. Parse `intrusion-set` and `campaign` objects from MITRE ATT&CK Enterprise STIX 2.1 (`enterprise-attack.json`) along with `relationship` objects (`uses` -> `attack-pattern`).
2. Order extracted `attack-pattern` techniques (`Txxxx` / `Txxxx.xxx`) according to the MITRE ATT&CK kill-chain tactic progression:
   `Reconnaissance -> Resource Development -> Initial Access -> Execution -> Persistence -> Privilege Escalation -> Defense Evasion -> Credential Access -> Discovery -> Lateral Movement -> Collection -> Command and Control -> Exfiltration -> Impact`.
3. Map each ATT&CK technique to realistic multi-sensor telemetry templates (Firewall, IDS, NDR signatures) so synthetic and semi-synthetic training windows mirror real-world kill chains.

### Step 4.2: Structured Telemetry-to-Narrative Builder (`src/dataset/prompt_builder.py`)

Implement `format_session_prompt(session: AlertSession) -> str` using this deterministic template:

```text
### Alert Sequence (Window: {start_utc} - {end_utc} UTC)
[{HH:MM:SS}] {SENSOR:<8} | Src: {src_ip}:{src_port} -> Dst: {dst_ip}:{dst_port} | Event: {signature}
...

### Task
Analyze the multi-sensor alert sequence above.
1. Reconstruct the observed attack lifecycle by mapping each event to its MITRE ATT&CK Technique ID and Name.
2. Predict the next 3 most likely MITRE ATT&CK techniques the adversary will execute, ranked by probability, with brief forensic justification.
```

Implement `build_sft_dataset(attack_chains: list[AttackChain], output_jsonl: str)`:

* For a chain of $N$ ordered steps ($N \ge 3$), generate sliding prefix samples for $k \in [2, N-1]$:
  * **Input (`prompt`):** Formatted alert sequence for steps $1 \dots k$.
  * **Target (`completion`):** Structured JSON + Markdown forensic report containing:
    * `observed_lifecycle`: Step-by-step mapping of alerts $1 \dots k$ to `T-IDs`.
    * `predicted_next_techniques`: Ground-truth step $k+1$ (ranked #1) plus 2 semantically adjacent CTI-plausible techniques from the same tactic transition graph.
* Generate **1,500–3,000** diverse training pairs across common intrusion archetypes (e.g., Web Exploit -> Webshell -> Discovery -> Lateral Movement; Phishing -> PowerShell -> Credential Dumping -> C2 Beaconing).

---

## 5. Phase 4: QLoRA Fine-Tuning & Quantization (SYLink 8B)

### Step 5.1: QLoRA Fine-Tuning Script (`src/training/train_qlora.py`)

Implement supervised fine-tuning using Hugging Face `transformers`, `peft`, and `trl.SFTTrainer`:

1. Load the SYLink 8B base checkpoint in **4-bit NF4** (`BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_quant_type="nf4", bnb_4bit_compute_dtype=torch.bfloat16)`) so training fits comfortably within 12GB–16GB VRAM.
2. Format each record using `tokenizer.apply_chat_template(...)` (automatically matching SYLink 8B's native ChatML / Llama-3 instruction tokens) with a system prompt defining the LANCE forensic role.
3. Compute cross-entropy loss **only** on assistant response tokens (`DataCollatorForCompletionOnlyLM` bound to the tokenizer's assistant header).
4. Apply LoRA config from `config/config.yaml` (`r=16`, `lora_alpha=32`, all attention and MLP projections).
5. Save the trained adapter weights to `./models/lance-sylink-8b-lora`.

### Step 5.2: Merge, GGUF Quantization & Ollama Deployment (`src/training/export_gguf.py` & `Modelfile`)

1. Merge the LoRA adapter into the 16-bit SYLink 8B base model using `PeftModel.merge_and_unload()` and save to `./models/lance-sylink-8b-merged`.
2. Provide a subprocess wrapper to convert the merged directory to `Q4_K_M` GGUF via `llama.cpp` (`convert_hf_to_gguf.py` + `llama-quantize`, yielding a ~5.0 GB footprint suitable for 8GB+ VRAM/RAM inference, or FP16 ~16 GB on server GPUs).
3. Generate an Ollama `Modelfile` (supporting either your fine-tuned GGUF or an adapter/system-prompt layer directly over `sylink/sylink:8b`):

   ```dockerfile
   FROM ./models/lance-sylink-8b-q4_k_m.gguf
   # Alternative zero-training bootstrap:
   # FROM sylink/sylink:8b

   PARAMETER temperature 0.1
   PARAMETER top_p 0.9
   PARAMETER num_ctx 4096
   SYSTEM "You are LANCE powered by SYLink 8B, an expert cyber forensics and threat intelligence correlation engine. Map multi-sensor security alerts to MITRE ATT&CK lifecycles and predict imminent adversary techniques accurately and concisely in valid JSON."
   ```

---

## 6. Phase 5: Real-Time SOC Inference & Webhook Server

### Step 6.1: Inference Engine (`src/inference/engine.py`)

Implement `LANCEEngine` supporting two backends via `config/config.yaml`:

* **Local Ollama Backend (Default):** Sends POST requests to `http://localhost:11434/api/generate` targeting `lance-sylink:8b` with `stream=False`, `format="json"`, and structured Pydantic validation on the returned output.
* **Direct Hugging Face / PEFT Backend:** Loads SYLink 8B + LoRA adapter directly in PyTorch when Ollama is unavailable.

### Step 6.2: Real-Time SOC Webhook (`src/inference/webhook_server.py`)

Build a FastAPI microservice exposing:

* `POST /ingest`: Accepts incoming real-time alerts from Wazuh Active Response, Syslog-ng, Vector, or n8n, appends them to an in-memory rolling ring buffer (retaining the last 60 minutes of telemetry), and triggers correlation whenever a high-severity alert (`severity >= 7`) arrives.
* `POST /analyze`: Accepts a batch of raw multi-sensor alerts, runs `correlate_alerts()`, formats the prompt, invokes `LANCEEngine`, and returns:

  ```json
  {
    "session_id": "sess_20261212_141845",
    "backbone_model": "SYLink-8B-LANCE",
    "window_utc": ["2026-12-12T14:02:10Z", "2026-12-12T14:18:45Z"],
    "sensors_correlated": ["FIREWALL", "IDS", "NDR"],
    "retrospective_kill_chain": [
      {"timestamp": "14:02:10", "sensor": "FIREWALL", "technique_id": "T1046", "technique_name": "Network Service Discovery"},
      {"timestamp": "14:09:33", "sensor": "IDS", "technique_id": "T1190", "technique_name": "Exploit Public-Facing Application"},
      {"timestamp": "14:18:45", "sensor": "NDR", "technique_id": "T1071.001", "technique_name": "Application Layer Protocol: Web Protocols"}
    ],
    "predicted_next_techniques": [
      {"rank": 1, "technique_id": "T1059", "technique_name": "Command and Scripting Interpreter", "confidence": "High", "mitigation_action": "Enable strict PowerShell/bash process auditing and isolate host if child shell spawns from web worker."},
      {"rank": 2, "technique_id": "T1082", "technique_name": "System Information Discovery", "confidence": "Medium", "mitigation_action": "Monitor discovery binaries (whoami, uname, ipconfig, systeminfo)."},
      {"rank": 3, "technique_id": "T1003", "technique_name": "OS Credential Dumping", "confidence": "Low", "mitigation_action": "Verify LSASS / /etc/shadow access protections."}
    ]
  }
  ```

---

## 7. Verification & Acceptance Criteria

Before completing implementation, the AI agent must write and run `tests/test_pipeline.py` to verify:

1. **Multi-Sensor Fusion:** Raw logs from all three sensor formats (`FIREWALL`, `IDS`, `NDR`) parse cleanly into `UnifiedAlert` objects and merge into a single bidirectional host-pair `AlertSession`.
2. **Prompt Determinism:** `format_session_prompt()` produces exact timestamps, aligned columns, and zero raw JSON noise.
3. **CTI Dataset Integrity:** `cti_extractor.py` parses MITRE STIX data and generates valid prefix-to-next-step training pairs without data leakage between train and validation splits (split by intrusion campaign, not random window shuffle).
4. **Chat Template & Tokenizer Compatibility:** `train_qlora.py` cleanly applies `tokenizer.apply_chat_template()` for SYLink 8B without hardcoded Gemma tokens.
5. **End-to-End Dry Run:** Sending a synthetic 3-stage intrusion payload to `POST /analyze` (with a mock or live Ollama `lance-sylink:8b` model) returns valid JSON containing both `retrospective_kill_chain` and `predicted_next_techniques`.