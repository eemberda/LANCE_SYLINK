from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional

import httpx
import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError


class ObservedTechnique(BaseModel):
    model_config = ConfigDict(extra="allow")

    step: Optional[int] = None
    timestamp: Optional[str] = None
    sensor: Optional[str] = None
    signature: Optional[str] = None
    technique_id: str
    technique_name: str
    tactic: Optional[str] = None


class PredictedTechnique(BaseModel):
    model_config = ConfigDict(extra="allow")

    rank: int = Field(ge=1, le=10)
    technique_id: str
    technique_name: str
    confidence: Literal["High", "Medium", "Low"] | str
    justification: Optional[str] = None
    mitigation_action: Optional[str] = None


class LANCEModelOutput(BaseModel):
    """Structured output expected from the LANCE SYLink 8B model."""

    model_config = ConfigDict(extra="allow")

    observed_lifecycle: List[ObservedTechnique] = Field(default_factory=list)
    predicted_next_techniques: List[PredictedTechnique] = Field(default_factory=list)


def load_config(config_path: str | Path = "config/config.yaml") -> Dict[str, Any]:
    path = Path(config_path)
    if not path.exists():
        return {}
    with path.open("r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def _extract_json(text: str) -> Dict[str, Any]:
    """Extract a JSON object from raw model text (handles fenced blocks)."""
    text = text.strip()
    if not text:
        raise ValueError("Empty model response")

    # Direct JSON
    try:
        obj = json.loads(text)
        if isinstance(obj, dict):
            return obj
    except json.JSONDecodeError:
        pass

    # Fenced ```json ... ```
    fence_start = text.find("```json")
    if fence_start != -1:
        start = fence_start + len("```json")
        end = text.find("```", start)
        if end != -1:
            candidate = text[start:end].strip()
            obj = json.loads(candidate)
            if isinstance(obj, dict):
                return obj

    # Generic fenced block
    fence_start = text.find("```")
    if fence_start != -1:
        start = fence_start + 3
        # skip optional language tag
        nl = text.find("\n", start)
        if nl != -1:
            start = nl + 1
        end = text.find("```", start)
        if end != -1:
            candidate = text[start:end].strip()
            try:
                obj = json.loads(candidate)
                if isinstance(obj, dict):
                    return obj
            except json.JSONDecodeError:
                pass

    # Last resort: find first {...} span
    first = text.find("{")
    last = text.rfind("}")
    if first != -1 and last != -1 and last > first:
        candidate = text[first:last + 1]
        obj = json.loads(candidate)
        if isinstance(obj, dict):
            return obj

    raise ValueError("Could not extract JSON object from model response")


class LANCEEngine:
    """Inference wrapper for LANCE (SYLink 8B) with Ollama or HF/PEFT backend."""

    def __init__(
        self,
        config_path: str | Path = "config/config.yaml",
        backend: Optional[str] = None,
        ollama_url: Optional[str] = None,
        ollama_model: Optional[str] = None,
        base_model_id: Optional[str] = None,
        adapter_dir: Optional[str] = None,
        temperature: Optional[float] = None,
        top_p: Optional[float] = None,
    ) -> None:
        self.config = load_config(config_path)
        inf = self.config.get("inference", {})
        model_cfg = self.config.get("model", {})

        self.backend = (backend or inf.get("backend") or "ollama").lower()
        self.ollama_url = ollama_url or inf.get("ollama_url", "http://localhost:11434/api/generate")
        self.ollama_model = ollama_model or inf.get("ollama_model", "lance-sylink:8b")
        self.base_model_id = base_model_id or model_cfg.get("base_model_id", "sylink/sylink-8b")
        self.adapter_dir = adapter_dir or model_cfg.get("training", {}).get("output_dir", "./models/lance-sylink-8b-lora")
        self.temperature = float(temperature if temperature is not None else inf.get("temperature", 0.1))
        self.top_p = float(top_p if top_p is not None else inf.get("top_p", 0.9))
        self.max_seq_length = int(model_cfg.get("max_seq_length", 4096))

        self._hf_model = None
        self._hf_tokenizer = None

    def _load_hf_backend(self) -> None:
        if self._hf_model is not None:
            return
        import torch
        from transformers import AutoModelForCausalLM, AutoTokenizer

        tokenizer = AutoTokenizer.from_pretrained(self.base_model_id, trust_remote_code=True, use_fast=True)
        model = AutoModelForCausalLM.from_pretrained(
            self.base_model_id,
            torch_dtype=torch.bfloat16 if torch.cuda.is_available() else torch.float32,
            device_map="auto",
            trust_remote_code=True,
        )

        adapter_path = Path(self.adapter_dir)
        if adapter_path.exists():
            from peft import PeftModel

            model = PeftModel.from_pretrained(model, str(adapter_path))

        model.eval()
        self._hf_tokenizer = tokenizer
        self._hf_model = model

    def generate(self, prompt: str, system: Optional[str] = None) -> str:
        """Generate raw model text for a prompt."""
        system_prompt = system or (
            "You are LANCE powered by SYLink 8B, an expert cyber forensics and threat intelligence correlation engine. "
            "Map multi-sensor security alerts to MITRE ATT&CK lifecycles and predict imminent adversary techniques accurately "
            "and concisely in valid JSON."
        )

        if self.backend == "ollama":
            return self._generate_ollama(prompt, system_prompt)
        if self.backend in ("transformers", "hf", "peft"):
            return self._generate_hf(prompt, system_prompt)
        raise ValueError(f"Unsupported backend: {self.backend}")

    def _generate_ollama(self, prompt: str, system_prompt: str) -> str:
        payload = {
            "model": self.ollama_model,
            "prompt": prompt,
            "system": system_prompt,
            "stream": False,
            "format": "json",
            "options": {
                "temperature": self.temperature,
                "top_p": self.top_p,
                "num_ctx": self.max_seq_length,
            },
        }
        with httpx.Client(timeout=120.0) as client:
            resp = client.post(self.ollama_url, json=payload)
            resp.raise_for_status()
            data = resp.json()
        # Ollama /api/generate returns {'response': '...'}
        return data.get("response", "")

    def _generate_hf(self, prompt: str, system_prompt: str) -> str:
        self._load_hf_backend()
        assert self._hf_model is not None and self._hf_tokenizer is not None

        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": prompt},
        ]
        text = self._hf_tokenizer.apply_chat_template(messages, tokenize=False, add_generation_prompt=True)
        inputs = self._hf_tokenizer(text, return_tensors="pt").to(self._hf_model.device)

        import torch

        with torch.no_grad():
            output_ids = self._hf_model.generate(
                **inputs,
                max_new_tokens=1024,
                temperature=self.temperature,
                top_p=self.top_p,
                do_sample=self.temperature > 0,
                pad_token_id=self._hf_tokenizer.eos_token_id,
            )
        generated = output_ids[0][inputs["input_ids"].shape[-1]:]
        return self._hf_tokenizer.decode(generated, skip_special_tokens=True)

    def analyze_prompt(self, prompt: str, system: Optional[str] = None) -> LANCEModelOutput:
        """Run inference and return validated structured output."""
        raw = self.generate(prompt, system=system)
        obj = _extract_json(raw)
        try:
            return LANCEModelOutput.model_validate(obj)
        except ValidationError as e:
            # Be tolerant: if the model returns a slightly different top-level shape, try to adapt.
            # Common case: predictions under different key.
            adapted = dict(obj)
            if "predicted_next_techniques" not in adapted:
                for alt in ("predictions", "next_techniques", "predicted_techniques"):
                    if alt in adapted:
                        adapted["predicted_next_techniques"] = adapted[alt]
                        break
            if "observed_lifecycle" not in adapted:
                for alt in ("observed", "lifecycle", "retrospective_kill_chain"):
                    if alt in adapted:
                        adapted["observed_lifecycle"] = adapted[alt]
                        break
            return LANCEModelOutput.model_validate(adapted)


class MockLANCEEngine(LANCEEngine):
    """Deterministic mock engine for tests/dry-runs (no model required)."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        # Do not call super().__init__ in a way that requires config; but safe if config exists.
        super().__init__(*args, **kwargs)
        self.backend = "mock"

    def generate(self, prompt: str, system: Optional[str] = None) -> str:
        # Heuristic: extract signatures/timestamps from prompt lines to build a plausible response.
        observed = []
        lines = prompt.splitlines()
        step = 0
        for line in lines:
            line = line.strip()
            if not line.startswith("[") or "| Event:" not in line:
                continue
            step += 1
            # Parse "[HH:MM:SS] SENSOR   | Src: ... -> Dst: ... | Event: ..."
            try:
                ts = line[1: line.index("]")]
                rest = line[line.index("]") + 1:].strip()
                sensor = rest.split("|", 1)[0].strip()
                signature = line.split("| Event:", 1)[1].strip()
            except Exception:
                ts, sensor, signature = "00:00:00", "IDS", line

            # Naive mapping based on keywords (good enough for mock/dry-run)
            sig_lower = signature.lower()
            if "scan" in sig_lower:
                tid, tname, tactic = "T1046", "Network Service Discovery", "discovery"
            elif "exploit" in sig_lower or "rce" in sig_lower:
                tid, tname, tactic = "T1190", "Exploit Public-Facing Application", "initial-access"
            elif "web shell" in sig_lower:
                tid, tname, tactic = "T1505.003", "Web Shell", "persistence"
            elif "powershell" in sig_lower or "command" in sig_lower or "script" in sig_lower:
                tid, tname, tactic = "T1059", "Command and Scripting Interpreter", "execution"
            elif "credential" in sig_lower or "lsass" in sig_lower:
                tid, tname, tactic = "T1003", "OS Credential Dumping", "credential-access"
            elif "discovery" in sig_lower or "whoami" in sig_lower or "systeminfo" in sig_lower:
                tid, tname, tactic = "T1082", "System Information Discovery", "discovery"
            elif "smb" in sig_lower or "lateral" in sig_lower or "rdp" in sig_lower:
                tid, tname, tactic = "T1021", "Remote Services", "lateral-movement"
            elif "beacon" in sig_lower or "c2" in sig_lower:
                tid, tname, tactic = "T1071.001", "Application Layer Protocol: Web Protocols", "command-and-control"
            elif "exfil" in sig_lower:
                tid, tname, tactic = "T1041", "Exfiltration Over C2 Channel", "exfiltration"
            else:
                tid, tname, tactic = "T1059", "Command and Scripting Interpreter", "execution"

            observed.append({
                "step": step,
                "timestamp": ts,
                "sensor": sensor,
                "signature": signature,
                "technique_id": tid,
                "technique_name": tname,
                "tactic": tactic,
            })

        # Pick next techniques based on last observed
        last_tid = observed[-1]["technique_id"] if observed else None
        defaults = [
            ("T1059", "Command and Scripting Interpreter", "High", "Execution commonly follows initial foothold and discovery activity."),
            ("T1082", "System Information Discovery", "Medium", "Adversaries often enumerate host context before lateral movement."),
            ("T1003", "OS Credential Dumping", "Low", "Credential access is a common follow-on to establish persistence and pivot."),
        ]
        if last_tid == "T1190":
            defaults = [
                ("T1059", "Command and Scripting Interpreter", "High", "Web exploitation is commonly followed by command execution."),
                ("T1505.003", "Web Shell", "Medium", "Adversaries may persist on the exploited web server via web shell."),
                ("T1082", "System Information Discovery", "Low", "Post-exploitation discovery is likely once execution is achieved."),
            ]
        elif last_tid == "T1046":
            defaults = [
                ("T1190", "Exploit Public-Facing Application", "High", "Scanning often precedes exploitation of discovered services."),
                ("T1133", "External Remote Services", "Medium", "Discovered remote services may be targeted for access."),
                ("T1078", "Valid Accounts", "Low", "Adversaries may attempt valid account use against exposed services."),
            ]
        elif last_tid == "T1071.001":
            defaults = [
                ("T1041", "Exfiltration Over C2 Channel", "High", "Established C2 channel is commonly used for exfiltration."),
                ("T1105", "Ingress Tool Transfer", "Medium", "C2 may be used to bring additional tooling."),
                ("T1003", "OS Credential Dumping", "Low", "Credential theft may precede broader impact or lateral movement."),
            ]

        predicted = []
        for i, (tid, tname, conf, just) in enumerate(defaults, start=1):
            predicted.append({
                "rank": i,
                "technique_id": tid,
                "technique_name": tname,
                "confidence": conf,
                "justification": just,
            })

        return json.dumps({
            "observed_lifecycle": observed,
            "predicted_next_techniques": predicted,
        })
