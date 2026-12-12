from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path


def merge_lora(
    base_model_id: str,
    adapter_dir: str | Path,
    output_dir: str | Path,
) -> Path:
    """Merge a LoRA adapter into the base model and save a standalone HF model."""
    import torch
    from peft import PeftModel
    from transformers import AutoModelForCausalLM, AutoTokenizer

    adapter_dir = Path(adapter_dir)
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    print(f"[merge] Loading base model: {base_model_id}")
    model = AutoModelForCausalLM.from_pretrained(
        base_model_id,
        torch_dtype=torch.float16,
        device_map="cpu",
        trust_remote_code=True,
    )
    tokenizer = AutoTokenizer.from_pretrained(base_model_id, trust_remote_code=True, use_fast=True)

    print(f"[merge] Loading LoRA adapter: {adapter_dir}")
    model = PeftModel.from_pretrained(model, adapter_dir)
    print("[merge] Merging adapter (merge_and_unload)...")
    model = model.merge_and_unload()

    print(f"[merge] Saving merged model to: {output_dir}")
    model.save_pretrained(output_dir, safe_serialization=True)
    tokenizer.save_pretrained(output_dir)
    return output_dir


def convert_to_gguf(
    merged_dir: str | Path,
    gguf_out: str | Path,
    llama_cpp_dir: str | Path,
    outtype: str = "f16",
) -> Path:
    """Convert merged HF model to GGUF using llama.cpp's convert_hf_to_gguf.py."""
    merged_dir = Path(merged_dir)
    gguf_out = Path(gguf_out)
    llama_cpp_dir = Path(llama_cpp_dir)
    convert_script = llama_cpp_dir / "convert_hf_to_gguf.py"
    if not convert_script.exists():
        raise FileNotFoundError(f"convert_hf_to_gguf.py not found at {convert_script}")

    gguf_out.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        sys.executable,
        str(convert_script),
        str(merged_dir),
        "--outfile",
        str(gguf_out),
        "--outtype",
        outtype,
    ]
    print(f"[gguf] Running: {' '.join(cmd)}")
    subprocess.run(cmd, check=True)
    return gguf_out


def quantize_gguf(
    gguf_in: str | Path,
    gguf_out: str | Path,
    llama_cpp_dir: str | Path,
    quant_type: str = "Q4_K_M",
) -> Path:
    """Quantize GGUF using llama-quantize binary."""
    gguf_in = Path(gguf_in)
    gguf_out = Path(gguf_out)
    llama_cpp_dir = Path(llama_cpp_dir)

    # Support both old and new binary names/locations
    candidates = [
        llama_cpp_dir / "llama-quantize",
        llama_cpp_dir / "llama-quantize.exe",
        llama_cpp_dir / "quantize",
        llama_cpp_dir / "quantize.exe",
        llama_cpp_dir / "build" / "bin" / "llama-quantize",
        llama_cpp_dir / "build" / "bin" / "llama-quantize.exe",
    ]
    quant_bin = next((p for p in candidates if p.exists()), None)
    if quant_bin is None:
        raise FileNotFoundError(
            f"llama-quantize binary not found under {llama_cpp_dir}. "
            "Build llama.cpp or provide the correct path."
        )

    gguf_out.parent.mkdir(parents=True, exist_ok=True)
    cmd = [str(quant_bin), str(gguf_in), str(gguf_out), quant_type]
    print(f"[quantize] Running: {' '.join(cmd)}")
    subprocess.run(cmd, check=True)
    return gguf_out


def write_modelfile(gguf_path: str | Path, output_path: str | Path = "Modelfile") -> Path:
    """Write an Ollama Modelfile pointing at the quantized GGUF."""
    output_path = Path(output_path)
    content = f"""FROM ./{Path(gguf_path).as_posix()}
# Alternative zero-training bootstrap:
# FROM sylink/sylink:8b

PARAMETER temperature 0.1
PARAMETER top_p 0.9
PARAMETER num_ctx 4096
SYSTEM "You are LANCE powered by SYLink 8B, an expert cyber forensics and threat intelligence correlation engine. Map multi-sensor security alerts to MITRE ATT&CK lifecycles and predict imminent adversary techniques accurately and concisely in valid JSON."
"""
    output_path.write_text(content, encoding="utf-8")
    print(f"[modelfile] Wrote {output_path}")
    return output_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Merge SYLink 8B LoRA adapter and export to GGUF for Ollama")
    parser.add_argument("--base-model", default="sylink/sylink-8b", help="Base HF model ID or local path")
    parser.add_argument("--adapter-dir", default="./models/lance-sylink-8b-lora", help="LoRA adapter directory")
    parser.add_argument("--merged-dir", default="./models/lance-sylink-8b-merged", help="Output merged HF dir")
    parser.add_argument("--llama-cpp-dir", default="../llama.cpp", help="Path to llama.cpp checkout")
    parser.add_argument("--gguf-f16", default="./models/lance-sylink-8b-f16.gguf", help="Intermediate F16 GGUF path")
    parser.add_argument("--gguf-out", default="./models/lance-sylink-8b-q4_k_m.gguf", help="Quantized GGUF output")
    parser.add_argument("--quant-type", default="Q4_K_M")
    parser.add_argument("--skip-merge", action="store_true", help="Skip merge step (use existing merged dir)")
    parser.add_argument("--skip-convert", action="store_true", help="Skip HF->GGUF conversion")
    parser.add_argument("--skip-quantize", action="store_true", help="Skip quantization")
    parser.add_argument("--write-modelfile", action="store_true", help="Write/update Ollama Modelfile")
    args = parser.parse_args()

    if not args.skip_merge:
        merge_lora(args.base_model, args.adapter_dir, args.merged_dir)
    else:
        print("[merge] Skipped")

    if not args.skip_convert:
        convert_to_gguf(args.merged_dir, args.gguf_f16, args.llama_cpp_dir, outtype="f16")
    else:
        print("[gguf] Skipped")

    if not args.skip_quantize:
        quantize_gguf(args.gguf_f16, args.gguf_out, args.llama_cpp_dir, quant_type=args.quant_type)
    else:
        print("[quantize] Skipped")

    if args.write_modelfile:
        write_modelfile(args.gguf_out, "Modelfile")

    print("Done.")


if __name__ == "__main__":
    main()
