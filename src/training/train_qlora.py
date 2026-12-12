from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any, Dict, List

import yaml


SYSTEM_PROMPT = (
    "You are LANCE powered by SYLink 8B, an expert cyber forensics and threat intelligence correlation engine. "
    "Map multi-sensor security alerts to MITRE ATT&CK lifecycles and predict imminent adversary techniques accurately "
    "and concisely in valid JSON."
)


def load_config(config_path: str | Path) -> Dict[str, Any]:
    with Path(config_path).open("r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def format_chat_example(example: Dict[str, Any], tokenizer: Any) -> str:
    """Format a dataset record using the tokenizer's native chat template."""
    system = example.get("system") or SYSTEM_PROMPT
    prompt = example["prompt"]
    completion = example["completion"]
    messages = [
        {"role": "system", "content": system},
        {"role": "user", "content": prompt},
        {"role": "assistant", "content": completion},
    ]
    # apply_chat_template ensures we use SYLink 8B's native (ChatML/Llama-3 style) tokens.
    return tokenizer.apply_chat_template(messages, tokenize=False, add_generation_prompt=False)


def _resolve_response_template(tokenizer: Any) -> str:
    """Pick a response template that matches the tokenizer's chat format.

    We try common assistant markers; the tokenizer's own template is the source of truth.
    """
    # Probe the template by rendering a dummy conversation.
    probe = tokenizer.apply_chat_template(
        [
            {"role": "system", "content": "s"},
            {"role": "user", "content": "u"},
            {"role": "assistant", "content": "a"},
        ],
        tokenize=False,
        add_generation_prompt=False,
    )
    # Common markers (order matters: prefer the most specific)
    candidates = [
        "<|start_header_id|>assistant<|end_header_id|>\n\n",  # Llama-3
        "<|im_start|>assistant\n",  # ChatML
        "<|assistant|>\n",
        "### Assistant:\n",
        "Assistant:",
    ]
    for marker in candidates:
        if marker in probe:
            return marker
    # Fallback: derive by splitting before the assistant content
    if "a" in probe:
        idx = probe.rfind("a")
        return probe[:idx]
    raise ValueError("Could not determine assistant response template for tokenizer")


def main() -> None:
    parser = argparse.ArgumentParser(description="QLoRA fine-tuning for LANCE (SYLink 8B)")
    parser.add_argument("--config", default="config/config.yaml")
    parser.add_argument("--train-file", default="data/processed/sft_train.jsonl")
    parser.add_argument("--eval-file", default="data/processed/sft_eval.jsonl")
    parser.add_argument("--output-dir", default=None)
    args = parser.parse_args()

    cfg = load_config(args.config)
    model_cfg = cfg["model"]
    train_cfg = model_cfg["training"]
    lora_cfg = model_cfg["lora"]

    # Heavy imports deferred so the module can be imported for inspection without GPU deps.
    import torch
    from peft import LoraConfig, get_peft_model, prepare_model_for_kbit_training
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig
    from trl import DataCollatorForCompletionOnlyLM, SFTTrainer, SFTConfig

    base_model_id = model_cfg["base_model_id"]
    output_dir = args.output_dir or train_cfg["output_dir"]

    quant_config = None
    if model_cfg.get("use_4bit_qlora", True):
        quant_config = BitsAndBytesConfig(
            load_in_4bit=True,
            bnb_4bit_quant_type="nf4",
            bnb_4bit_use_double_quant=True,
            bnb_4bit_compute_dtype=torch.bfloat16,
        )

    tokenizer = AutoTokenizer.from_pretrained(base_model_id, trust_remote_code=True, use_fast=True)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token
    tokenizer.padding_side = "right"

    model = AutoModelForCausalLM.from_pretrained(
        base_model_id,
        quantization_config=quant_config,
        device_map="auto",
        trust_remote_code=True,
        torch_dtype=torch.bfloat16,
        attn_implementation="sdpa",
    )
    model.config.use_cache = False

    if quant_config is not None:
        model = prepare_model_for_kbit_training(model)

    lora = LoraConfig(
        r=int(lora_cfg["r"]),
        lora_alpha=int(lora_cfg["lora_alpha"]),
        lora_dropout=float(lora_cfg["lora_dropout"]),
        bias="none",
        task_type="CAUSAL_LM",
        target_modules=list(lora_cfg["target_modules"]),
    )
    model = get_peft_model(model, lora)
    model.print_trainable_parameters()

    data_files = {"train": args.train_file}
    if Path(args.eval_file).exists():
        data_files["eval"] = args.eval_file
    dataset = load_dataset("json", data_files=data_files)

    def _map_format(example: Dict[str, Any]) -> Dict[str, str]:
        return {"text": format_chat_example(example, tokenizer)}

    dataset = dataset.map(_map_format, remove_columns=dataset["train"].column_names)

    response_template = _resolve_response_template(tokenizer)
    collator = DataCollatorForCompletionOnlyLM(response_template=response_template, tokenizer=tokenizer)

    sft_config = SFTConfig(
        output_dir=output_dir,
        num_train_epochs=float(train_cfg["num_epochs"]),
        per_device_train_batch_size=int(train_cfg["batch_size"]),
        gradient_accumulation_steps=int(train_cfg["gradient_accumulation_steps"]),
        learning_rate=float(train_cfg["learning_rate"]),
        lr_scheduler_type=train_cfg.get("lr_scheduler_type", "cosine"),
        warmup_ratio=float(train_cfg.get("warmup_ratio", 0.05)),
        logging_steps=10,
        save_strategy="epoch",
        evaluation_strategy="epoch" if "eval" in dataset else "no",
        bf16=True,
        optim="paged_adamw_8bit" if quant_config is not None else "adamw_torch",
        report_to="none",
        max_seq_length=int(model_cfg.get("max_seq_length", 4096)),
        dataset_text_field="text",
        packing=False,
    )

    trainer = SFTTrainer(
        model=model,
        tokenizer=tokenizer,
        train_dataset=dataset["train"],
        eval_dataset=dataset.get("eval"),
        data_collator=collator,
        args=sft_config,
    )

    trainer.train()
    trainer.save_model(output_dir)
    tokenizer.save_pretrained(output_dir)
    print(f"Saved LoRA adapter to {output_dir}")


if __name__ == "__main__":
    main()
