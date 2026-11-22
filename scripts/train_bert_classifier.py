"""
PromptShield BERT / DistilBERT Contextual Classifier Training & Evaluation Pipeline
Provides a reproducible script to fine-tune and evaluate a transformer-based classifier
on sensitive prompt categorization datasets.
"""

import os
import sys
import argparse
import json
from pathlib import Path
from typing import Dict, Any, Tuple

# Ensure project root in path
project_root = Path(__file__).resolve().parent.parent
if str(project_root) not in sys.path:
    sys.path.insert(0, str(project_root))

import pandas as pd
import numpy as np


# Standardized Target Contextual Classes
TARGET_CLASSES = [
    "PUBLIC_GENERAL",
    "FINANCIAL",
    "BUSINESS_CONFIDENTIAL",
    "CORPORATE_STRATEGY",
    "HR_LEGAL",
    "PERSONAL"
]

CATEGORY_MAPPING = {
    "BENIGN_PROMPT": "PUBLIC_GENERAL",
    "CONFIDENTIAL_FINANCIAL": "FINANCIAL",
    "PII_FINANCIAL": "FINANCIAL",
    "CONFIDENTIAL_STRATEGY": "CORPORATE_STRATEGY",
    "CONFIDENTIAL_HR": "HR_LEGAL",
    "SOURCE_CODE_SECRET": "BUSINESS_CONFIDENTIAL",
    "DATABASE_URI": "BUSINESS_CONFIDENTIAL",
    "PII_EMAIL": "PERSONAL",
    "PII_PHONE": "PERSONAL",
    "PII_MULTI": "PERSONAL",
    "CREDENTIAL_API_KEY": "BUSINESS_CONFIDENTIAL",
    "INFRASTRUCTURE": "BUSINESS_CONFIDENTIAL"
}


def inspect_dataset_suitability(csv_path: str) -> Tuple[bool, pd.DataFrame, Dict[str, int]]:
    """
    Analyzes whether a dataset has sufficient samples and balanced labels
    for training a neural transformer classifier.
    """
    if not os.path.exists(csv_path):
        raise FileNotFoundError(f"Dataset file not found at: {csv_path}")

    df = pd.read_csv(csv_path)
    if "prompt" not in df.columns or "category" not in df.columns:
        raise ValueError("Dataset CSV must contain 'prompt' and 'category' columns.")

    # Map categories to contextual target classes
    df["target_class"] = df["category"].map(CATEGORY_MAPPING).fillna("BUSINESS_CONFIDENTIAL")
    counts = df["target_class"].value_counts().to_dict()

    total_samples = len(df)
    min_samples_per_class = min(counts.values()) if counts else 0
    
    # Statistical criteria for meaningful fine-tuning: at least 50 samples total, at least 5 per class
    is_suitable = total_samples >= 50 and min_samples_per_class >= 5

    return is_suitable, df, counts


def train_and_evaluate(
    data_path: str = "data/synthetic_dataset.csv",
    output_dir: str = "models/context_distilbert",
    base_model_name: str = "distilbert-base-uncased",
    epochs: int = 3,
    batch_size: int = 8,
    dry_run: bool = False
):
    """
    Executes training and evaluation of DistilBERT for contextual classification.
    """
    print(f"[*] Inspecting dataset at {data_path}...")
    is_suitable, df, counts = inspect_dataset_suitability(data_path)

    print("\n[+] Dataset Label Distribution:")
    for cls_name, count in counts.items():
        print(f"    - {cls_name}: {count} examples")
    print(f"    Total: {len(df)} examples\n")

    if not is_suitable:
        print("[!] NOTICE: Dataset contains fewer than 50 total samples (or fewer than 5 per class).")
        print("[!] Fine-tuning a deep transformer on this small dataset would result in severe overfitting.")
        print("[!] Recommendation: Use the pretrained zero-shot contextual classifier for production,")
        print("[!] or provide an expanded synthetic dataset with >= 100 samples across classes before fine-tuning.\n")
        if dry_run:
            print("[*] Dry run completed. No model was trained or overwritten.")
            return

    if dry_run:
        print("[*] Dry run mode active: skipping actual training.")
        return

    try:
        import torch
        from transformers import (
            AutoTokenizer, AutoModelForSequenceClassification,
            TrainingArguments, Trainer
        )
        from sklearn.model_selection import train_test_split
        from sklearn.metrics import accuracy_score, precision_recall_fscore_support
    except ImportError as e:
        print(f"[X] Missing required ML libraries: {e}")
        return

    print(f"[*] Preparing DistilBERT sequence classifier from: {base_model_name}...")
    label2id = {label: i for i, label in enumerate(TARGET_CLASSES)}
    id2label = {i: label for i, label in enumerate(TARGET_CLASSES)}

    df["label"] = df["target_class"].map(label2id)
    train_df, val_df = train_test_split(df, test_size=0.2, random_state=42, stratify=df["label"] if min(counts.values()) > 1 else None)

    tokenizer = AutoTokenizer.from_pretrained(base_model_name)

    def tokenize_batch(texts):
        return tokenizer(list(texts), padding=True, truncation=True, max_length=128)

    train_encodings = tokenize_batch(train_df["prompt"])
    val_encodings = tokenize_batch(val_df["prompt"])

    class PromptDataset(torch.utils.data.Dataset):
        def __init__(self, encodings, labels):
            self.encodings = encodings
            self.labels = list(labels)

        def __getitem__(self, idx):
            item = {key: torch.tensor(val[idx]) for key, val in self.encodings.items()}
            item["labels"] = torch.tensor(self.labels[idx])
            return item

        def __len__(self):
            return len(self.labels)

    train_dataset = PromptDataset(train_encodings, train_df["label"])
    val_dataset = PromptDataset(val_encodings, val_df["label"])

    model = AutoModelForSequenceClassification.from_pretrained(
        base_model_name,
        num_labels=len(TARGET_CLASSES),
        id2label=id2label,
        label2id=label2id
    )

    def compute_metrics(eval_pred):
        logits, labels = eval_pred
        preds = np.argmax(logits, axis=-1)
        acc = accuracy_score(labels, preds)
        precision, recall, f1, _ = precision_recall_fscore_support(labels, preds, average="weighted", zero_division=0)
        return {"accuracy": acc, "precision": precision, "recall": recall, "f1": f1}

    training_args = TrainingArguments(
        output_dir=output_dir,
        num_train_epochs=epochs,
        per_device_train_batch_size=batch_size,
        per_device_eval_batch_size=batch_size,
        evaluation_strategy="epoch",
        save_strategy="epoch",
        logging_steps=5,
        load_best_model_at_end=True,
        metric_for_best_model="f1"
    )

    trainer = Trainer(
        model=model,
        args=training_args,
        train_dataset=train_dataset,
        eval_dataset=val_dataset,
        compute_metrics=compute_metrics
    )

    print("[*] Starting model training...")
    train_result = trainer.train()
    eval_result = trainer.evaluate()

    print("\n[+] Training Complete! Evaluation Results:")
    for k, v in eval_result.items():
        print(f"    - {k}: {v}")

    # Save fine-tuned checkpoint
    os.makedirs(output_dir, exist_ok=True)
    trainer.save_model(output_dir)
    tokenizer.save_pretrained(output_dir)

    metadata = {
        "base_model": base_model_name,
        "is_fine_tuned": True,
        "classes": TARGET_CLASSES,
        "eval_metrics": {k: float(v) for k, v in eval_result.items() if isinstance(v, (int, float))},
        "training_samples": len(train_df),
        "validation_samples": len(val_df)
    }
    with open(os.path.join(output_dir, "model_metadata.json"), "w") as f:
        json.dump(metadata, f, indent=2)

    print(f"\n[+] Fine-tuned model checkpoint saved to {output_dir}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="PromptShield BERT Training Pipeline")
    parser.add_argument("--data", default="data/synthetic_dataset.csv", help="Path to CSV dataset")
    parser.add_argument("--output", default="models/context_distilbert", help="Output directory for model")
    parser.add_argument("--dry-run", action="store_true", help="Analyze dataset suitability without training")
    parser.add_argument("--epochs", type=int, default=3, help="Training epochs")
    args = parser.parse_args()

    train_and_evaluate(
        data_path=args.data,
        output_dir=args.output,
        dry_run=args.dry_run,
        epochs=args.epochs
    )
