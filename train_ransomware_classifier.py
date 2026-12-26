#!/usr/bin/env python3
"""
  Model 1 — Ransomware Classifier
  Base : SecureBERT  (ehsanaghaei/SecureBERT)
  Task : Binary sequence classification  (0 = not-ransomware, 1 = ransomware)
  Data : APTNotes CSV  →  title-based weak labelling + augmentation
"""

import os, re, json, argparse, random
from pathlib import Path
from datetime import datetime

import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score,
    f1_score, classification_report, confusion_matrix,
    roc_auc_score,
)

import torch
from torch.utils.data import Dataset
from transformers import (
    AutoTokenizer,
    AutoModelForSequenceClassification,
    TrainingArguments,
    Trainer,
    EarlyStoppingCallback,
    set_seed,
)
from tqdm import tqdm

#  CONFIG
BASE_MODEL   = "ehsanaghaei/SecureBERT"
OUTPUT_DIR   = "./ransomware-classifier"
SEED         = 42
MAX_LEN      = 128          # titles are short; 128 is plenty
BATCH_SIZE   = 16
EPOCHS       = 5
LR           = 2e-5
WEIGHT_DECAY = 0.01

set_seed(SEED)

#  RANSOMWARE KEYWORD TAXONOMY
#  Organised by confidence tier so we can weight samples later.

HIGH_CONFIDENCE = [
    "ransomware", "ransom note", "ransom demand", "ransom payment",
    "file encryption", "file encrypting", "encrypted files",
    "lockbit", "blackcat", "alphv", "cl0p", "clop",
    "ryuk", "revil", "sodinokibi", "conti", "darkside", "hive ransomware",
    "akira ransomware", "play ransomware", "blackbasta", "phobos ransomware",
    "wannacry", "notpetya", "petya", "maze ransomware", "egregor", "netwalker",
    "cuba ransomware", "royal ransomware", "medusa ransomware", "rhysida",
    "scattered spider", "double extortion", "data leak site",
    "decryptor", "bitcoin ransom", ".locked extension", ".enc extension",
    "ransom_note", "ransomed", "ransom group",
]

MEDIUM_CONFIDENCE = [
    "crypto locker", "cryptolocker", "crypto-locker",
    "locker ransomware", "data encryption", "extortion malware",
    "pay ransom", "ransom key", "ransom fee",
    "qakbot ransomware", "nobelium ransomware",
]

# keywords that EXCLUDE a document from ransomware class
EXCLUSION_KEYWORDS = [
    "apt", "espionage", "nation state", "spyware", "banking trojan",
    "keylogger", "rootkit espionage", "state sponsored",
]

def label_row(title: str, filename: str) -> int:
    """Return 1 if ransomware, 0 otherwise, based on title+filename."""
    text = (title + " " + filename).lower()
    # High confidence match → label 1
    if any(kw in text for kw in HIGH_CONFIDENCE):
        return 1
    # Medium confidence + no exclusion → label 1
    if any(kw in text for kw in MEDIUM_CONFIDENCE):
        if not any(ex in text for ex in EXCLUSION_KEYWORDS):
            return 1
    return 0


#  DATA AUGMENTATION  (synthetic ransomware sentences for minority class)

AUGMENTATION_TEMPLATES = [
    "Analysis of {family} ransomware campaign targeting {sector}",
    "Technical report on {family} ransomware: IoCs, TTPs and decryption",
    "Incident response: {family} ransomware deployment via {vector}",
    "{family} ransomware: file encryption analysis and ransom note review",
    "Threat intelligence report: {family} ransomware infrastructure",
    "Deep dive into {family} double-extortion ransomware operations",
    "{family} ransomware targets {sector}: ransom demand and TTPs",
    "Ransomware kill chain analysis: {family} initial access to encryption",
    "Decrypting {family}: a technical deep-dive into ransomware behavior",
    "Attribution and IoC report for {family} ransomware group",
]
FAMILIES = [
    "LockBit", "BlackCat", "Cl0p", "Akira", "Play", "Black Basta",
    "Rhysida", "Medusa", "Royal", "Phobos", "Hive", "Conti", "REvil",
    "WannaCry", "NotPetya", "DarkSide", "Maze", "Egregor",
]
SECTORS  = ["healthcare", "finance", "education", "government", "energy", "retail"]
VECTORS  = ["phishing", "RDP exploitation", "VPN vulnerability", "supply chain"]

def generate_augmented_samples(n: int = 300) -> list[dict]:
    rng = random.Random(SEED)
    samples = []
    for _ in range(n):
        tmpl   = rng.choice(AUGMENTATION_TEMPLATES)
        family = rng.choice(FAMILIES)
        sector = rng.choice(SECTORS)
        vector = rng.choice(VECTORS)
        text   = tmpl.format(family=family, sector=sector, vector=vector)
        samples.append({"text": text, "label": 1})
    return samples


#  DATASET CLASS

class RansomwareDataset(Dataset):
    def __init__(self, texts: list[str], labels: list[int], tokenizer, max_len: int):
        self.encodings = tokenizer(
            texts,
            truncation=True,
            padding="max_length",
            max_length=max_len,
            return_tensors="pt",
        )
        self.labels = torch.tensor(labels, dtype=torch.long)

    def __len__(self):
        return len(self.labels)

    def __getitem__(self, idx):
        return {
            "input_ids":      self.encodings["input_ids"][idx],
            "attention_mask": self.encodings["attention_mask"][idx],
            "labels":         self.labels[idx],
        }


#  METRICS FUNCTION

def compute_metrics(eval_pred):
    logits, labels = eval_pred
    preds = np.argmax(logits, axis=-1)
    probs = torch.softmax(torch.tensor(logits, dtype=torch.float), dim=-1)[:, 1].numpy()

    acc  = accuracy_score(labels, preds)
    prec = precision_score(labels, preds, zero_division=0)
    rec  = recall_score(labels, preds, zero_division=0)
    f1   = f1_score(labels, preds, zero_division=0)
    try:
        auc = roc_auc_score(labels, probs)
    except Exception:
        auc = 0.0

    print(f"\n{'─'*55}")
    print(f"  Accuracy  : {acc:.4f}")
    print(f"  Precision : {prec:.4f}")
    print(f"  Recall    : {rec:.4f}")
    print(f"  F1        : {f1:.4f}")
    print(f"  AUC-ROC   : {auc:.4f}")
    print(f"{'─'*55}\n")

    return {"accuracy": acc, "precision": prec, "recall": rec, "f1": f1, "auc_roc": auc}



#  MAIN

def main(csv_path: str):
    print("=" * 65)
    print("  CTI-Agent — Model 1: Ransomware Classifier")
    print(f"  Base model : {BASE_MODEL}")
    print(f"  Started    : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 65)

    # ── 1. Load & label APTNotes ─────────────────────────────────────────
    print("\n[1/6] Loading APTNotes dataset...")
    df = pd.read_csv(csv_path, encoding="utf-8", on_bad_lines="skip")
    df["label"] = df.apply(
        lambda r: label_row(str(r.get("Title", "")), str(r.get("Filename", ""))),
        axis=1
    )
    df["text"] = (df["Title"].fillna("") + " — " + df["Filename"].fillna("")).str.strip()

    rw_count     = df["label"].sum()
    non_rw_count = len(df) - rw_count
    print(f"  Total rows      : {len(df)}")
    print(f"  Ransomware (1)  : {rw_count}")
    print(f"  Not-ransomware (0): {non_rw_count}")

    # ── 2. Augment minority class ────────────────────────────────────────
    print("\n[2/6] Augmenting ransomware class with synthetic samples...")
    aug_samples  = generate_augmented_samples(n=300)
    aug_df       = pd.DataFrame(aug_samples)
    combined_df  = pd.concat(
        [df[["text", "label"]], aug_df],
        ignore_index=True
    ).sample(frac=1, random_state=SEED).reset_index(drop=True)

    rw_final = combined_df["label"].sum()
    print(f"  After augmentation — Ransomware: {rw_final}  "
          f"Non-ransomware: {len(combined_df)-rw_final}")

    # ── 3. Train/Val/Test split ──────────────────────────────────────────
    print("\n[3/6] Splitting dataset  (70% train | 15% val | 15% test)...")
    texts  = combined_df["text"].tolist()
    labels = combined_df["label"].tolist()

    X_train, X_temp, y_train, y_temp = train_test_split(
        texts, labels, test_size=0.30, stratify=labels, random_state=SEED
    )
    X_val, X_test, y_val, y_test = train_test_split(
        X_temp, y_temp, test_size=0.50, stratify=y_temp, random_state=SEED
    )
    print(f"  Train : {len(X_train)}  |  Val : {len(X_val)}  |  Test : {len(X_test)}")

    # ── 4. Tokenizer & datasets ──────────────────────────────────────────
    print(f"\n[4/6] Loading tokenizer from {BASE_MODEL}...")
    tokenizer = AutoTokenizer.from_pretrained(BASE_MODEL)

    train_ds = RansomwareDataset(X_train, y_train, tokenizer, MAX_LEN)
    val_ds   = RansomwareDataset(X_val,   y_val,   tokenizer, MAX_LEN)
    test_ds  = RansomwareDataset(X_test,  y_test,  tokenizer, MAX_LEN)

    # ── 5. Model ─────────────────────────────────────────────────────────
    print(f"\n[5/6] Loading model {BASE_MODEL} for sequence classification...")
    device = "cuda" if torch.cuda.is_available() else "cpu"
    print(f"  Device : {device.upper()}")

    model = AutoModelForSequenceClassification.from_pretrained(
        BASE_MODEL,
        num_labels=2,
        id2label={0: "not_ransomware", 1: "ransomware"},
        label2id={"not_ransomware": 0, "ransomware": 1},
    )

    # Class weights for imbalanced data
    pos_weight = (len(combined_df) - rw_final) / max(rw_final, 1)
    print(f"  Class imbalance ratio : {pos_weight:.2f}x")

    # ── 6. Train ─────────────────────────────────────────────────────────
    print("\n[6/6] Training...\n")

    args = TrainingArguments(
        output_dir                  = OUTPUT_DIR,
        num_train_epochs            = EPOCHS,
        per_device_train_batch_size = BATCH_SIZE,
        per_device_eval_batch_size  = BATCH_SIZE,
        learning_rate               = LR,
        weight_decay                = WEIGHT_DECAY,
        warmup_ratio                = 0.1,
        eval_strategy               = "epoch",
        save_strategy               = "epoch",
        load_best_model_at_end      = True,
        metric_for_best_model       = "f1",
        greater_is_better           = True,
        logging_steps               = 20,
        logging_dir                 = f"{OUTPUT_DIR}/logs",
        report_to                   = "none",
        seed                        = SEED,
        fp16                        = torch.cuda.is_available(),
    )

    trainer = Trainer(
        model           = model,
        args            = args,
        train_dataset   = train_ds,
        eval_dataset    = val_ds,
        tokenizer       = tokenizer,
        compute_metrics = compute_metrics,
        callbacks       = [EarlyStoppingCallback(early_stopping_patience=2)],
    )

    trainer.train()

    # ── Final test evaluation ─────────────────────────────────────────────
    print("\n" + "=" * 65)
    print("  FINAL TEST SET EVALUATION")
    print("=" * 65)

    test_results = trainer.predict(test_ds)
    preds  = np.argmax(test_results.predictions, axis=-1)
    probs  = torch.softmax(
        torch.tensor(test_results.predictions, dtype=torch.float), dim=-1
    )[:, 1].numpy()

    print("\n📊 Classification Report:")
    print(classification_report(
        y_test, preds,
        target_names=["not_ransomware", "ransomware"],
        digits=4
    ))

    cm = confusion_matrix(y_test, preds)
    print("📊 Confusion Matrix:")
    print(f"          Predicted: NOT  RW")
    print(f"Actual NOT :  {cm[0][0]:>5}  {cm[0][1]:>5}")
    print(f"Actual RW  :  {cm[1][0]:>5}  {cm[1][1]:>5}")

    try:
        auc = roc_auc_score(y_test, probs)
        print(f"\n📊 AUC-ROC : {auc:.4f}")
    except Exception:
        pass

    # ── Save model ────────────────────────────────────────────────────────
    trainer.save_model(OUTPUT_DIR)
    tokenizer.save_pretrained(OUTPUT_DIR)

    # Save metrics to JSON
    metrics = {
        "accuracy":  float(accuracy_score(y_test, preds)),
        "precision": float(precision_score(y_test, preds, zero_division=0)),
        "recall":    float(recall_score(y_test, preds, zero_division=0)),
        "f1":        float(f1_score(y_test, preds, zero_division=0)),
        "auc_roc":   float(roc_auc_score(y_test, probs))
                     if len(set(y_test)) > 1 else 0.0,
    }
    with open(f"{OUTPUT_DIR}/test_metrics.json", "w") as f:
        json.dump(metrics, f, indent=2)

    print(f"\n✅  Model saved → {OUTPUT_DIR}/")
    print(f"✅  Metrics  saved → {OUTPUT_DIR}/test_metrics.json")
    print(f"\n{'='*65}")
    print(f"  SUMMARY")
    print(f"{'='*65}")
    for k, v in metrics.items():
        print(f"  {k:<12}: {v:.4f}")
    print(f"{'='*65}\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--csv", default="APTnotes.csv", help="Path to APTnotes.csv")
    args = parser.parse_args()
    main(args.csv)
