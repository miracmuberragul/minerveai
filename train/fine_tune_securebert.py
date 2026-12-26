#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Created on Thu Jan 15 15:13:32 2026

@author: miracmuberragul
"""

import os
import numpy as np
import evaluate
from datasets import Dataset, DatasetDict
import time
from transformers import (
    AutoTokenizer, 
    AutoModelForTokenClassification, 
    TrainingArguments, 
    Trainer,
    DataCollatorForTokenClassification
)
import os
os.environ["WANDB_DISABLED"] = "true"

MODEL_NAME = "ehsanaghaei/SecureBERT" 
DATA_DIR = "./DNRTI"             
OUTPUT_DIR = "./securebert-ner-finetuned"
MAX_LENGTH = 128
BATCH_SIZE = 16
EPOCHS = 3

# load data
def load_dnrti_data(file_path):
    """
   DNRTI data set is usually in 'Token \t Tag' format. 
   This function reads the file and returns the sentences as lists.
    """
    sentences = []
    labels = []
    
    current_tokens = []
    current_tags = []
    
    with open(file_path, 'r', encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            if not line: # A blank line indicates the end of the sentence
                if current_tokens:
                    sentences.append(current_tokens)
                    labels.append(current_tags)
                    current_tokens = []
                    current_tags = []
            else:
                # Usually separated by space or tab
                parts = line.split() 
                if len(parts) >= 2:
                    token = parts[0]
                    tag = parts[-1] # Sometimes there may be other data, the last one is the tag.
                    current_tokens.append(token)
                    current_tags.append(tag)

    if current_tokens:
        sentences.append(current_tokens)
        labels.append(current_tags)
        
    return {"tokens": sentences, "ner_tags": labels}

print("Loading data...")
train_data = load_dnrti_data(os.path.join(DATA_DIR, "train.txt"))
valid_data = load_dnrti_data(os.path.join(DATA_DIR, "valid.txt")) 

# Hugging Face Dataset 
raw_datasets = DatasetDict({
    "train": Dataset.from_dict(train_data),
    "validation": Dataset.from_dict(valid_data)
})


# list all labels (B-Malware, I-Malware, O, vb.)
label_list = sorted(list(set([tag for tags in raw_datasets["train"]["ner_tags"] for tag in tags])))
id2label = {i: label for i, label in enumerate(label_list)}
label2id = {label: i for i, label in enumerate(label_list)}

print(f"Total Number of Labels {len(label_list)}")
print(f"Labels: {label_list}")

# TOKENIZATION AND ALIGNMENT
# upload SecureBERT Tokenizer
tokenizer = AutoTokenizer.from_pretrained(MODEL_NAME, add_prefix_space=True)

def tokenize_and_align_labels(examples):
    """
    BERT divides words into sub-parts (Subword Tokenization). 
    Ex: "Ransomware" -> "Ransom", "##ware". 
    Our tag is for one word. This function returns the label to the first fragment, 
    assigns -100 (ignore) to other parts.
    """
    tokenized_inputs = tokenizer(
        examples["tokens"], 
        truncation=True, 
        is_split_into_words=True,
        max_length=MAX_LENGTH
    )

    labels = []
    for i, label in enumerate(examples["ner_tags"]):
        word_ids = tokenized_inputs.word_ids(batch_index=i) #assign ID's for every word
        previous_word_idx = None
        label_ids = []
        for word_idx in word_ids:
            if word_idx is None:
                # Special tokens for ([CLS], [SEP]) assign -100
                label_ids.append(-100)
            elif word_idx != previous_word_idx:
                # first part of new word: assign label
                label_ids.append(label2id[label[word_idx]])
            else:
                # rest of the word : assign -100  (does not calculate Loss)
                label_ids.append(-100)
            previous_word_idx = word_idx
        labels.append(label_ids)

    tokenized_inputs["labels"] = labels
    return tokenized_inputs

# Tokenize whole dataset
tokenized_datasets = raw_datasets.map(tokenize_and_align_labels, batched=True)

# EVALUATION
seqeval = evaluate.load("seqeval")

def compute_metrics(p):
    predictions, labels = p
    predictions = np.argmax(predictions, axis=2)

    true_predictions = [
        [label_list[p] for (p, l) in zip(prediction, label) if l != -100]
        for prediction, label in zip(predictions, labels)
    ]
    true_labels = [
        [label_list[l] for (p, l) in zip(prediction, label) if l != -100]
        for prediction, label in zip(predictions, labels)
    ]

    results = seqeval.compute(predictions=true_predictions, references=true_labels)
    return {
        "precision": results["overall_precision"],
        "recall": results["overall_recall"],
        "f1": results["overall_f1"],
        "accuracy": results["overall_accuracy"],
    }

# MODEL PREPARATION
model = AutoModelForTokenClassification.from_pretrained(
    MODEL_NAME,
    num_labels=len(label_list),
    id2label=id2label,
    label2id=label2id
)

# TRAINING SETTINGS
training_args = TrainingArguments(
    output_dir=OUTPUT_DIR,
    learning_rate=2e-5,
    per_device_train_batch_size=BATCH_SIZE,
    per_device_eval_batch_size=BATCH_SIZE,
    num_train_epochs=EPOCHS,
    weight_decay=0.01,
    
    eval_strategy="epoch", 
    
    save_strategy="epoch",
    load_best_model_at_end=True,
    push_to_hub=False,
    overwrite_output_dir=True  
)

data_collator = DataCollatorForTokenClassification(tokenizer=tokenizer)

trainer = Trainer(
    model=model,
    args=training_args,
    train_dataset=tokenized_datasets["train"],
    eval_dataset=tokenized_datasets["validation"],
    tokenizer=tokenizer,
    data_collator=data_collator,
    compute_metrics=compute_metrics,
)

# START TRAIN MODEL
print("Training Begins...")
start_time = time.time()
trainer.train()
finish_time = time.time()

# SAVE THE MODEL
print(f"The model is saved in the {OUTPUT_DIR} folder.")
trainer.save_model(OUTPUT_DIR)
tokenizer.save_pretrained(OUTPUT_DIR)

# Save label mappings (IMPORTANT for loading later!)
import json
label_config = {
    "id2label": id2label,
    "label2id": label2id,
    "label_list": label_list
}
with open(os.path.join(OUTPUT_DIR, "label_config.json"), "w") as f:
    json.dump(label_config, f, indent=2)

print(f"Label configuration saved to {OUTPUT_DIR}/label_config.json")

# --- EVALUATION VE METRİKLERİ YAZDIRMA ---
print("\n--- Final Model Değerlendirmesi ---")
results = trainer.evaluate()

print(f"Accuracy:  {results['eval_accuracy']:.4f}")
print(f"Precision: {results['eval_precision']:.4f}")
print(f"Recall:    {results['eval_recall']:.4f}")
print(f"F1 Score:  {results['eval_f1']:.4f}")
print(f"Eval Loss: {results['eval_loss']:.4f}")


# EN ALTA EKLENECEK KOD BLOĞU (mevcut kodun sonuna ekle)

# ============================================================
# CONFUSION MATRIX
# ============================================================
from sklearn.metrics import confusion_matrix, ConfusionMatrixDisplay
import matplotlib.pyplot as plt
import matplotlib
matplotlib.use('Agg')  # GUI olmadan çalışmak için

print("\n--- Confusion Matrix Hesaplanıyor ---")

# Validation seti üzerinde tahmin yap
predictions_output = trainer.predict(tokenized_datasets["validation"])
raw_preds = np.argmax(predictions_output.predictions, axis=2)
raw_labels = predictions_output.label_ids

# -100 (özel tokenlar) hariç, düz listeler oluştur
flat_preds = []
flat_labels = []

for pred_seq, label_seq in zip(raw_preds, raw_labels):
    for p, l in zip(pred_seq, label_seq):
        if l != -100:  # Padding ve özel tokenleri atla
            flat_preds.append(p)
            flat_labels.append(l)

# Confusion matrix hesapla
cm = confusion_matrix(flat_labels, flat_preds, labels=list(range(len(label_list))))

# --- Kaydet: Tam Confusion Matrix (büyük) ---
fig, ax = plt.subplots(figsize=(max(10, len(label_list)), max(8, len(label_list) - 2)))
disp = ConfusionMatrixDisplay(confusion_matrix=cm, display_labels=label_list)
disp.plot(ax=ax, xticks_rotation=45, colorbar=True, cmap="Blues")
ax.set_title("Confusion Matrix - SecureBERT NER (DNRTI)", fontsize=14, pad=15)
plt.tight_layout()
cm_path = os.path.join(OUTPUT_DIR, "confusion_matrix.png")
plt.savefig(cm_path, dpi=150, bbox_inches='tight')
plt.close()
print(f"Confusion matrix kaydedildi: {cm_path}")

# --- Kaydet: Normalize Edilmiş Confusion Matrix ---
cm_norm = cm.astype('float') / cm.sum(axis=1, keepdims=True)
cm_norm = np.nan_to_num(cm_norm)  # 0/0 durumunu engelle

fig, ax = plt.subplots(figsize=(max(10, len(label_list)), max(8, len(label_list) - 2)))
disp_norm = ConfusionMatrixDisplay(confusion_matrix=cm_norm, display_labels=label_list)
disp_norm.plot(ax=ax, xticks_rotation=45, colorbar=True, cmap="Blues")
ax.set_title("Normalized Confusion Matrix - SecureBERT NER (DNRTI)", fontsize=14, pad=15)
plt.tight_layout()
cm_norm_path = os.path.join(OUTPUT_DIR, "confusion_matrix_normalized.png")
plt.savefig(cm_norm_path, dpi=150, bbox_inches='tight')
plt.close()
print(f"Normalize edilmiş confusion matrix kaydedildi: {cm_norm_path}")

# --- Terminale özet yazdır ---
print("\nLabel bazında doğru tahmin sayıları (diagonal):")
for i, label_name in enumerate(label_list):
    total = cm[i].sum()
    correct = cm[i][i]
    pct = (correct / total * 100) if total > 0 else 0
    print(f"  {label_name:25s} -> {correct:4d} / {total:4d}  ({pct:.1f}%)")

train_time = (finish_time - start_time) / 60  # Fixed division
print(f"Transaction Completed. SecureBERT now specializes in DNRTI data in {train_time:.2f} minutes.")
print(f"\nModel files in {OUTPUT_DIR}:")
for file in os.listdir(OUTPUT_DIR):
    print(f"  - {file}")
