#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
engines/model_loader.py  —  MinervAI SecureBERT Model Loader
=============================================================
Proje : AI-Powered Autonomous Cyber Threat Intelligence System
Yazar : Miraç Müberra Gül — Biruni University

İki SecureBERT tabanlı modeli yükler:
  1. doc_extractor       → IoC/NER extraction (token classification)
  2. ransomware_classifier → Ransomware detection (sequence classification)

Modeller models/ klasörüne koyulmalı:
  models/doc_extractor/          ← HuggingFace format
  models/ransomware_classifier/  ← HuggingFace format

Model yoksa regex fallback otomatik devreye girer.
"""
from __future__ import annotations

import os, re, threading
from typing import List, Dict, Tuple, Optional
from pathlib import Path

ROOT        = Path(__file__).parent.parent
MODELS_DIR  = ROOT / "models"
NER_DIR     = MODELS_DIR / "doc_extractor"
CLASS_DIR   = MODELS_DIR / "ransomware_classifier"

_lock      = threading.Lock()
_ner_pipe  = None    # transformers pipeline — token-classification
_cls_pipe  = None    # transformers pipeline — text-classification
_ner_ok    = False
_cls_ok    = False

# ── Regex IoC patterns (fallback) ─────────────────────────────────────────────
_RE_IP     = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
_RE_DOMAIN = re.compile(r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|io|ru|cn|de|uk|info|biz|co|xyz|top|club|online|site|live|app|dev|tech|pw|tk|ml|ga|cf)\b', re.I)
_RE_HASH   = re.compile(r'\b[a-fA-F0-9]{32,64}\b')
_RE_URL    = re.compile(r'https?://[^\s<>"\']+')
_RE_CVE    = re.compile(r'CVE-\d{4}-\d{4,7}', re.I)

# Ransomware keywords for fallback classifier
_RANSOM_KEYWORDS = {
    "encrypt","ransomware","ransom","locked","decrypt","decryptor",
    "lockbit","blackcat","alphv","cl0p","clop","play","8base","akira",
    "royal","hive","darkside","revil","conti","maze","ryuk","sodinokibi",
    "t1486","t1490","t1489","shadow copy","vssadmin","bcdedit","wbadmin",
    ".locked",".encrypted",".enc",".crypt",
}


# ══════════════════════════════════════════════════════════════════════════════
#  Model Loading
# ══════════════════════════════════════════════════════════════════════════════

def load_models(log_fn=None) -> Dict[str, bool]:
    """
    Her iki modeli yükler. Başarı durumunu döner.
    İlk çağrıda yüklenir, sonraki çağrılar cache'den döner.
    """
    global _ner_pipe, _cls_pipe, _ner_ok, _cls_ok
    log = log_fn or (lambda m: print(f"[ModelLoader] {m}"))

    with _lock:
        if _ner_ok and _cls_ok:
            return {"ner": True, "classifier": True}

        # ── NER model (doc_extractor) ──────────────────────────────────────
        if not _ner_ok and NER_DIR.exists():
            try:
                from transformers import pipeline, AutoTokenizer, AutoModelForTokenClassification
                log(f"📂 NER model yükleniyor: {NER_DIR}")
                tokenizer = AutoTokenizer.from_pretrained(str(NER_DIR))
                model     = AutoModelForTokenClassification.from_pretrained(str(NER_DIR))
                _ner_pipe = pipeline(
                    "token-classification",
                    model=model,
                    tokenizer=tokenizer,
                    aggregation_strategy="simple",
                    device=-1,   # CPU
                )
                _ner_ok = True
                log("✅ NER model (doc_extractor) yüklendi")
            except Exception as e:
                log(f"⚠️  NER model yüklenemedi: {e} — regex fallback aktif")
        elif not NER_DIR.exists():
            log(f"ℹ️  models/doc_extractor/ yok — regex fallback aktif")

        # ── Classifier model (ransomware_classifier) ───────────────────────
        if not _cls_ok and CLASS_DIR.exists():
            try:
                from transformers import pipeline, AutoTokenizer, AutoModelForSequenceClassification
                log(f"📂 Classifier model yükleniyor: {CLASS_DIR}")
                tokenizer = AutoTokenizer.from_pretrained(str(CLASS_DIR))
                model     = AutoModelForSequenceClassification.from_pretrained(str(CLASS_DIR))
                _cls_pipe = pipeline(
                    "text-classification",
                    model=model,
                    tokenizer=tokenizer,
                    device=-1,
                )
                _cls_ok = True
                log("✅ Ransomware classifier yüklendi")
            except Exception as e:
                log(f"⚠️  Classifier yüklenemedi: {e} — keyword fallback aktif")
        elif not CLASS_DIR.exists():
            log(f"ℹ️  models/ransomware_classifier/ yok — keyword fallback aktif")

    return {"ner": _ner_ok, "classifier": _cls_ok}


def is_ready() -> Dict[str, bool]:
    """Model durumunu döner (yükleme yapmaz)."""
    return {"ner": _ner_ok, "classifier": _cls_ok}


# ══════════════════════════════════════════════════════════════════════════════
#  IoC Extraction
# ══════════════════════════════════════════════════════════════════════════════

def extract_iocs(text: str) -> Dict[str, set]:
    """
    Metinden IoC'ları çıkarır.
    SecureBERT NER modeli varsa onu kullanır, yoksa regex.

    Döndürür: {"ip": set, "domain": set, "hash": set, "url": set, "cve": set}
    """
    result: Dict[str, set] = {
        "ip":     set(),
        "domain": set(),
        "hash":   set(),
        "url":    set(),
        "cve":    set(),
    }

    if not text or not text.strip():
        return result

    # ── SecureBERT NER (öncelikli) ────────────────────────────────────────
    if _ner_ok and _ner_pipe:
        try:
            entities = _ner_pipe(text[:4096])  # max token limit
            for ent in entities:
                word  = ent.get("word", "").replace("##", "").strip()
                label = (ent.get("entity_group", "") or ent.get("entity", "")).upper()

                if not word or len(word) < 3:
                    continue

                if "IP" in label or label in ("B-IP","I-IP"):
                    if _RE_IP.match(word):
                        result["ip"].add(word)
                elif "DOMAIN" in label or "HOST" in label:
                    result["domain"].add(word.lower())
                elif "HASH" in label or "MD5" in label or "SHA" in label:
                    if _RE_HASH.match(word):
                        result["hash"].add(word.lower())
                elif "URL" in label:
                    result["url"].add(word)
                elif "CVE" in label:
                    result["cve"].add(word.upper())

            # NER çıktısı seyrek olabilir — regex ile de tamamla
            _regex_supplement(text, result)
            return result

        except Exception as e:
            print(f"[ModelLoader] NER çıkarım hatası: {e} — regex'e düşüyor")

    # ── Regex fallback ─────────────────────────────────────────────────────
    _regex_extract(text, result)
    return result


def _regex_extract(text: str, result: Dict[str, set]) -> None:
    """Tam regex tabanlı IoC çıkarımı."""
    for ip in _RE_IP.findall(text):
        parts = ip.split(".")
        if all(0 <= int(p) <= 255 for p in parts) and ip not in ("0.0.0.0","255.255.255.255","127.0.0.1"):
            result["ip"].add(ip)

    for url in _RE_URL.findall(text):
        url = url.rstrip(".,;)'\"")
        result["url"].add(url)
        # Domain URL içinden
        m = re.match(r'https?://([^/?\s]+)', url)
        if m:
            host = m.group(1).split(":")[0]
            if "." in host and not _RE_IP.match(host):
                result["domain"].add(host.lower())

    for domain in _RE_DOMAIN.findall(text):
        domain = domain.lower().rstrip(".")
        if len(domain) > 4 and "." in domain:
            result["domain"].add(domain)

    for h in _RE_HASH.findall(text):
        if len(h) in (32, 40, 64):
            result["hash"].add(h.lower())

    for cve in _RE_CVE.findall(text):
        result["cve"].add(cve.upper())


def _regex_supplement(text: str, result: Dict[str, set]) -> None:
    """NER çıktısını regex ile tamamlar — kaçan IoC'ları yakalar."""
    tmp: Dict[str, set] = {"ip":set(),"domain":set(),"hash":set(),"url":set(),"cve":set()}
    _regex_extract(text, tmp)
    for k, v in tmp.items():
        result[k].update(v)


# ══════════════════════════════════════════════════════════════════════════════
#  Ransomware Classification
# ══════════════════════════════════════════════════════════════════════════════

def classify_ransomware(text: str) -> Dict[str, any]:
    """
    Metnin ransomware ile ilgili olup olmadığını sınıflandırır.

    Döndürür:
        {
          "is_ransomware": bool,
          "confidence":    float,    # 0.0–1.0
          "label":         str,      # "RANSOMWARE" | "BENIGN"
          "method":        str,      # "model" | "keyword"
          "family":        str|None, # Tespit edilen aile (keyword)
        }
    """
    if not text or not text.strip():
        return {"is_ransomware":False,"confidence":0.0,"label":"BENIGN","method":"none","family":None}

    # ── SecureBERT classifier (öncelikli) ─────────────────────────────────
    if _cls_ok and _cls_pipe:
        try:
            preds = _cls_pipe(text[:512], truncation=True)
            top   = preds[0] if isinstance(preds, list) else preds
            label = (top.get("label","") or "").upper()
            score = float(top.get("score", 0.5))
            is_r  = "RANSOM" in label or (label == "LABEL_1") or (label == "1")
            return {
                "is_ransomware": is_r,
                "confidence":    score,
                "label":         "RANSOMWARE" if is_r else "BENIGN",
                "method":        "model",
                "family":        _detect_family_keyword(text),
            }
        except Exception as e:
            print(f"[ModelLoader] Classifier hatası: {e} — keyword fallback")

    # ── Keyword fallback ───────────────────────────────────────────────────
    return _keyword_classify(text)


def _keyword_classify(text: str) -> Dict[str, any]:
    """Keyword tabanlı ransomware tespiti."""
    text_lower = text.lower()
    hits       = sum(1 for kw in _RANSOM_KEYWORDS if kw in text_lower)
    confidence = min(hits / 3.0, 1.0)  # 3+ keyword → max confidence
    is_ransom  = hits >= 2

    return {
        "is_ransomware": is_ransom,
        "confidence":    round(confidence, 2),
        "label":         "RANSOMWARE" if is_ransom else "BENIGN",
        "method":        "keyword",
        "family":        _detect_family_keyword(text) if is_ransom else None,
    }


# Ransomware family keyword map
_FAMILY_KEYWORDS = {
    "LockBit":    ["lockbit","lock bit"],
    "BlackCat":   ["blackcat","alphv","black cat"],
    "Cl0p":       ["cl0p","clop"],
    "Play":       ["play ransomware"],
    "8Base":      ["8base"],
    "Akira":      ["akira"],
    "Royal":      ["royal ransomware"],
    "Hive":       ["hive ransomware"],
    "DarkSide":   ["darkside","dark side"],
    "REvil":      ["revil","sodinokibi"],
    "Conti":      ["conti ransomware"],
    "Ryuk":       ["ryuk"],
    "BlackBasta": ["blackbasta","black basta"],
}

def _detect_family_keyword(text: str) -> Optional[str]:
    text_lower = text.lower()
    for family, kws in _FAMILY_KEYWORDS.items():
        if any(kw in text_lower for kw in kws):
            return family
    return None


def detect_family(text: str) -> Optional[str]:
    """Ransomware ailesini tespit eder."""
    return _detect_family_keyword(text)


# ══════════════════════════════════════════════════════════════════════════════
#  Status & Info
# ══════════════════════════════════════════════════════════════════════════════

def status_summary() -> str:
    """İnsan okunabilir model durum özeti."""
    ner_s = "✅ SecureBERT NER" if _ner_ok else "⚠️  Regex fallback"
    cls_s = "✅ SecureBERT Classifier" if _cls_ok else "⚠️  Keyword fallback"
    return f"NER: {ner_s} | Classifier: {cls_s}"


# ── CLI test ──────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    load_models()
    print(f"\nModel durumu: {status_summary()}\n")

    test_text = """
    LockBit 3.0 ransomware was found communicating with C2 server at 185.220.101.45.
    The malware uses T1486 (Data Encrypted for Impact) and T1490 to delete shadow copies.
    SHA256: a3f7c8e7b1cabcdef0123456789abcdef0123456789abcdef0123456789abcdef
    Domain: malicious-c2.evil.net
    CVE-2023-1234 was exploited during initial access.
    """

    print("[TEST 1] IoC Extraction:")
    iocs = extract_iocs(test_text)
    for k, v in iocs.items():
        if v: print(f"  {k}: {list(v)[:3]}")

    print("\n[TEST 2] Ransomware Classification:")
    result = classify_ransomware(test_text)
    print(f"  Is ransomware: {result['is_ransomware']}")
    print(f"  Confidence:    {result['confidence']:.0%}")
    print(f"  Family:        {result['family']}")
    print(f"  Method:        {result['method']}")

    print("\n[TEST 3] Benign text:")
    benign = "The quarterly report shows revenue increased by 15% in Q3."
    r2 = classify_ransomware(benign)
    print(f"  Is ransomware: {r2['is_ransomware']} (confidence: {r2['confidence']:.0%})")
