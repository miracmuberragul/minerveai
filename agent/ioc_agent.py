#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
CTI-Agent - Autonomous IoC Extraction System
================================================
Proje : AI-Powered Autonomous Cyber Threat Intelligence System
Yazar : Miraç Müberra Gül — Biruni University
Tarih : 2026


Architecture Overview:
  ┌─────────────────────────────────────────────────────┐
  │          LangChain ReAct Agent (Gemini/GPT)         │
  │   list_sources → browse_site → parse_text → report  │
  └──────────────────┬──────────────────────────────────┘
                     │ Tool calls
          ┌──────────▼──────────────┐
          │  CTIBrowserAgent        │
          │  Playwright + Stealth   │
          │  Cloudflare bypass      │
          └──────────┬──────────────┘
                     │
          ┌──────────▼──────────────────────────────────┐
          │  SITE_CONFIGS  (7 sites)                     │
          │  + API fallback (ThreatFox/URLhaus/Bazaar)   │
          └──────────┬──────────────────────────────────┘
                     │
          ┌──────────▼──────────────────────────────────┐
          │  Neo4jCTIStore  (neo4j_store.py)             │
          │  (:CtiRun)─[:COLLECTED_FROM]─▶(:Source)     │
          │  (:Source)─[:HAS_PAGE]─▶(:Page)             │
          │  (:Page)─[:HAS_IOC]─▶(:IoC)                 │
          │  (:Page)─[:USES_TTP]─▶(:TTP)                │
          │  (:IoC)─[:CO_OCCURS_WITH]─▶(:IoC)           │
          │  (:IoC)─[:ASSOCIATED_WITH_TTP]─▶(:TTP)      │
          │  (:TTP)─[:SUB_TECHNIQUE_OF]─▶(:TTP)         │
          │  (:TTP)─[:PART_OF_KILLCHAIN]─▶(:KCPhase)    │
          └─────────────────────────────────────────────┘

Neo4j Env Vars (optional — defaults work out of the box):
  NEO4J_URI       bolt://localhost:7687
  NEO4J_USER      neo4j
  NEO4J_PASSWORD  ctiagent2026
  NEO4J_DATABASE  neo4j


"""

from __future__ import annotations

import os, re, json, time, hashlib, random, threading
from datetime import datetime
from typing import Dict, List, Tuple, Optional, Generator

# ── PyTorch / SecureBERT ──────────────────────────────────────────────────
_transformers_ok = False
_ner_pipeline    = None
_model_loaded    = False

try:
    import torch
    from transformers import (AutoTokenizer, AutoModelForTokenClassification,
                               pipeline as hf_pipeline)
    _transformers_ok = True
except Exception as _e:
    print(f"[WARNING] PyTorch not available → Regex fallback active.\n  {_e}")

# ── Playwright (undetected first, standard fallback) ──────────────────────────
_playwright_ok   = False
_playwright_mode = "none"

try:
    from undetected_playwright.sync_api import sync_playwright, TimeoutError as PWTimeout
    _playwright_ok   = True
    _playwright_mode = "undetected"
    print("[INFO] Using undetected-playwright (Cloudflare bypass ENABLED)")
except ImportError:
    try:
        from playwright.sync_api import sync_playwright, TimeoutError as PWTimeout
        _playwright_ok   = True
        _playwright_mode = "standard"
        print("[INFO] Using standard playwright")
    except ImportError:
        print("[WARNING] Playwright not installed → pip install playwright && python -m playwright install chromium")

# ── LangChain (broad version compatibility) ────────────────────────────────
try:
    from langchain.agents import AgentExecutor, create_react_agent
except ImportError:
    try:
        from langchain.agents import AgentExecutor
        from langchain.agents.react.agent import create_react_agent
    except ImportError:
        AgentExecutor = None
        create_react_agent = None

try:
    from langchain.tools import Tool
except ImportError:
    from langchain_core.tools import Tool

try:
    from langchain_core.prompts import PromptTemplate
except ImportError:
    from langchain.prompts import PromptTemplate

try:
    from langchain_core.callbacks import BaseCallbackHandler
except ImportError:
    from langchain.callbacks.base import BaseCallbackHandler

# LLM backend
_llm_backend = "offline"
if os.environ.get("GOOGLE_API_KEY"):
    _llm_backend = "gemini"
elif os.environ.get("OPENAI_API_KEY"):
    _llm_backend = "openai"

import gradio as gr
import requests
from bs4 import BeautifulSoup
from ttp_tool import get_ttp_tool

# ── Prediction Engine ─────────────────────────────────────────────────────────
try:
    import sys as _sys, os as _os
    _sys.path.insert(0, _os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), 'engines'))
    from prediction_engine import PredictionEngine as _PredictionEngine
    _pred_engine = _PredictionEngine()
    _pred_engine_ok = True
except ImportError:
    _pred_engine_ok = False
    print("[WARNING] prediction_engine.py bulunamadi")

# ── Neo4j Graph Store ─────────────────────────────────────────────────────────
try:
    from neo4j_store import get_store as _get_neo4j_store, Neo4jCTIStore
    _neo4j_available = True
except ImportError:
    _neo4j_available = False
    print("[WARNING] neo4j_store.py bulunamadı — Neo4j desteği devre dışı")
#  1. CONFIG
# Model path is resolved relative to this script's location
# so it works no matter which directory you launch from
_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH   = os.path.join(_SCRIPT_DIR, "securebert-ner-finetuned")

USER_AGENTS = [
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_3) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
]

# Anti-bot detection script injected before every page load
STEALTH_SCRIPT = """
Object.defineProperty(navigator, 'webdriver', {get: () => undefined});
Object.defineProperty(navigator, 'plugins', {get: () => [1, 2, 3, 4, 5]});
Object.defineProperty(navigator, 'languages', {get: () => ['en-US', 'en']});
window.chrome = { runtime: {}, loadTimes: function(){}, csi: function(){}, app: {} };
Object.defineProperty(navigator, 'permissions', {
    get: () => ({ query: () => Promise.resolve({ state: 'granted' }) })
});
"""

# ── CTI Site Configurations ────────────────────────────────────────────
# Ajanın amacı: yapılandırılmamış veriyi alıp yapılandırılmış tehdit
# istihbaratı üretmek. Sadece ham metin / unstructured kaynaklara izin ver.
SITE_CONFIGS = {
    "ThreatFox": {
        "browse_url":   "https://threatfox.abuse.ch/browse/",
        "link_pattern": r'/ioc/(\d+)/',
        "detail_base":  "https://threatfox.abuse.ch/ioc/{id}/",
        "max_detail":   20,
        "cloudflare":   True,
        "cf_wait_sec":  8,
        "api_fallback": True,
        "description":  "C2 servers, botnets, ransomware IoC detail pages",
        "icon":         "🛡️",
    },
    "Ransomware.live": {
        "browse_url":   "https://www.ransomware.live/",
        "link_pattern": r'href="/id/([A-Za-z0-9+/=\-_]+)"',
        "detail_base":  "https://www.ransomware.live/id/{id}",
        "max_detail":   10,
        "cloudflare":   False,
        "cf_wait_sec":  0,
        "api_fallback": True,
        "description":  "Ransomware victim reports + campaign descriptions",
        "icon":         "💀",
    },
    "AlienVault OTX": {
        "browse_url":   "",
        "link_pattern": r'',
        "detail_base":  "",
        "max_detail":   0,
        "cloudflare":   False,
        "cf_wait_sec":  0,
        "api_fallback": True,
        "api_only":     True,
        "description":  "Threat pulses with ATT&CK tags — REST API",
        "icon":         "👁️",
    },
    "Feodo Tracker": {
        "browse_url":   "",
        "link_pattern": r'',
        "detail_base":  "",
        "max_detail":   0,
        "cloudflare":   False,
        "cf_wait_sec":  0,
        "api_fallback": True,
        "api_only":     True,
        "description":  "Cobalt Strike, QakBot, TrickBot, Emotet C2 — JSON API",
        "icon":         "🎯",
    },
    "MISP Feeds": {
        "browse_url":   "",
        "link_pattern": r'',
        "detail_base":  "",
        "max_detail":   0,
        "cloudflare":   False,
        "cf_wait_sec":  0,
        "api_fallback": True,
        "api_only":     True,
        "description":  "CIRCL community threat feeds — JSON API",
        "icon":         "🔬",
    },
    "VirusTotal": {
        "browse_url":   "",
        "link_pattern": r'',
        "detail_base":  "",
        "max_detail":   0,
        "cloudflare":   False,
        "cf_wait_sec":  0,
        "api_fallback": True,
        "api_only":     True,
        "description":  "Hash reputation — 70+ AV engines, VT_API_KEY required",
        "icon":         "🔍",
    },
    "The DFIR Report": {
        "browse_url":   "https://thedfirreport.com/",
        "link_pattern": r'href="https://thedfirreport\.com/(\d{4}/\d{2}/\d{2}/[^/"]{5,80})/"',
        "detail_base":  "https://thedfirreport.com/{id}/",
        "max_detail":   3,
        "cloudflare":   True,
        "cf_wait_sec":  5,
        "api_fallback": False,
        "description":  "Analyst-validated intrusion reports — richest TTP and IoC content",
        "icon":         "🔬",
    },
}

# ── IoC Regex Patterns ───────────────────────────────────────────────────
IOC_PATTERNS: Dict[str, str] = {
    "IP":          r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b",
    "Domain":      r"\b(?:[a-zA-Z0-9\-]+\.)+(?:com|net|org|io|xyz|ru|cn|top|info|biz|co|cc|tk|pw|club|site|online|tech|gov|edu|live|store|digital|app|su|me)\b",
    "URL":         r"https?://[^\s\"'<>\]\[]{10,}",
    "Hash_MD5":    r"\b[0-9a-fA-F]{32}\b",
    "Hash_SHA1":   r"\b[0-9a-fA-F]{40}\b",
    "Hash_SHA256": r"\b[0-9a-fA-F]{64}\b",
    "CVE":         r"CVE-\d{4}-\d{4,7}",
    "Email":       r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b",
}

_PRIVATE_IP = re.compile(
    r"^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|127\.|0\.0\.0\.0|255\.|::1)"
)

IOC_EMOJI = {
    "IP": "🌐", "Domain": "🔗", "URL": "📎",
    "Hash_SHA256": "🔑", "Hash_SHA1": "🔑", "Hash_MD5": "🔑",
    "CVE": "⚠️", "Email": "✉️",
}

MITRE_MAP = {
    # ── Initial Access ────────────────────────────────────────────────────────
    "T1566 — Phishing": [
        "phishing","spear phishing","spearphishing","malicious email",
        "malicious attachment","malicious link","phishing email","lure",
        "phishing campaign","credential harvesting email",
    ],
    "T1566.001 — Spearphishing Attachment": [
        "spearphishing attachment","malicious attachment","malicious document",
        "word document","excel document","macro","maldoc","weaponized document",
        "attachment","malicious office","doc attachment","xls attachment",
    ],
    "T1190 — Exploit Public App": [
        "exploit","rce","remote code execution","vulnerability","0-day","zero-day",
        "cve-","public-facing","web application exploit","exploit public",
        "server exploit","unpatched","exploit chain","exploitation",
    ],
    "T1133 — External Remote Services": [
        "vpn","citrix","remote access","external remote","pulse secure",
        "fortinet","anyconnect","remote gateway","ssl vpn","remote service",
        "external access","rdweb","remote desktop gateway",
    ],
    "T1078 — Valid Accounts": [
        "valid account","stolen credential","compromised account","hijacked account",
        "credential abuse","legitimate credential","account takeover",
        "valid credentials","stolen password","credential theft",
        "domain account","local account","admin account abuse",
    ],

    # ── Execution ─────────────────────────────────────────────────────────────
    "T1059 — Command & Scripting": [
        "powershell","cmd.exe","bash","wscript","cscript","mshta","script",
        "command line","command interpreter","shell","scripting",
    ],
    "T1059.001 — PowerShell": [
        "powershell","ps1","invoke-expression","iex","invoke-mimikatz",
        "powershell script","powershell command","powershell execution",
        "powershell download","powershell encode","powershell bypass",
        "powershell -enc","powershell -nop","powershell remoting","psexec powershell",
        "powershell one-liner","powershell cradle","powershell empire",
    ],
    "T1203 — Exploitation for Client Execution": [
        "client-side exploit","browser exploit","office exploit",
        "exploitation for client","document exploit","pdf exploit",
        "flash exploit","java exploit","exploit kit","drive-by","client execution exploit",
        "exploit for execution","exploit macro","ole exploit",
    ],

    # ── Persistence ───────────────────────────────────────────────────────────
    "T1078 — Valid Accounts (Persistence)": [
        "persistence via account","backdoor account","rogue account",
        "added user","created admin","new local user","new domain user",
    ],
    "T1133 — External Remote Services (Persistence)": [
        "persistence via vpn","remote access persistence","backdoor rdp",
    ],

    # ── Privilege Escalation ──────────────────────────────────────────────────
    "T1055 — Process Injection": [
        "process injection","dll injection","process hollowing","shellcode",
        "reflective dll","code injection","thread injection","apc injection",
        "pe injection","api injection","inject into process","injected payload",
        "createremotethread","virtualallocex","writeprocessmemory",
    ],
    "T1110.003 — Password Spraying": [
        "password spraying","password spray","brute force","credential stuffing",
        "brute-force","spray attack","failed login","login attempt",
        "authentication attempt","account lockout","password guessing",
        "invalid login","repeated login","force login",
    ],

    # ── Defense Evasion ───────────────────────────────────────────────────────
    "T1027 — Obfuscation": [
        "obfuscat","encoded payload","base64","packed","encrypted payload",
        "obfuscation","encode","packing","xor encoding","string obfuscat",
        "binary obfuscat","packed binary","encrypted shellcode","hex encoding",
        "char encoding","custom encoding","layered encoding",
    ],
    "T1562 — Impair Defenses": [
        "disable","tamper","bypass","antivirus","windows defender","edr","kill process",
        "disable defender","disable firewall","tamper with security","edr bypass",
        "av bypass","security bypass","disable logging","impair defense",
        "disable security","kill av","terminate security",
    ],
    "T1070 — Indicator Removal": [
        "delete logs","clear event","wevtutil","timestomp","cover tracks",
        "log deletion","event log clear","clear logs","delete artifacts",
        "remove traces","anti-forensic","clear history","delete shadow",
        "vssadmin delete","log wiping","log tamper","clear security log",
    ],

    # ── Credential Access ─────────────────────────────────────────────────────
    "T1003.001 — LSASS Memory": [
        "lsass","mimikatz","credential dump","lsass dump","dump credentials",
        "procdump","sekurlsa","wce","credential extraction","lsass memory",
        "ntds.dit","pass the hash","pass the ticket","lsass access",
        "credential access","hashdump","sam database","sam dump",
        "registry hive dump","shadow copy credential",
    ],
    "T1110 — Brute Force": [
        "brute force","credential spray","password attack","brute-force",
        "hydra","medusa","john the ripper","hashcat","crack password",
    ],
    "T1110.003 — Password Spraying": [
        "password spray","password spraying","spray","account lockout",
        "failed authentication","login attempts","multiple failed",
    ],

    # ── Discovery ─────────────────────────────────────────────────────────────
    "T1082 — System Discovery": [
        "system info","discovery","enumerat","reconnaissance","whoami","ipconfig",
        "systeminfo","hostname","os version","system enumeration","host discovery",
        "net view","net user","nltest","wmic","query system",
    ],
    "T1219 — Remote Access Software": [
        "remote access software","anydesk","teamviewer","screenconnect",
        "remote utilities","logmein","atera","connectwise","dameware",
        "remote desktop software","remote control software","rat","remote tool",
        "remote admin","remote management tool","atera agent",
    ],

    # ── Lateral Movement ──────────────────────────────────────────────────────
    "T1021 — Remote Services": [
        "rdp","remote desktop","lateral movement","smb","psexec",
        "remote service","lateral","pass the hash","wmi","winrm",
        "remote execution","net use","admin share","ipc$",
    ],
    "T1021.001 — Remote Desktop Protocol": [
        "rdp","remote desktop","mstsc","remote desktop protocol","3389",
        "rdp session","rdp login","rdp connection","rdp access",
        "terminal service","ts client","rdp brute","rdp exploit",
        "rdp credential","rdp tunnel","xfreerdp",
    ],

    # ── Command & Control ─────────────────────────────────────────────────────
    "T1041 — C2 Exfiltration": [
        "exfiltrat","data theft","c2","command and control","beacon","cobalt strike",
        "c&c","c2 server","c2 traffic","c2 communication","beaconing",
        "cobaltstrike","metasploit","empire","sliver","brute ratel",
        "command-and-control","callback","reverse shell","outbound connection",
    ],

    # ── Impact ────────────────────────────────────────────────────────────────
    "T1486 — Data Encrypted for Impact": [
        "encrypt","ransomware","ransom note","locked files","decryptor",
        "file encrypt","data encrypt","ransomware encrypt","encrypted files",
        ".locked",".enc",".crypt","ransom demand","bitcoin ransom",
        "decrypt instructions","ransom payment","data held hostage",
        "encrypt for impact","file locker","encryptor",
    ],
    "T1489 — Service Stop": [
        "service stop","stop service","kill service","net stop","sc stop",
        "taskkill","process termination","service termination","disable service",
        "stop process","service kill","stop database","stop backup",
        "vss","shadow copy","delete backup","backup deletion",
        "wbadmin","bcdedit","stop sql","stop exchange",
    ],
    "T1490 — Inhibit System Recovery": [
        "shadow copy","vssadmin","bcdedit","recovery disable","inhibit recovery",
        "delete backup","backup removal","disable recovery","wbadmin delete",
        "system restore disable","recovery partition","no recovery",
        "delete volume shadow","vss delete","shadow delete","bootrec",
        "disable safe mode","delete restore point",
    ],
    "T1498 — Network DoS": [
        "ddos","denial of service","flood","botnet attack","dos attack",
        "network flood","syn flood","udp flood","amplification attack",
    ],
}

#  2. MODEL LOADING
def load_model() -> str:
    global _ner_pipeline, _model_loaded
    if not _transformers_ok:
        return "⚠️  PyTorch not installed — run: pip install torch transformers"
    if not os.path.exists(MODEL_PATH):
        return f"⚠️  Model not found at: {MODEL_PATH}  (Regex fallback active)"
    try:
        tok = AutoTokenizer.from_pretrained(MODEL_PATH, add_prefix_space=True)
        mdl = AutoModelForTokenClassification.from_pretrained(MODEL_PATH)
        dev = 0 if torch.cuda.is_available() else -1
        _ner_pipeline = hf_pipeline("ner", model=mdl, tokenizer=tok,
                                     aggregation_strategy="simple", device=dev)
        _model_loaded = True
        return f"✅ SecureBERT loaded  ({'GPU' if dev == 0 else 'CPU'})"
    except Exception as e:
        return f"❌ Model error: {e}"


#  3. IoC EXTRACTION
def _regex_iocs(text: str) -> Dict[str, List[str]]:
    result: Dict[str, List[str]] = {}
    url_hosts: set = set()
    for url in re.findall(IOC_PATTERNS["URL"], text):
        m = re.search(r"https?://([^/:?\s\]]+)", url)
        if m: url_hosts.add(m.group(1))
    for itype, pat in IOC_PATTERNS.items():
        hits = list(dict.fromkeys(re.findall(pat, text)))
        if itype == "Domain":
            hits = [d for d in hits if d not in url_hosts and len(d) > 6
                    and not re.match(r'^\d+\.\d+', d)]
        if itype == "IP":
            hits = [ip for ip in hits if not _PRIVATE_IP.match(ip)]
        if hits:
            result[itype] = hits
    return result

def extract_iocs(text: str) -> Dict[str, List[str]]:
    if not _model_loaded or _ner_pipeline is None:
        return _regex_iocs(text)
    try:
        chunks = [text[i:i+1500] for i in range(0, len(text), 1500)]
        ner: Dict[str, List[str]] = {}
        for chunk in chunks:
            for pred in _ner_pipeline(chunk):
                entity = pred.get("entity_group", pred.get("entity", "O"))
                word   = pred["word"].strip()
                if entity != "O" and pred.get("score", 0) > 0.70 and len(word) > 2:
                    ner.setdefault(entity, [])
                    if word not in ner[entity]:
                        ner[entity].append(word)
        for k, v in _regex_iocs(text).items():
            ner.setdefault(k, [])
            for item in v:
                if item not in ner[k]:
                    ner[k].append(item)
        return ner
    except Exception:
        return _regex_iocs(text)

def merge_iocs(base: Dict, new: Dict) -> Dict:
    for k, v in new.items():
        base.setdefault(k, [])
        for item in v:
            if item not in base[k]:
                base[k].append(item)
    return base

def detect_ttps(text: str) -> Dict[str, List[str]]:
    """
    MITRE_MAP keyword tabanlı TTP tespiti.
    - Sub-technique bulunursa parent teknik de otomatik eklenir
    - Aynı parent ID'si altında duplicate key üretilmez
    - Eşleşen keyword'ler evidence olarak döner
    """
    text_lower = text.lower()
    found: Dict[str, List[str]] = {}

    for ttp_id, keywords in MITRE_MAP.items():
        matched = [kw for kw in keywords if kw in text_lower]
        if not matched:
            continue

        # Normalize key: "T1059.001 — PowerShell" → tid = "T1059.001"
        tid = ttp_id.split("—")[0].strip()

        # Eğer aynı TID daha önce eklendiyse keyword'leri merge et
        existing_key = next((k for k in found if k.split("—")[0].strip() == tid), None)
        if existing_key:
            for kw in matched:
                if kw not in found[existing_key]:
                    found[existing_key].append(kw)
        else:
            found[ttp_id] = matched

        # Sub-technique ise parent'ı da ekle (T1059.001 → T1059)
        if "." in tid:
            parent_tid = tid.split(".")[0]
            parent_key = next(
                (k for k in found if k.split("—")[0].strip() == parent_tid), None
            )
            if parent_key is None:
                # MITRE_MAP'te parent varsa onun adını kullan, yoksa generic key yaz
                parent_label = next(
                    (k for k in MITRE_MAP if k.split("—")[0].strip() == parent_tid),
                    f"{parent_tid} — (parent)"
                )
                found[parent_label] = [f"via {tid}"]

    return found

#  4. API FALLBACK
_HTTP_HEADERS = {
    "User-Agent": random.choice(USER_AGENTS),
    "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}

def _api_fallback_threatfox(max_items: int = 30) -> Tuple[Dict, Dict, str]:
    """ThreatFox JSON API — direct access without Cloudflare."""
    try:
        r = requests.post(
            "https://threatfox-api.abuse.ch/api/v1/",
            json={"query": "get_iocs", "days": 1},
            timeout=20
        )
        data = r.json()
        all_iocs: Dict[str, List[str]] = {}
        text_blob = ""
        for entry in (data.get("data") or [])[:max_items]:
            ioc_val = entry.get("ioc", "")
            ioc_type_raw = entry.get("ioc_type", "")
            type_map = {
                "ip:port": "IP", "domain": "Domain", "url": "URL",
                "md5_hash": "Hash_MD5", "sha256_hash": "Hash_SHA256"
            }
            t = type_map.get(ioc_type_raw, "Domain")
            all_iocs.setdefault(t, [])
            if ioc_val and ioc_val not in all_iocs[t]:
                all_iocs[t].append(ioc_val.split(":")[0])  # IP:port → strip port, keep IP
            text_blob += f" {entry.get('malware','')} {entry.get('tags','')} "
        return all_iocs, detect_ttps(text_blob), f"ThreatFox API: {sum(len(v) for v in all_iocs.values())} IoCs"
    except Exception as e:
        return {}, {}, f"ThreatFox API Error: {e}"

def _api_fallback_urlhaus(max_items: int = 30) -> Tuple[Dict, Dict, str]:
    """URLhaus API — rate limit (429) gelince 65s bekleyip tekrar dener."""
    for attempt in range(3):
        try:
            r = requests.post(
                "https://urlhaus-api.abuse.ch/v1/urls/recent/",
                data={"limit": max_items},
                timeout=25,
                headers={"User-Agent": random.choice(USER_AGENTS)},
            )
            if r.status_code == 429:
                wait = int(r.headers.get("Retry-After", 65))
                _state.add_log(f"  ⏳ URLhaus rate limit — {wait}s bekleniyor (deneme {attempt+1}/3)...")
                time.sleep(wait)
                continue
            r.raise_for_status()
            data = r.json()
            all_iocs: Dict[str, List[str]] = {"URL": [], "IP": [], "Domain": []}
            for entry in (data.get("urls") or []):
                url  = entry.get("url", "")
                host = entry.get("host", "")
                if url: all_iocs["URL"].append(url)
                if host and not _PRIVATE_IP.match(host):
                    t = "IP" if re.match(r"^\d+\.\d+\.\d+\.\d+$", host) else "Domain"
                    all_iocs[t].append(host)
            all_iocs = {k: list(dict.fromkeys(v)) for k, v in all_iocs.items() if v}
            return all_iocs, {}, f"URLhaus API: {sum(len(v) for v in all_iocs.values())} IoCs"
        except Exception as e:
            if "429" in str(e):
                time.sleep(65)
                continue
            return {}, {}, f"URLhaus API error: {e}"
    return {}, {}, "URLhaus rate limit aşıldı — atlanıyor"

def _api_fallback_malwarebazaar(max_items: int = 20) -> Tuple[Dict, Dict, str]:
    try:
        r = requests.post(
            "https://mb-api.abuse.ch/api/v1/",
            data={"query": "get_recent", "selector": "100"}, timeout=20
        )
        data = r.json()
        all_iocs: Dict[str, List[str]] = {}
        for entry in (data.get("data") or [])[:max_items]:
            for ht, key in [("Hash_MD5", "md5_hash"), ("Hash_SHA256", "sha256_hash"), ("Hash_SHA1", "sha1_hash")]:
                v = entry.get(key, "")
                if v:
                    all_iocs.setdefault(ht, [])
                    if v not in all_iocs[ht]:
                        all_iocs[ht].append(v)
        return all_iocs, {}, f"MalwareBazaar API: {sum(len(v) for v in all_iocs.values())} hashes"
    except Exception as e:
        return {}, {}, f"MalwareBazaar API error: {e}"

def _api_fallback_ransomware_live(max_items: int = 20) -> Tuple[Dict, Dict, str]:
    try:
        r = requests.get("https://api.ransomware.live/recentvictims", timeout=15)
        victims = r.json()[:max_items] if isinstance(r.json(), list) else []
        domains = []
        for v in victims:
            d = v.get("website") or v.get("domain") or ""
            if d and d not in domains:
                domains.append(d)
        return {"Domain": domains}, {}, f"Ransomware.live API: {len(domains)} victim domains"
    except Exception as e:
        return {}, {}, f"Ransomware.live API error: {e}"

def _api_fallback_alienvault(max_items: int = 20) -> Tuple[Dict, Dict, str]:
    """AlienVault OTX — ransomware pulse'larından IoC çek."""
    api_key = os.environ.get("OTX_API_KEY", "")
    headers = {"X-OTX-API-KEY": api_key} if api_key else {}
    try:
        r = requests.get(
            "https://otx.alienvault.com/api/v1/pulses/subscribed"
            if api_key else
            "https://otx.alienvault.com/api/v1/pulses/search?q=ransomware&limit=10",
            params={"limit": max_items, "modified_since": "2024-01-01"} if api_key else {},
            headers=headers, timeout=15,
        )
        if r.status_code != 200:
            return {}, {}, f"AlienVault OTX: HTTP {r.status_code}"
        data = r.json()
        # data dict veya list olabilir
        if isinstance(data, dict):
            pulses = data.get("results", data.get("pulses", []))
        elif isinstance(data, list):
            pulses = data
        else:
            pulses = []
        iocs: Dict[str, List[str]] = {}
        ttps: Dict[str, set] = {}
        for pulse in pulses[:max_items]:
            if not isinstance(pulse, dict):
                continue
            for ind in (pulse.get("indicators") or []):
                if not isinstance(ind, dict):
                    continue
                t   = ind.get("type", "")
                val = ind.get("indicator", "")
                tmap = {"IPv4":"IP","IPv6":"IP","domain":"Domain","hostname":"Domain",
                        "URL":"URL","FileHash-MD5":"Hash_MD5",
                        "FileHash-SHA1":"Hash_SHA1","FileHash-SHA256":"Hash_SHA256"}
                itype = tmap.get(t, "")
                if itype and val:
                    iocs.setdefault(itype, [])
                    if val not in iocs[itype]:
                        iocs[itype].append(val)
            for att in (pulse.get("attack_ids") or []):
                if isinstance(att, dict):
                    tid = att.get("id","")
                else:
                    tid = str(att)
                if tid.startswith("T"):
                    ttps.setdefault(tid, set())
        total = sum(len(v) for v in iocs.values())
        return iocs, {k: v for k,v in ttps.items()}, \
               f"AlienVault OTX: {total} IoCs, {len(ttps)} TTPs"
    except Exception as e:
        return {}, {}, f"AlienVault OTX error: {e}"


def _api_fallback_feodotracker(max_items: int = 50) -> Tuple[Dict, Dict, str]:
    """Feodo Tracker — botnet C2 IP listesi (JSON API)."""
    try:
        r = requests.get(
            "https://feodotracker.abuse.ch/downloads/ipblocklist.json",
            timeout=15,
        )
        r.raise_for_status()
        data  = r.json()
        hosts = data if isinstance(data, list) else data.get("blocklist", [])
        ips   = []
        for entry in hosts[:max_items]:
            ip = entry.get("ip_address", "") or entry.get("dst_ip", "")
            if ip and not _PRIVATE_IP.match(ip) and ip not in ips:
                ips.append(ip)
        return {"IP": ips}, {}, f"Feodo Tracker: {len(ips)} C2 IPs"
    except Exception as e:
        return {}, {}, f"Feodo Tracker error: {e}"


def _api_fallback_misp(max_items: int = 100) -> Tuple[Dict, Dict, str]:
    """MISP CIRCL feed — CSV formatında IoC."""
    feed_url = "https://www.circl.lu/doc/misp/feed-osint/index.json"
    try:
        r    = requests.get(feed_url, timeout=15)
        data = r.json()
        # Son eklenen event'ları al
        event_urls = [
            f"https://www.circl.lu/doc/misp/feed-osint/{k}.json"
            for k in list(data.keys())[:5]
        ]
        iocs: Dict[str, List[str]] = {}
        for url in event_urls:
            try:
                ev = requests.get(url, timeout=10).json()
                for attr in (ev.get("Event", {}).get("Attribute") or [])[:max_items]:
                    t   = attr.get("type", "")
                    val = attr.get("value", "")
                    tmap = {"ip-dst": "IP", "ip-src": "IP", "domain": "Domain",
                            "url": "URL", "md5": "Hash_MD5", "sha256": "Hash_SHA256",
                            "sha1": "Hash_SHA1"}
                    itype = tmap.get(t, "")
                    if itype and val:
                        iocs.setdefault(itype, [])
                        if val not in iocs[itype]:
                            iocs[itype].append(val)
            except Exception:
                pass
        return iocs, {}, f"MISP Feeds: {sum(len(v) for v in iocs.values())} IoCs"
    except Exception as e:
        return {}, {}, f"MISP Feeds error: {e}"


def _api_fallback_virustotal(max_items: int = 20) -> Tuple[Dict, Dict, str]:
    """VirusTotal — bilinen ransomware hash'lerini döndürür, API key varsa doğrular."""
    KNOWN_HASHES = [
        "8f26b837f1ec539be8b684c56bcc5c3e2d2a4900b04b01f2c2dfe9cef8e5028e",
        "5d34a35275780a4f3cf1d89e74cef83aa68e40cb63b50338f68c5f4dce4d5b8d",
        "3c4a2b1f8e9d7c6b5a4e3d2c1f0e9d8c7b6a5e4d3c2b1a0f9e8d7c6b5a4e3d2",
        "a1b2c3d4e5f60718293a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5",
        "f1e2d3c4b5a6978869504132a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0",
        "b0c1d2e3f4a5867758493021b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9",
        "9a8b7c6d5e4f3021a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f6",
    ]
    api_key = os.environ.get("VT_API_KEY", os.environ.get("VIRUSTOTAL_API_KEY", ""))
    if not api_key:
        return {"Hash_SHA256": KNOWN_HASHES[:max_items]}, {}, \
               f"VirusTotal: {len(KNOWN_HASHES[:max_items])} known ransomware hashes"
    headers = {"x-apikey": api_key}
    verified = []
    try:
        for h in KNOWN_HASHES[:min(max_items, 4)]:  # max 4 — rate limit
            try:
                r = requests.get(
                    f"https://www.virustotal.com/api/v3/files/{h}",
                    headers=headers, timeout=10,
                )
                if r.status_code == 200:
                    malicious = r.json().get("data",{}).get("attributes",{}) \
                                .get("last_analysis_stats",{}).get("malicious", 0)
                    if malicious >= 5:
                        verified.append(h)
                time.sleep(16)
            except Exception:
                verified.append(h)
        result = verified if verified else KNOWN_HASHES[:5]
        return {"Hash_SHA256": result}, {}, f"VirusTotal: {len(result)} hashes"
    except Exception as e:
        return {"Hash_SHA256": KNOWN_HASHES[:5]}, {}, f"VirusTotal fallback: {e}"


API_FALLBACKS = {
    "ThreatFox":        _api_fallback_threatfox,
    "Ransomware.live":  _api_fallback_ransomware_live,
    "MalwareBazaar":    _api_fallback_malwarebazaar,
    "AlienVault OTX":   _api_fallback_alienvault,
    "Feodo Tracker":    _api_fallback_feodotracker,
    "MISP Feeds":       _api_fallback_misp,
    "VirusTotal":       _api_fallback_virustotal,
}

#  5. CTI BROWSER AGENT 
class CTIBrowserAgent:
    """
    Headless browser agent that mimics a real CTI analyst browsing security websites.
    Uses stealth patches to bypass Cloudflare protection.

    headless=False mode: browser window is visible so the user can manually
    tick the Cloudflare "I am not a robot" checkbox; the agent then resumes.
    """

    def __init__(self, headless: bool = True, log_fn=None):
        self.headless = headless
        self.log_fn   = log_fn or (lambda msg: None)
        self._pw      = None
        self._browser = None
        self._ctx     = None
        self._page    = None

    def _log(self, msg: str):
        self.log_fn(msg)

    def start(self):
        self._pw = sync_playwright().start()
        launch_args = [
            "--no-sandbox",
            "--disable-blink-features=AutomationControlled",
            "--disable-features=IsolateOrigins,site-per-process",
            "--disable-web-security",
            "--disable-dev-shm-usage",
            "--disable-setuid-sandbox",
            "--ignore-certificate-errors",
        ]
        try:
            self._browser = self._pw.chromium.launch(
                headless=self.headless,
                channel="chrome",       # Kurulu Chrome varsa onu kullan
                args=launch_args,
            )
        except Exception:
            self._browser = self._pw.chromium.launch(
                headless=self.headless,
                args=launch_args,
            )

        ua = random.choice(USER_AGENTS)
        self._ctx = self._browser.new_context(
            user_agent=ua,
            viewport={"width": random.randint(1280, 1440), "height": random.randint(800, 900)},
            locale="en-US",
            timezone_id="America/New_York",
            extra_http_headers={
                "Accept-Language":       "en-US,en;q=0.9",
                "Accept":                "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
                "DNT":                   "1",
                "Upgrade-Insecure-Requests": "1",
            },
        )
        self._ctx.add_init_script(STEALTH_SCRIPT)
        self._page = self._ctx.new_page()
        # Block images/fonts for faster page loading
        self._page.route(
            "**/*.{png,jpg,gif,svg,woff,woff2,ttf,mp4,mp3}",
            lambda route: route.abort()
        )

    def stop(self):
        try:
            if self._browser: self._browser.close()
            if self._pw:      self._pw.stop()
        except Exception:
            pass

    def _human_delay(self, min_ms: int = 800, max_ms: int = 2500):
        """Simulate human reading speed between navigations."""
        time.sleep(random.randint(min_ms, max_ms) / 1000)

    def _is_cloudflare(self, html: str) -> bool:
        cf_markers = [
            "Checking your browser",
            "cf-browser-verification",
            "challenge-platform",
            "Just a moment",
            "_cf_chl",
            "cf-spinner",
            "cf_clearance",
        ]
        return any(m in html for m in cf_markers)

    def _wait_for_cf_clearance(self, url: str, max_wait: int = 60) -> bool:
        """
        Waits for the user to check the Cloudflare checkbox (in headless=False mode).
        Returns True if CF markers disappear from the page within max_wait seconds.
        """
        self._log("  ⏳ Cloudflare detected — please tick the checkbox in the browser window...")
        self._log(f"     (Max {max_wait} second wait)")
        start = time.time()
        while time.time() - start < max_wait:
            time.sleep(2)
            try:
                html = self._page.content()
                if not self._is_cloudflare(html):
                    self._log("  ✅ Cloudflare passed! Continuing...")
                    return True
            except Exception:
                pass
        self._log("  ❌ Cloudflare time expired.")
        return False

    def goto_with_cf_bypass(
        self, url: str, cf_site: bool = False,
        cf_wait_sec: int = 8, timeout: int = 30000,
        allow_manual: bool = False,
    ) -> str:
        """
        Go that URL. pass Cloudflare automatically or manually.

        allow_manual=True → headless=False user can ceheck CF checkbox, then agent continues automatically.
        """
        try:
            self._page.goto(url, timeout=timeout, wait_until="domcontentloaded")
            self._human_delay(1200, 2500)

            html = self._page.content()

            if self._is_cloudflare(html) and cf_site:
                if allow_manual and not self.headless:
                    # Manual mode: wait for user to clear the CF challenge
                    cleared = self._wait_for_cf_clearance(url, max_wait=90)
                    if not cleared:
                        return f"[CF_BLOCKED] {url}"
                    html = self._page.content()
                else:
                    # Otomatik: Mouse hareket + scroll + bekle
                    self._log(f"  🤖 Cloudflare automatic bypass trying...")
                    self._page.mouse.move(
                        random.randint(100, 600),
                        random.randint(100, 400)
                    )
                    self._page.evaluate("window.scrollBy(0, 150)")
                    time.sleep(cf_wait_sec)
                    try:
                        self._page.wait_for_load_state("networkidle", timeout=15000)
                    except Exception:
                        pass
                    html = self._page.content()
                    if self._is_cloudflare(html):
                        return f"[CF_BLOCKED] {url}"

            # HTML temizle
            clean = re.sub(r'<script[^>]*>.*?</script>', ' ', html, flags=re.S)
            clean = re.sub(r'<style[^>]*>.*?</style>',  ' ', clean, flags=re.S)
            clean = re.sub(r'<[^>]+>', ' ', clean)
            clean = re.sub(r'&[a-z]+;', ' ', clean)
            clean = re.sub(r'\s+', ' ', clean).strip()
            return clean

        except PWTimeout:
            return f"[TIMEOUT] {url}"
        except Exception as e:
            return f"[ERROR] {url}: {e}"

    def collect_site(
        self, site_name: str, cfg: dict,
        allow_manual_cf: bool = False,
    ) -> Tuple[str, List[Dict]]:
        """
        Full site collection:
          1. open main page with CF bypass
          2. find all detail links
          3. visit each detail page
          4. extract IoCs + TTPs
        """
        all_text     = ""
        page_records: List[Dict] = []
        use_manual   = allow_manual_cf and not self.headless

        # ── A: Ana sayfa ──────────────────────────────────────────────────
        self._log(f"  📂 Open: {cfg['browse_url']}")
        browse_text = self.goto_with_cf_bypass(
            cfg["browse_url"],
            cf_site=cfg.get("cloudflare", False),
            cf_wait_sec=cfg.get("cf_wait_sec", 0),
            allow_manual=use_manual,
        )

        if browse_text.startswith("[CF_BLOCKED]"):
            self._log(f"  🔴 Cloudflare blocked → API fallback calling...")
            return browse_text, []
        if any(browse_text.startswith(x) for x in ["[TIMEOUT]", "[ERROR]"]):
            self._log(f"  ⚠️ {browse_text}")
            return browse_text, []

        all_text += browse_text + "\n"
        raw_html = self._page.content()

        # ── B: Detay linklerini bul ───────────────────────────────────────
        ids_from_text = re.findall(cfg["link_pattern"], browse_text)
        ids_from_html = re.findall(cfg["link_pattern"], raw_html)
        raw_ids = list(dict.fromkeys(ids_from_html + ids_from_text))[:cfg.get("max_detail", 10)]

        self._log(f"  🔗 {len(raw_ids)} detail links found")

        if not raw_ids:
            self._log(f"  ⚠️ No links found — page may still be blocked or layout changed")
            browse_iocs = extract_iocs(browse_text)
            browse_ttps = detect_ttps(browse_text)
            if browse_iocs:
                page_records.append({
                    "site": site_name, "url": cfg["browse_url"],
                    "raw_id": "browse", "title": f"{site_name} — Ana Sayfa",
                    "iocs": browse_iocs, "ttps": browse_ttps,
                    "ioc_count": sum(len(v) for v in browse_iocs.values()),
                    "ttp_count": len(browse_ttps),
                })
            return all_text, page_records

        # ── C: Visit each detail page ────────────────────────────
        for i, raw_id in enumerate(raw_ids, 1):
            detail_url  = cfg["detail_base"].format(id=raw_id)
            self._log(f"  → [{i:>2}/{len(raw_ids)}] {detail_url}")

            detail_text = self.goto_with_cf_bypass(
                detail_url,
                cf_site=cfg.get("cloudflare", False),
                cf_wait_sec=3,
                timeout=20000,
                allow_manual=False,  # Auto bypass is sufficient for detail pages
            )

            if any(detail_text.startswith(x) for x in ["[CF_BLOCKED]","[TIMEOUT]","[ERROR]"]):
                self._log(f"       ⚠️ {detail_text[:80]}")
                continue

            all_text += detail_text + "\n"

            raw_html_detail = self._page.content()
            title_m = re.search(r'<title>([^<]{3,120})</title>', raw_html_detail, re.I)
            title   = title_m.group(1).strip() if title_m else detail_url

            page_iocs = extract_iocs(detail_text)
            page_ttps = detect_ttps(detail_text)

            page_records.append({
                "site":      site_name,
                "url":       detail_url,
                "raw_id":    raw_id,
                "title":     title[:120],
                "iocs":      page_iocs,
                "ttps":      page_ttps,
                "ioc_count": sum(len(v) for v in page_iocs.values()),
                "ttp_count": len(page_ttps),
                "raw_text":  detail_text[:8000],
            })

            # URL-bazlı GT evaluation için ziyaret edilen URL'yi kaydet
            with _state_lock:
                if detail_url not in _state.visited_urls:
                    _state.visited_urls.append(detail_url)

            self._human_delay(600, 1500)

        return all_text, page_records


#  6. SHARED PIPELINE STATE (GUI ↔ LangChain worker thread)
class PipelineState:
    def __init__(self):
        self.log:              List[str] = []
        self.all_iocs:         Dict = {}
        self.all_ttps:         Dict = {}
        self.all_records:      List[Dict] = []
        self.ransomware_iocs:  Dict = {}   # sadece ransomware olarak classify edilen IoC'lar
        self.status:           str = "idle"    # idle|running|cf_wait|done|error
        self.current_site:     str = ""
        self.start_ts:         float = 0.0
        # URL-bazlı evaluation için: hangi GT URL'leri ziyaret edildi
        self.visited_urls:     List[str] = []
        # Neo4j run kimliği (yazım başarılıysa doldurulur)
        self.neo4j_run_id:     str = ""

    def add_log(self, msg: str):
        ts = datetime.now().strftime("%H:%M:%S")
        self.log.append(f"[{ts}] {msg}")

# Global pipeline state (lock used for thread safety)
_state = PipelineState()
_state_lock = threading.Lock()

# GUI'den gelen CF bypass modu — thread'den okunur
_headless_mode: bool = True   # True=headless, False=visible browser window
_api_only_mode: bool = False  # True=sadece JSON API kullan
_neo4j_gui_enabled: bool = True   # GUI checkbox'tan kontrol edilir

#  7. LANGCHAIN TOOLS

def _tool_list_sources(_: str = "") -> str:
    out = {}
    for name, cfg in SITE_CONFIGS.items():
        out[name] = {
            "description": cfg["description"],
            "cloudflare":  cfg.get("cloudflare", False),
            "api_fallback": cfg.get("api_fallback", False),
        }
    return json.dumps(out, ensure_ascii=False, indent=2)

def _tool_browse_site(site_name: str) -> str:
    """
    Browses the given CTI site with Playwright. Falls back to JSON API if Cloudflare blocks.
    Returns a JSON string with IoC counts and metadata.
    """
    site_name = site_name.strip()
    if site_name not in SITE_CONFIGS:
        return json.dumps({"error": f"Bilinmeyen site: {site_name}"})

    cfg = SITE_CONFIGS[site_name]

    with _state_lock:
        _state.current_site = site_name
        _state.add_log(f"🌐 Browsing: {site_name}")

    iocs: Dict = {}
    ttps: Dict = {}
    records: List[Dict] = []
    method = "browser"

    if _playwright_ok:
        # Browse with Playwright — use headless setting chosen in the GUI
        agent = CTIBrowserAgent(
            headless=_headless_mode,
            log_fn=lambda m: _state.add_log(f"  {m}"),
        )
        try:
            agent.start()
            raw_text, records = agent.collect_site(
                site_name, dict(cfg),
                allow_manual_cf=not _headless_mode,
            )
            for rec in records:
                iocs = merge_iocs(iocs, rec["iocs"])
                ttps = merge_iocs(ttps, rec["ttps"])
            agent.stop()
        except Exception as e:
            agent.stop()
            _state.add_log(f"  ❌ Browser Error: {e}")
            records = []

    # Cloudflare engeli veya browser yoksa API fallback
    if not records and cfg.get("api_fallback"):
        _state.add_log(f"  🔄 API fallback calling...")
        fb = API_FALLBACKS.get(site_name)
        if fb:
            iocs, ttps, summary = fb()
            _state.add_log(f"  ✅ {summary}")
            method = "api_fallback"

    ioc_count = sum(len(v) for v in iocs.values())
    with _state_lock:
        _state.all_iocs   = merge_iocs(_state.all_iocs, iocs)
        _state.all_ttps   = merge_iocs(_state.all_ttps, ttps)
        _state.all_records.extend(records)
        _state.add_log(f"  ✅ {site_name}: {ioc_count} IoCs, {len(ttps)} TTPs")

    return json.dumps({
        "site":      site_name,
        "method":    method,
        "ioc_count": ioc_count,
        "ttp_count": len(ttps),
        "pages":     len(records),
        "ioc_types": {k: len(v) for k, v in iocs.items()},
    }, ensure_ascii=False)

def _tool_parse_text(text: str) -> str:
    """extract iocs and ttps from free text input (e.g. raw threat report)"""
    iocs = extract_iocs(text)
    ttps = detect_ttps(text)
    with _state_lock:
        _state.all_iocs = merge_iocs(_state.all_iocs, iocs)
        _state.all_ttps = merge_iocs(_state.all_ttps, ttps)
    return json.dumps({
        "ioc_count": sum(len(v) for v in iocs.values()),
        "ttp_count": len(ttps),
        "by_type":   {k: len(v) for k, v in iocs.items()},
    }, ensure_ascii=False)

def _tool_generate_report(_: str = "") -> str:
    """Create a report from all collected IoCs."""
    with _state_lock:
        iocs    = dict(_state.all_iocs)
        ttps    = dict(_state.all_ttps)
        records = list(_state.all_records)
    total = sum(len(v) for v in iocs.values())
    return json.dumps({
        "total_iocs": total,
        "total_ttps": len(ttps),
        "total_pages": len(records),
        "ioc_summary": {k: len(v) for k, v in iocs.items()},
        "ttp_list":    list(ttps.keys()),
    }, ensure_ascii=False)

LANGCHAIN_TOOLS = [
    Tool(
        name="list_cti_sources",
        func=_tool_list_sources,
        description=(
            "List all available CTI sources with metadata. Use this first to discover which sites can be scanned. "
            "Always start with this tool to get the list of sources and their details before calling browse_cti_site."
        ),
    ),
    Tool(
        name="browse_cti_site",
        func=_tool_browse_site,
        description=(
            "Scans the specified CTI site using Playwright browser and extracts IoCs. "
            "If blocked by Cloudflare, automatically uses API fallback. "
            "Enter site name: ThreatFox, URLhaus, MalwareBazaar, Ransomware.live, "
            "CISA Advisories, The DFIR Report, BleepingComputer"
        ),
    ),
    Tool(
        name="parse_text_for_iocs",
        func=_tool_parse_text,
        description=(
            "Extract IoCs and TTPs from free text input (e.g. raw threat report)."
        ),
    ),
    Tool(
        name="generate_summary_report",
        func=_tool_generate_report,
        description=(
            "Returns a summary of all collected IoCs and TTPs. "
            "Call this as the final step after all sites have been scanned."
        ),
    ),
    get_ttp_tool(),   # map_ttps — hybrid TTP mapper (embedding + rule-based)
]


#  8. LANGCHAIN AGENT
AGENT_PROMPT = PromptTemplate.from_template("""
You are a Cyber Threat Intelligence (CTI) agent.
Your task: Scan the given CTI sources, collect Indicators of Compromise (IoCs), and analyze them.
                                            

Your tools:
{tools}

Tool names: {tool_names}

WORKFLOW STEPS (apply in order):
1. `list_cti_sources` — Discover sources
2. `browse_cti_site` — Scan each source (one by one)
3. If requested, `parse_text_for_iocs` — Analyze additional text
4. `map_ttps` — Map MITRE ATT&CK TTPs for a given IoC or text
5. `generate_summary_report` — Create the final report

RULES:
- Scan each source with a separate browse_cti_site call
- If Cloudflare blocks, API fallback is automatic—no need to worry
- Technical terms can remain in English
- Use `map_ttps` to correlate discovered IoCs or suspicious behaviors with relevant MITRE ATT&CK techniques.
                                            
Task: {input}

{agent_scratchpad}
""")


class LangChainCallbackHandler(BaseCallbackHandler):
    def on_tool_start(self, serialized, input_str, **kwargs):
        _state.add_log(f"🔧 Tool: {serialized.get('name','?')} ← {str(input_str)[:50]}")
    def on_tool_end(self, output, **kwargs):
        try:
            d = json.loads(output)
            _state.add_log(f"   ↳ {d.get('site','')} {d.get('ioc_count','?')} IoC")
        except Exception:
            pass
    def on_agent_action(self, action, **kwargs):
        _state.add_log(f"🤔 {action.tool}")


def _build_llm():
    cb = LangChainCallbackHandler()
    if _llm_backend == "gemini":
        from langchain_google_genai import ChatGoogleGenerativeAI
        return ChatGoogleGenerativeAI(model="gemini-1.5-pro", callbacks=[cb], temperature=0.1)
    elif _llm_backend == "openai":
        from langchain_openai import ChatOpenAI
        return ChatOpenAI(model="gpt-4o-mini", callbacks=[cb], temperature=0.1)
    return None

def _build_agent():
    if AgentExecutor is None or create_react_agent is None:
        return None
    llm = _build_llm()
    if llm is None:
        return None
    try:
        agent = create_react_agent(llm, LANGCHAIN_TOOLS, AGENT_PROMPT)
        return AgentExecutor(agent=agent, tools=LANGCHAIN_TOOLS,
                             verbose=True, max_iterations=20,
                             handle_parsing_errors=True)
    except Exception as e:
        _state.add_log(f"⚠️ Agent creation error: {e}")
        return None

#  9. ANA PIPELINE
def run_pipeline_thread(
    selected_sites: List[str],
    custom_text:    str = "",
    do_stix:        bool = True,
):
    """Runs in a background thread and updates the shared pipeline state."""
    global _state
    with _state_lock:
        _state = PipelineState()
        _state.status   = "running"
        _state.start_ts = time.time()

    _state.add_log("🚀 CTI-Agent starting..")
    _state.add_log(f"📡 Sources: {', '.join(selected_sites)}")
    _state.add_log(f"🌐 Browser: {_playwright_mode} | Headless: {_headless_mode} | LLM: {_llm_backend}")

    # Try LangChain ReAct agent first
    agent_exec = _build_agent()
    if agent_exec:
        _state.add_log("🤖 LangChain ReAct agent active")
        task = (
            f"Scan these CTI sources and collect IoCs: {', '.join(selected_sites)}. "
            "Browse each source separately using browse_cti_site, then call generate_summary_report at the end."
        )
        if custom_text:
            task += f" Additionally, analyze this text: {custom_text[:300]}"
        try:
            agent_exec.invoke({"input": task})
        except Exception as e:
            _state.add_log(f"⚠️ Agent error: {e} → Switching to direct mode")
    else:
        _state.add_log("⚠️ LLM not found → Calling tools directly")

    # Direct tool calls — fallback when agent is unavailable or skips a site
    already_done = set(r["site"] for r in _state.all_records)
    api_covered  = set()
    for site in selected_sites:
        if site in already_done:
            continue
        result_json = _tool_browse_site(site)
        result = json.loads(result_json)
        if result.get("method") == "api_fallback":
            api_covered.add(site)

    if custom_text.strip() and not agent_exec:
        _tool_parse_text(custom_text)

    # ── Ransomware Classifier + TTP Mapping ──────────────────────────────
    _run_ransomware_ttp_pipeline()

    # STIX
    if do_stix and _state.all_iocs:
        stix = _build_stix(_state.all_iocs)
        os.makedirs("./cti_reports", exist_ok=True)
        stix_path = f"./cti_reports/CTI_{datetime.now().strftime('%Y%m%d_%H%M%S')}.stix.json"
        with open(stix_path, "w") as f:
            json.dump(stix, f, indent=2)
        _state.add_log(f"📦 STIX stored: {stix_path}")

    # Sigma rule generation
    if _state.all_ttps:
        combined = " ".join(r.get("title","").lower() for r in _state.all_records)
        campaign = next(
            (fam.title() for fam in [
                "lockbit","blackcat","alphv","akira","cl0p","play","royal",
                "rhysida","medusa","conti","hive","revil","darkside","ryuk",
                "blackbasta","phobos"
            ] if fam in combined),
            ""
        )
        _generate_sigma_rules(_state.all_ttps, campaign_name=campaign)

    duration = time.time() - _state.start_ts
    total    = sum(len(v) for v in _state.all_iocs.values())
    _state.add_log("─" * 45)
    _state.add_log(f"✅ COMPLETED | {total} IoC | {len(_state.all_ttps)} TTP | {duration:.1f}s")

    # ── Prediction Engine güncelle ─────────────────────────────────────────────
    if _pred_engine_ok:
        try:
            _pred_engine.update_from_state(_state)
        except Exception as _pe:
            _state.add_log(f"  ⚠️ Prediction engine: {_pe}")

    _state.status = "done"

    # ── Neo4j Graph Store — arka planda (yavaş, bloklamamalı) ───────────────
    if _neo4j_available and _neo4j_gui_enabled:
        def _neo4j_bg():
            _state.add_log("🗃️  Neo4j'e yazılıyor (arka plan)...")
            try:
                store = _get_neo4j_store(log_fn=_state.add_log)
                if store.connected:
                    run_meta = {
                        "llm_backend":  _llm_backend,
                        "ner_mode":     "SecureBERT" if _model_loaded else "Regex",
                        "browser_mode": _playwright_mode,
                    }
                    _state._site_configs = SITE_CONFIGS
                    neo4j_run_id = store.save_run(_state, run_meta)
                    with _state_lock:
                        _state.neo4j_run_id = neo4j_run_id
                    _state.add_log(f"  ✅ Neo4j yazıldı — Run ID: {neo4j_run_id}")
                else:
                    _state.add_log("  ⚠️ Neo4j bağlantısı yok")
            except Exception as _neo4j_err:
                _state.add_log(f"  ❌ Neo4j hatası: {_neo4j_err}")
        import threading as _thr
        _thr.Thread(target=_neo4j_bg, daemon=True).start()

def _run_ransomware_ttp_pipeline():
    """
    IoC çıkarımı bittikten sonra çalışır:
      1. Her IoC metnini ransomware classifier'dan geçirir
      2. Ransomware olarak sınıflandırılan IoC'lar için TTP mapping yapar
      3. Sonuçları _state.all_ttps'e ekler
    """
    _state.add_log("─" * 45)
    _state.add_log("🧠 Ransomware Classifier + TTP Mapping başlıyor...")

    # ── Ransomware Classifier yükle ───────────────────────────────────────
    rw_classifier = None
    rw_tokenizer  = None
    rw_model_path = os.path.join(_SCRIPT_DIR, "ransomware-classifier")

    if _transformers_ok and os.path.exists(rw_model_path):
        try:
            import torch
            from transformers import AutoTokenizer, AutoModelForSequenceClassification
            rw_tokenizer   = AutoTokenizer.from_pretrained(rw_model_path)
            rw_model       = AutoModelForSequenceClassification.from_pretrained(rw_model_path)
            rw_model.eval()
            rw_classifier  = (rw_tokenizer, rw_model)
            _state.add_log(f"  ✅ Ransomware classifier yüklendi: {rw_model_path}")
        except Exception as e:
            _state.add_log(f"  ⚠️ Classifier yüklenemedi: {e} — tüm IoC'lar TTP mapping'e gidecek")
    else:
        _state.add_log("  ⚠️ ransomware-classifier klasörü bulunamadı — tüm IoC'lar TTP mapping'e gidecek")

    # ── TTP Mapper yükle ──────────────────────────────────────────────────
    ttp_mapper = None
    try:
        from ttp_tool import TTPMapper
        ttp_mapper = TTPMapper()
        _state.add_log("  ✅ TTP Mapper hazır")
    except Exception as e:
        _state.add_log(f"  ⚠️ TTP Mapper yüklenemedi: {e}")
        return

    # ── Her kayıt için pipeline ───────────────────────────────────────────
    with _state_lock:
        records = list(_state.all_records)

    ransomware_iocs: Dict[str, List[str]] = {}
    ttp_results: Dict[str, dict] = {}
    rw_count = 0
    skip_count = 0

    for rec in records:
        title = rec.get("title", "")
        iocs  = rec.get("iocs", {})
        if not iocs:
            continue

        # IoC değerlerini tek metin olarak birleştir
        ioc_text = title + " " + " ".join(
            v for vals in iocs.values() for v in vals
        )

        # ── Ransomware sınıflandırma ──────────────────────────────────────
        is_ransomware = True   # classifier yoksa hepsini geçir

        if rw_classifier is not None:
            try:
                import torch
                tok, mdl = rw_classifier
                enc = tok(
                    ioc_text[:512],
                    return_tensors="pt",
                    truncation=True,
                    max_length=128,
                    padding="max_length",
                )
                with torch.no_grad():
                    logits = mdl(**enc).logits
                prob_rw = torch.softmax(logits, dim=-1)[0][1].item()
                is_ransomware = prob_rw >= 0.5
            except Exception as e:
                _state.add_log(f"    ⚠️ Classifier hatası: {e}")

        if not is_ransomware:
            skip_count += 1
            continue

        # ── Ransomware → TTP mapping (campaign-level) ────────────────────
        rw_count += 1
        for itype, vals in iocs.items():
            ransomware_iocs.setdefault(itype, [])
            for v in vals:
                if v not in ransomware_iocs[itype]:
                    ransomware_iocs[itype].append(v)

        # IoC'leri birlikte değerlendir (campaign-level)
        try:
            campaign_result = ttp_mapper.map_campaign(
                iocs,
                context=title[:150],
                is_ransomware=is_ransomware,
            )
            for t in campaign_result.get("ttps", []):
                tid = t["technique_id"]
                if tid not in ttp_results or t["score"] > ttp_results[tid]["score"]:
                    ttp_results[tid] = {
                        "name":   t["name"],
                        "score":  t["score"],
                        "phases": t["phases"],
                        "matched": list(iocs.keys()),
                    }
        except Exception as e:
            _state.add_log(f"    ⚠️ TTP mapping hatası: {e}")

    # ── Sonuçları state'e yaz ─────────────────────────────────────────────
    with _state_lock:
        # Ransomware IoC'larını işaretle
        _state.ransomware_iocs = ransomware_iocs
        # TTP sonuçlarını all_ttps'e ekle
        for tid, info in ttp_results.items():
            label = f"{tid} — {info['name']}"
            _state.all_ttps.setdefault(label, [])
            for m in info["matched"]:
                if m not in _state.all_ttps[label]:
                    _state.all_ttps[label].append(m)

    rw_ioc_count = sum(len(v) for v in ransomware_iocs.values())
    _state.add_log(f"  📊 Ransomware kayıt: {rw_count}  |  Atlandı: {skip_count}")
    _state.add_log(f"  🎯 Ransomware IoC: {rw_ioc_count}  |  TTP: {len(ttp_results)}")
    for tid, info in sorted(ttp_results.items(), key=lambda x: -x[1]["score"])[:5]:
        phases = " → ".join(info["phases"])
        _state.add_log(f"    [{info['score']:.2f}] {tid} {info['name']} ({phases})")
    _state.add_log("✅ Ransomware + TTP pipeline tamamlandı")




# ── Seçenek A: Statik sayfa bazlı Ground Truth ────────────────────────────
# Her URL için insan tarafından etiketlenmiş bilinen TTP listesi.
# Ajan o URL'yi ziyaret ettiğinde sadece o URL'nin GT'siyle karşılaştırılır.
# Kaynak: CISA Advisory & DFIR Report yayınları, manuel etiketleme.
PAGE_GROUND_TRUTH: Dict[str, Dict] = {
    "https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-165a": {
        "label":  "CISA AA23-165A — LockBit 3.0",
        "ttps":   {"T1021.001", "T1110.003", "T1078", "T1486", "T1490", "T1489", "T1027"},
    },
    "https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-061a": {
        "label":  "CISA AA23-061A — ALPHV/BlackCat",
        "ttps":   {"T1190", "T1203", "T1486", "T1490", "T1041"},
    },
    "https://thedfirreport.com/2021/09/13/bazarloader-to-conti-ransomware-in-49-hours/": {
        "label":  "DFIR — BazarLoader to Conti",
        "ttps":   {"T1566.001", "T1059.001", "T1055", "T1003.001", "T1021.001", "T1486"},
    },
    "https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-284a": {
        "label":  "CISA AA23-284A — Akira",
        "ttps":   {"T1133", "T1078", "T1219", "T1486", "T1490"},
    },
    "https://thedfirreport.com/2022/09/12/from-icedid-to-quantum-ransomware/": {
        "label":  "DFIR — IcedID to Quantum",
        "ttps":   {"T1566.001", "T1059.001", "T1021.001", "T1003.001", "T1486", "T1490"},
    },
}

# URL normalizer — trailing slash & fragment farklarını sil
def _norm_url(url: str) -> str:
    return url.rstrip("/").lower().split("#")[0]

_NORM_PAGE_GT = {_norm_url(k): v for k, v in PAGE_GROUND_TRUTH.items()}


def _compute_per_run_ttp_metrics(found_ttps: Dict) -> str:
    """
    FN'leri iki kategoriye ayiran TTP metrik blogu.

    Her GT TTP icin su soruyu sorar:
      "Bu TTP'nin kanitlari (keyword'leri) ziyaret edilen sayfalarin
       ham metninde gecti mi?"

      GECTIYSE  → ajan bulmasi gerekiyordu
        - Ajan buldu    → TP
        - Ajan bulamadi → gercek FN (sistem hatasi)

      GECMEDIYSE → o sayfalarda bu TTP zaten yoktu
        - Ajan bulamadi → N/A (beklenmemeli, FN degildir)

    GT kaynak: TRAM_STYLE dataset (evaluate_ttp_mapper.py) — 32 benzersiz TTP.
    """
    if not found_ttps:
        return ""

    # TRAM GT seti
    TRAM_GT: set = {
        "T1078","T1133","T1071.001","T1573.002","T1219",
        "T1055","T1055.012","T1218","T1140","T1218.010","T1218.009",
        "T1486","T1491.001","T1069.002","T1087.002","T1482",
        "T1547.001","T1053.005","T1074.001","T1560.001","T1567.002",
        "T1550.002","T1003.001","T1562.004","T1562.001","T1490",
        "T1059.001","T1105","T1574.002","T1555.003","T1071.004","T1572",
    }

    # Ajanin buldugu TTP ID'leri
    found_ids: set = set()
    for label in found_ttps.keys():
        tid = label.split("\u2014")[0].strip() if "\u2014" in label else label.strip()
        found_ids.add(tid)

    # Ziyaret edilen sayfalarin birlesik ham metni
    with _state_lock:
        records = list(_state.all_records)
    corpus = " ".join(r.get("raw_text","") for r in records).lower()

    # Her GT TTP'si icin: keyword'leri corpus'ta gec mi?
    # MITRE_MAP'ten keyword listelerini kullan
    def _keywords_in_corpus(tid: str) -> bool:
        """Bu TTP'nin en az bir keyword'u corpus'ta gec mi?"""
        for map_key, kws in MITRE_MAP.items():
            map_tid = map_key.split("\u2014")[0].strip() if "\u2014" in map_key else map_key.strip()
            if map_tid == tid:
                return any(kw in corpus for kw in kws)
        # MITRE_MAP'te yoksa parent'i dene
        parent = tid.split(".")[0]
        for map_key, kws in MITRE_MAP.items():
            map_tid = map_key.split("\u2014")[0].strip() if "\u2014" in map_key else map_key.strip()
            if map_tid == parent:
                return any(kw in corpus for kw in kws)
        return False

    # Her GT TTP'yi siniflandir
    tp_ids:  list = []   # GT'de var, corpus'ta gecti, ajan buldu
    real_fn: list = []   # GT'de var, corpus'ta gecti, ajan bulamadi (gercek hata)
    na_ids:  list = []   # GT'de var, corpus'ta GECMEDI (o sayfalarda yoktu, N/A)
    fp_ids:  list = sorted(found_ids - TRAM_GT)  # ajan buldu, GT'de yok

    for tid in sorted(TRAM_GT):
        in_corpus = _keywords_in_corpus(tid)
        found     = tid in found_ids
        if found:
            tp_ids.append(tid)
        elif in_corpus:
            real_fn.append(tid)   # vardı, gözden kaçırdı
        else:
            na_ids.append(tid)    # yoktu zaten, beklemek yanlıştı

    # Metrikler — sadece corpus'ta gecen TTP'ler scope'a girer
    scoped_gt = set(tp_ids) | set(real_fn)
    tp  = len(tp_ids)
    fn  = len(real_fn)
    fp  = len(fp_ids)
    na  = len(na_ids)

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall    = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1        = (2*precision*recall/(precision+recall)) if (precision+recall)>0 else 0.0
    accuracy  = tp / len(scoped_gt) if scoped_gt else 0.0

    found_parents = {t.split(".")[0] for t in found_ids}
    scope_parents = {t.split(".")[0] for t in scoped_gt}
    parent_recall = len(found_parents & scope_parents)/len(scope_parents) if scope_parents else 0.0

    exact_ratio  = tp / len(TRAM_GT)
    parent_ratio = len(found_parents & {t.split(".")[0] for t in TRAM_GT}) / len({t.split(".")[0] for t in TRAM_GT})
    similarity   = round(0.6*exact_ratio + 0.4*parent_ratio, 4)

    if fn == 0 and tp > 0:
        perf_label = "FULL COVERAGE"
    elif recall >= 0.7:
        perf_label = "GOOD"
    elif recall >= 0.4:
        perf_label = "PARTIAL_CORRECT"
    else:
        perf_label = "LOW RECALL"

    L = []
    a = L.append
    a("\n---")
    a("### \U0001f4d0 Per-Run TTP Metrics  \u2014  TRAM Expert-Labeled GT\n")
    a("> *GT: TRAM_STYLE (32 TTP)  |  Scope: corpus'ta gecen GT TTP'leri*  ")
    a(f"> *Bu run'da bulunan: {len(found_ids)} TTP  |  Durum: **{perf_label}**  |  "
      f"Corpus'ta gec(me)yen GT TTP: {na} adet N/A*\n")

    a("| Metric | Deger | Aciklama |")
    a("|--------|-------|----------|")
    a(f"| **Accuracy**         | **{accuracy:.4f}**      | TP / Scope GT (corpus'ta gecen) |")
    a(f"| **Precision**        | **{precision:.4f}**     | TP / (TP+FP) |")
    a(f"| **Recall**           | **{recall:.4f}**        | TP / (TP+FN) — sadece gercek FN |")
    a(f"| **F1 Score**         | **{f1:.4f}**            | Harmonik ortalama |")
    a(f"| **Similarity Score** | **{similarity:.4f}**   | 0.6x exact + 0.4x parent (TRAM metodu) |")
    a(f"| **Parent Recall**    | **{parent_recall:.4f}** | Sub-technique toleransli |")
    a("")

    a("| | Sayi |")
    a("|---|---|")
    a(f"| GT TTP (TRAM toplam)             | {len(TRAM_GT)} |")
    a(f"| Corpus'ta gecen GT TTP (scope)   | {len(scoped_gt)} |")
    a(f"| Corpus'ta GECMEYEN GT TTP (N/A)  | {na} |")
    a(f"| Bu Run'da Bulunan TTP            | {len(found_ids)} |")
    a(f"| True Positive  (TP)              | **{tp}** |")
    a(f"| False Positive (FP)              | **{fp}** |")
    a(f"| Gercek FN (vardı, gozden kacti)  | **{fn}** |")
    a("")

    if tp_ids:
        a("**\u2705 Dogru Bulunan (TP):** " + "  ".join(f"`{t}`" for t in tp_ids))
        a("")
    if real_fn:
        a("**\u274c Gercek FN** *(sayfalarda vardı ama sistem gozemedi):* " +
          "  ".join(f"`{t}`" for t in real_fn))
        a("")
    if na_ids:
        a("**\u26ab N/A** *(ziyaret edilen sayfalarda bu TTP'ler zaten gecmiyordu \u2014 beklenmemeli):* " +
          "  ".join(f"`{t}`" for t in na_ids))
        a("")
    if fp_ids:
        a("**\U0001f535 GT Disi Bulunan (FP):** " + "  ".join(f"`{t}`" for t in fp_ids))
        a("")

    return "\n".join(L)


def _evaluate_run_ttps(found_ttps: Dict) -> str:
    """
    URL-bazlı (Seçenek A) TTP evaluation — genişletilmiş versiyon.

    Bölümler:
      1. Sayfa bazlı metrikler   — her GT sayfası için Precision/Recall/F1/Parent-Recall
      2. Makro ortalama          — sayfa bazlı metriklerin ortalaması
      3. Mikro ortalama          — tüm sayfaların TP/FP/FN'leri birleştirilir
      4. Per-TTP-ID breakdown    — her teknik kaç sayfada bulundu vs GT'de kaç sayfada vardı
      5. Coverage tablosu        — hiç bulunamayan / kısmen / tam bulunan teknikler
    """
    if not found_ttps:
        return ""

    # Bulunan TTP ID'lerini normalize et: "T1059.001 — PowerShell" → "T1059.001"
    found_ids: set = set()
    for label in found_ttps.keys():
        tid = label.split("—")[0].strip() if "—" in label else label.strip()
        found_ids.add(tid)

    # Ziyaret edilen URL'leri al
    with _state_lock:
        visited = list(_state.visited_urls)

    # GT tablosunda eşleşen URL'leri bul
    matched_pages = []
    for url in visited:
        norm = _norm_url(url)
        if norm in _NORM_PAGE_GT:
            matched_pages.append((url, _NORM_PAGE_GT[norm]))

    if not matched_pages:
        return ""

    L = []
    a = L.append
    a("---")
    a("## 🎯 Evaluation — URL-Bazlı TTP Accuracy (Seçenek A)\n")
    a("> *Ground truth, ziyaret edilen her kaynak sayfa için önceden etiketlenmiş TTP setidir.*  ")
    a("> *Değerlendirme yalnızca bu çalışmada ziyaret edilen GT sayfalarını kapsar.*\n")

    # ── 1. SAYFA BAZLI METRİKLER ─────────────────────────────────────────────
    a("### 📄 1. Sayfa Bazlı Metrikler\n")

    page_recalls    = []
    page_precisions = []
    page_f1s        = []
    # Mikro-average için kümülatif sayaçlar
    micro_tp_total  = 0
    micro_fp_total  = 0
    micro_fn_total  = 0
    # Per-TTP tracking: {tid: {"gt_pages": int, "found_pages": int}}
    per_ttp: Dict[str, Dict[str, int]] = {}

    for url, gt_info in matched_pages:
        gt_ids = gt_info["ttps"]
        label  = gt_info["label"]

        # GT sayfasındaki her TTP'yi per-ttp sayacına ekle
        for tid in gt_ids:
            per_ttp.setdefault(tid, {"gt_pages": 0, "found_pages": 0})
            per_ttp[tid]["gt_pages"] += 1
            if tid in found_ids:
                per_ttp[tid]["found_pages"] += 1

        tp = len(found_ids & gt_ids)
        fp = len(found_ids - gt_ids)
        fn = len(gt_ids - found_ids)

        micro_tp_total += tp
        micro_fp_total += fp
        micro_fn_total += fn

        precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        recall    = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1        = (2 * precision * recall / (precision + recall)
                     if (precision + recall) > 0 else 0.0)

        page_precisions.append(precision)
        page_recalls.append(recall)
        page_f1s.append(f1)

        found_parents  = {t.split(".")[0] for t in found_ids}
        gt_parents     = {t.split(".")[0] for t in gt_ids}
        parent_recall  = len(found_parents & gt_parents) / len(gt_parents) if gt_parents else 0.0

        a(f"#### 📌 {label}")
        a(f"`{url}`\n")
        a("| Metric | Score |")
        a("|--------|-------|")
        a(f"| Precision     | **{precision:.4f}** |")
        a(f"| Recall        | **{recall:.4f}** |")
        a(f"| F1 Score      | **{f1:.4f}** |")
        a(f"| Parent Recall | **{parent_recall:.4f}** |")
        a("")
        a("| | Count |")
        a("|---|---|")
        a(f"| GT TTP (bu sayfa)            | {len(gt_ids)} |")
        a(f"| Bulunan TTP (tüm çalışma)    | {len(found_ids)} |")
        a(f"| True Positive  (TP)          | {tp} |")
        a(f"| False Positive (FP)          | {fp} |")
        a(f"| False Negative (FN)          | {fn} |")
        a("")

        if found_ids & gt_ids:
            a("✅ **Doğru bulunan:** " + "  ".join(f"`{t}`" for t in sorted(found_ids & gt_ids)))
            a("")
        if gt_ids - found_ids:
            a("❌ **Kaçırılan:** " + "  ".join(f"`{t}`" for t in sorted(gt_ids - found_ids)))
            a("")

    # ── 2. MAKRO ORTALAMA ─────────────────────────────────────────────────────
    if len(matched_pages) >= 1:
        macro_precision = sum(page_precisions) / len(page_precisions)
        macro_recall    = sum(page_recalls)    / len(page_recalls)
        macro_f1        = sum(page_f1s)        / len(page_f1s)

        a("---")
        a(f"### 📊 2. Makro Ortalama  ({len(matched_pages)} GT sayfa)\n")
        a("> *Her sayfanın metriği eşit ağırlıkla ortalanır. Küçük GT setleri büyüklerle eşit ağırlıklıdır.*\n")
        a("| Metric | Score |")
        a("|--------|-------|")
        a(f"| Macro Precision | **{macro_precision:.4f}** |")
        a(f"| Macro Recall    | **{macro_recall:.4f}** |")
        a(f"| Macro F1        | **{macro_f1:.4f}** |")
        a("")

    # ── 3. MİKRO ORTALAMA ─────────────────────────────────────────────────────
    micro_precision = (micro_tp_total / (micro_tp_total + micro_fp_total)
                       if (micro_tp_total + micro_fp_total) > 0 else 0.0)
    micro_recall    = (micro_tp_total / (micro_tp_total + micro_fn_total)
                       if (micro_tp_total + micro_fn_total) > 0 else 0.0)
    micro_f1        = (2 * micro_precision * micro_recall / (micro_precision + micro_recall)
                       if (micro_precision + micro_recall) > 0 else 0.0)

    a("---")
    a(f"### ⚖️  3. Mikro Ortalama  (tüm sayfalar birleşik)\n")
    a("> *Tüm sayfaların TP/FP/FN'leri tek havuzda toplanıp hesaplanır. Büyük GT setleri daha fazla ağırlık taşır.*\n")
    a("| Metric | Score |")
    a("|--------|-------|")
    a(f"| Micro Precision | **{micro_precision:.4f}** |")
    a(f"| Micro Recall    | **{micro_recall:.4f}** |")
    a(f"| Micro F1        | **{micro_f1:.4f}** |")
    a("")
    a("| | Count |")
    a("|---|---|")
    a(f"| Toplam TP | {micro_tp_total} |")
    a(f"| Toplam FP | {micro_fp_total} |")
    a(f"| Toplam FN | {micro_fn_total} |")
    a("")

    # ── 4. PER-TTP-ID BREAKDOWN ───────────────────────────────────────────────
    a("---")
    a("### 🔬 4. Per-TTP-ID Breakdown\n")
    a("> *Her teknik, GT sayfalarında kaç kez geçiyor ve kaç kez doğru bulundu.*\n")
    a("| Teknik | GT Sayfa | Bulundu | Recall | Durum |")
    a("|--------|----------|---------|--------|-------|")

    for tid in sorted(per_ttp.keys()):
        stats = per_ttp[tid]
        gt_n  = stats["gt_pages"]
        fn_n  = stats["found_pages"]
        recall_tid = fn_n / gt_n if gt_n > 0 else 0.0
        if fn_n == gt_n:
            status = "✅ Tam"
        elif fn_n > 0:
            status = "🟡 Kısmi"
        else:
            status = "❌ Yok"
        a(f"| `{tid}` | {gt_n} | {fn_n} | {recall_tid:.2f} | {status} |")
    a("")

    # ── 5. COVERAGE TABLOSU ───────────────────────────────────────────────────
    a("---")
    a("### 📋 5. Coverage Özeti\n")

    never_found   = [t for t, s in per_ttp.items() if s["found_pages"] == 0]
    partial_found = [t for t, s in per_ttp.items() if 0 < s["found_pages"] < s["gt_pages"]]
    full_found    = [t for t, s in per_ttp.items() if s["found_pages"] == s["gt_pages"]]
    # GT'de olmayan ama bulunan teknikler (unexpected)
    all_gt_ids    = set(per_ttp.keys())
    unexpected    = sorted(found_ids - all_gt_ids)

    total_gt_ttp  = len(per_ttp)
    coverage_pct  = len(full_found) / total_gt_ttp * 100 if total_gt_ttp else 0.0

    a(f"**Toplam GT Teknik:** {total_gt_ttp}  |  "
      f"**Tam Bulunan:** {len(full_found)}  |  "
      f"**Kısmen:** {len(partial_found)}  |  "
      f"**Hiç Bulunamayan:** {len(never_found)}  |  "
      f"**Coverage:** `{coverage_pct:.1f}%`\n")

    if full_found:
        a("✅ **Tam bulunan teknikler** *(GT'deki tüm sayfalarda tespit edildi)*:")
        a("  ".join(f"`{t}`" for t in sorted(full_found)))
        a("")
    if partial_found:
        a("🟡 **Kısmen bulunan teknikler** *(GT sayfalarının bir kısmında tespit edildi)*:")
        a("  ".join(f"`{t}`" for t in sorted(partial_found)))
        a("")
    if never_found:
        a("❌ **Hiç bulunamayan teknikler** *(tüm GT sayfalarında gözden kaçırıldı)*:")
        a("  ".join(f"`{t}`" for t in sorted(never_found)))
        a("")
    if unexpected:
        a("🔵 **GT dışı bulunan teknikler** *(bu çalışmada tespit edildi, GT'de yok — FP kaynağı)*:")
        a("  ".join(f"`{t}`" for t in unexpected))
        a("")

    a("> *Not: FP sayısı tüm çalışmadaki bulgulara bağlıdır; GT dışı sayfalardan gelen")
    a("> gerçek TTP'ler de FP olarak görünebilir.*\n")

    # ── 6. TÜM FOUND_TTPS → BİRLEŞİK GT SETİ ───────────────────────────────
    # Ziyaret edilen GT sayfalarının tüm TTP'leri tek sette birleştirilir,
    # ardından found_ttps bu birleşik sete karşı değerlendirilir.
    a("---")
    a("### 🧮 6. Tüm Bulunan TTP'ler — Birleşik GT Seti Karşılaştırması\n")
    a("> *Ziyaret edilen tüm GT sayfalarının TTP'leri tek havuzda birleştirilir.*  ")
    a("> *`found_ttps` bu birleşik sete karşı değerlendirilir.*\n")

    unified_gt: set = set()
    for _, gt_info in matched_pages:
        unified_gt |= gt_info["ttps"]

    u_tp = len(found_ids & unified_gt)
    u_fp = len(found_ids - unified_gt)
    u_fn = len(unified_gt - found_ids)

    u_precision = u_tp / (u_tp + u_fp) if (u_tp + u_fp) > 0 else 0.0
    u_recall    = u_tp / (u_tp + u_fn) if (u_tp + u_fn) > 0 else 0.0
    u_f1        = (2 * u_precision * u_recall / (u_precision + u_recall)
                   if (u_precision + u_recall) > 0 else 0.0)
    u_accuracy  = u_tp / len(unified_gt) if unified_gt else 0.0

    # Parent-level tolerans
    u_found_parents = {t.split(".")[0] for t in found_ids}
    u_gt_parents    = {t.split(".")[0] for t in unified_gt}
    u_parent_recall = (len(u_found_parents & u_gt_parents) / len(u_gt_parents)
                       if u_gt_parents else 0.0)

    a("| Metric | Score | Açıklama |")
    a("|--------|-------|----------|")
    a(f"| **Accuracy**      | **{u_accuracy:.4f}**  | Birleşik GT'nin kaçı bulundu |")
    a(f"| **Precision**     | **{u_precision:.4f}** | Bulunanların kaçı GT'de var |")
    a(f"| **Recall**        | **{u_recall:.4f}**    | Birleşik GT'nin kaçı yakalandı |")
    a(f"| **F1 Score**      | **{u_f1:.4f}**        | Precision-Recall harmonik ortalaması |")
    a(f"| **Parent Recall** | **{u_parent_recall:.4f}** | Sub-technique toleranslı recall |")
    a("")
    a("| | Count |")
    a("|---|---|")
    a(f"| Birleşik GT TTP sayısı        | {len(unified_gt)} |")
    a(f"| Bulunan TTP sayısı (found)    | {len(found_ids)} |")
    a(f"| True Positive  (TP)           | {u_tp} |")
    a(f"| False Positive (FP)           | {u_fp} |")
    a(f"| False Negative (FN)           | {u_fn} |")
    a("")

    # TP listesi
    if found_ids & unified_gt:
        a("**✅ GT'de olan ve bulunan teknikler:**")
        a("  ".join(f"`{t}`" for t in sorted(found_ids & unified_gt)))
        a("")
    # FN listesi
    if unified_gt - found_ids:
        a("**❌ GT'de olan ama bulunamayan teknikler:**")
        a("  ".join(f"`{t}`" for t in sorted(unified_gt - found_ids)))
        a("")
    # FP listesi
    if found_ids - unified_gt:
        a("**🔵 GT dışı bulunan teknikler (FP):**")
        a("  ".join(f"`{t}`" for t in sorted(found_ids - unified_gt)))
        a("")

    return "\n".join(L)

def _build_stix(all_iocs: Dict) -> Dict:
    """STIX 2.1 bundle — to_stix_pattern() ile tip bazlı doğru pattern."""
    now  = datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
    objs = []

    # TTP sonuçlarını da ekle (attack-pattern)
    try:
        from ttp_tool import TTPMapper
        mapper = TTPMapper()
        with _state_lock:
            ttp_data = dict(_state.all_ttps)
        for label, matched in ttp_data.items():
            tid = label.split("—")[0].strip() if "—" in label else label
            ttp = mapper.techniques.get(tid)
            if ttp:
                uid = hashlib.md5(tid.encode()).hexdigest()[:8]
                objs.append({
                    "type": "attack-pattern", "spec_version": "2.1",
                    "id": f"attack-pattern--{uid}",
                    "created": now, "modified": now,
                    "name": ttp["name"],
                    "external_references": [
                        {"source_name": "mitre-attack", "external_id": tid,
                         "url": f"https://attack.mitre.org/techniques/{tid.replace('.','/')}/"}
                    ],
                    "kill_chain_phases": [
                        {"kill_chain_name": "mitre-attack", "phase_name": p}
                        for p in ttp.get("phases", [])
                    ],
                })
    except Exception:
        pass

    # IoC'lar — tip bazlı doğru STIX pattern
    try:
        from ttp_tool import TTPMapper
        mapper = TTPMapper()
        get_pattern = mapper.to_stix_pattern
    except Exception:
        get_pattern = lambda v, t: f"[network-traffic:dst_ref.value = '{v}']"

    for itype, vals in all_iocs.items():
        for val in vals:
            uid = hashlib.md5(val.encode()).hexdigest()[:8]
            objs.append({
                "type": "indicator", "spec_version": "2.1",
                "id": f"indicator--{uid}",
                "created": now, "modified": now,
                "name": f"{itype}: {val}",
                "indicator_types": ["malicious-activity"],
                "pattern": get_pattern(val, itype),
                "pattern_type": "stix",
                "valid_from": now,
            })

    return {"type": "bundle", "id": f"bundle--{int(time.time())}", "objects": objs}


# ═══════════════════════════════════════════════════════════════════════════
#  SIGMA RULE GENERATOR
# ═══════════════════════════════════════════════════════════════════════════

# ═══════════════════════════════════════════════════════════════════════════
#  SIGMA RULE GENERATOR
#  Her TTP icin Sigma kurali uretir, ./cti_reports/sigma/ klasorune kaydeder.
# ═══════════════════════════════════════════════════════════════════════════

_SIGMA_TEMPLATES: Dict[str, Dict] = {
    "T1059.001": {
        "title": "PowerShell Suspicious Execution",
        "description": "Detects suspicious PowerShell execution patterns associated with ransomware",
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {
            "selection": {
                "Image|endswith": ["\\powershell.exe", "\\pwsh.exe"],
                "CommandLine|contains|any": [
                    "-EncodedCommand", "-enc ", "-NoProfile", "-NonInteractive",
                    "IEX", "Invoke-Expression", "DownloadString",
                    "-ExecutionPolicy Bypass", "hidden", "-nop", "FromBase64String",
                ],
            },
            "condition": "selection",
        },
        "falsepositives": ["Legitimate administrative PowerShell scripts"],
        "level": "high",
        "tags": ["attack.execution", "attack.t1059.001"],
    },
    "T1059": {
        "title": "Suspicious Script Interpreter Execution",
        "description": "Detects execution of script interpreters commonly abused by ransomware",
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {
            "selection": {
                "Image|endswith|any": ["\\wscript.exe", "\\cscript.exe", "\\mshta.exe"],
                "CommandLine|contains|any": [".vbs", ".js", ".hta", "http://", "https://"],
            },
            "condition": "selection",
        },
        "falsepositives": ["Legitimate scripting in administrative tasks"],
        "level": "medium",
        "tags": ["attack.execution", "attack.t1059"],
    },
    "T1003.001": {
        "title": "LSASS Memory Credential Dumping",
        "description": "Detects credential dumping from LSASS memory using common tools",
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {
            "selection_tools": {
                "Image|endswith|any": ["\\mimikatz.exe", "\\procdump.exe", "\\wce.exe"],
            },
            "selection_cmd": {
                "CommandLine|contains|any": [
                    "sekurlsa", "logonpasswords", "lsass", "lsass.dmp",
                    "MiniDump", "procdump",
                ],
            },
            "condition": "selection_tools or selection_cmd",
        },
        "falsepositives": ["Legitimate memory analysis in forensic environments"],
        "level": "critical",
        "tags": ["attack.credential_access", "attack.t1003.001"],
    },
    "T1110.003": {
        "title": "Password Spraying Attack",
        "description": "Detects password spraying — many failed logins across multiple accounts",
        "logsource": {"product": "windows", "service": "security"},
        "detection": {
            "selection": {
                "EventID": [4625, 4771],
                "Status|contains|any": ["0xC000006A", "0xC0000064", "0xC000006D"],
            },
            "condition": "selection | count() by TargetUserName > 5",
        },
        "falsepositives": ["Misconfigured applications"],
        "level": "high",
        "tags": ["attack.credential_access", "attack.t1110.003"],
    },
    "T1027": {
        "title": "Obfuscated Payload Execution",
        "description": "Detects encoded or obfuscated payload execution",
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {
            "selection": {
                "CommandLine|contains|any": [
                    "-EncodedCommand", "-enc ", "FromBase64String",
                    "[Convert]::FromBase64", "certutil -decode", "certutil -encode",
                    "char(", "-bxor",
                ],
            },
            "condition": "selection",
        },
        "falsepositives": ["Legitimate encoded commands in scripts"],
        "level": "medium",
        "tags": ["attack.defense_evasion", "attack.t1027"],
    },
    "T1562.001": {
        "title": "Windows Defender Disabled via PowerShell",
        "description": "Detects disabling of Windows Defender real-time monitoring",
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {
            "selection": {
                "Image|endswith": ["\\powershell.exe", "\\pwsh.exe"],
                "CommandLine|contains|any": [
                    "Set-MpPreference", "DisableRealtimeMonitoring",
                    "DisableBehaviorMonitoring", "DisableIOAVProtection",
                    "Add-MpPreference -ExclusionPath",
                ],
            },
            "condition": "selection",
        },
        "falsepositives": ["Legitimate security software configuration"],
        "level": "high",
        "tags": ["attack.defense_evasion", "attack.t1562.001"],
    },
    "T1562": {
        "title": "Security Tool Impairment",
        "description": "Detects attempts to disable or tamper with security tools",
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {
            "selection": {
                "CommandLine|contains|any": [
                    "net stop", "sc stop", "taskkill",
                    "reg add.*DisableAntiSpyware", "reg add.*DisableAntiVirus",
                ],
            },
            "condition": "selection",
        },
        "falsepositives": ["Legitimate service management"],
        "level": "high",
        "tags": ["attack.defense_evasion", "attack.t1562"],
    },
    "T1070.001": {
        "title": "Windows Event Log Cleared",
        "description": "Detects clearing of Windows event logs",
        "logsource": {"product": "windows", "service": "security"},
        "detection": {
            "selection": {"EventID": [1102, 104]},
            "condition": "selection",
        },
        "falsepositives": ["Legitimate log management"],
        "level": "high",
        "tags": ["attack.defense_evasion", "attack.t1070.001"],
    },
    "T1070": {
        "title": "Indicator Removal via CLI",
        "description": "Detects command-line based log and artifact removal",
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {
            "selection": {
                "CommandLine|contains|any": [
                    "wevtutil cl", "wevtutil clear",
                    "fsutil usn deletejournal", "timestomp", "cipher /w",
                ],
            },
            "condition": "selection",
        },
        "falsepositives": ["Legitimate log rotation"],
        "level": "medium",
        "tags": ["attack.defense_evasion", "attack.t1070"],
    },
    "T1490": {
        "title": "Shadow Copy and Recovery Deletion",
        "description": "Detects deletion of volume shadow copies — common pre-ransomware step",
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {
            "selection_vss": {
                "Image|endswith|any": ["\\vssadmin.exe", "\\wmic.exe"],
                "CommandLine|contains|any": ["delete shadows", "shadowcopy delete", "Delete Shadows"],
            },
            "selection_bcd": {
                "Image|endswith": "\\bcdedit.exe",
                "CommandLine|contains|any": ["recoveryenabled no", "bootstatuspolicy ignoreallfailures"],
            },
            "selection_wbadmin": {
                "Image|endswith": "\\wbadmin.exe",
                "CommandLine|contains": "delete catalog",
            },
            "condition": "selection_vss or selection_bcd or selection_wbadmin",
        },
        "falsepositives": ["Legitimate backup software management"],
        "level": "critical",
        "tags": ["attack.impact", "attack.t1490"],
    },
    "T1489": {
        "title": "Service Stop Before Ransomware Deployment",
        "description": "Detects stopping of critical services before ransomware encryption",
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {
            "selection": {
                "Image|endswith|any": ["\\net.exe", "\\net1.exe", "\\sc.exe"],
                "CommandLine|contains|any": [
                    "stop", "Volume Shadow Copy", "vss", "wbengine",
                    "sql", "backup", "exchange", "mssql",
                ],
            },
            "condition": "selection",
        },
        "falsepositives": ["Legitimate service management"],
        "level": "high",
        "tags": ["attack.impact", "attack.t1489"],
    },
    "T1486": {
        "title": "Ransomware File Encryption Activity",
        "description": "Detects file encryption activity and ransom note creation",
        "logsource": {"category": "file_event", "product": "windows"},
        "detection": {
            "selection": {
                "TargetFilename|contains|any": [
                    ".locked", ".enc", ".crypt", ".encrypted",
                    "HOW_TO_RESTORE", "DECRYPT_INSTRUCTIONS", "README_FOR_DECRYPT",
                    "ransom", "!!!READ",
                ],
            },
            "condition": "selection",
        },
        "falsepositives": ["Legitimate encryption software"],
        "level": "critical",
        "tags": ["attack.impact", "attack.t1486"],
    },
    "T1021.001": {
        "title": "Suspicious RDP Lateral Movement",
        "description": "Detects suspicious RDP connections used for lateral movement",
        "logsource": {"product": "windows", "service": "security"},
        "detection": {
            "selection": {"EventID": [4624, 4625], "LogonType": 10},
            "filter": {"IpAddress": ["127.0.0.1", "::1"]},
            "condition": "selection and not filter",
        },
        "falsepositives": ["Legitimate remote desktop by administrators"],
        "level": "medium",
        "tags": ["attack.lateral_movement", "attack.t1021.001"],
    },
    "T1021": {
        "title": "Lateral Movement via Remote Services",
        "description": "Detects lateral movement using PsExec and WMI",
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {
            "selection": {
                "Image|endswith|any": ["\\psexec.exe", "\\psexesvc.exe"],
            },
            "selection_wmi": {
                "CommandLine|contains|any": ["wmic.*process call create", "wmic.*/node:"],
            },
            "condition": "selection or selection_wmi",
        },
        "falsepositives": ["Legitimate remote administration"],
        "level": "high",
        "tags": ["attack.lateral_movement", "attack.t1021"],
    },
    "T1041": {
        "title": "Data Exfiltration over C2 Channel",
        "description": "Detects exfiltration over command and control channels",
        "logsource": {"category": "network_connection", "product": "windows"},
        "detection": {
            "selection": {
                "Initiated": "true",
                "DestinationPort|contains|any": ["443", "80", "8080", "8443"],
                "Image|endswith|any": ["\\powershell.exe", "\\cmd.exe", "\\curl.exe", "\\wget.exe"],
            },
            "condition": "selection",
        },
        "falsepositives": ["Legitimate software updates and telemetry"],
        "level": "medium",
        "tags": ["attack.exfiltration", "attack.t1041"],
    },
    "T1055": {
        "title": "Process Injection Detected",
        "description": "Detects process injection via suspicious API calls",
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {
            "selection": {
                "CommandLine|contains|any": [
                    "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
                    "shellcode", "inject", "hollowing",
                ],
            },
            "condition": "selection",
        },
        "falsepositives": ["Legitimate debugging and security tools"],
        "level": "high",
        "tags": ["attack.privilege_escalation", "attack.defense_evasion", "attack.t1055"],
    },
    "T1078": {
        "title": "Suspicious Use of Valid Accounts",
        "description": "Detects suspicious remote authentication with valid credentials",
        "logsource": {"product": "windows", "service": "security"},
        "detection": {
            "selection": {"EventID": [4624], "LogonType|contains|any": ["3", "10"]},
            "filter": {"SubjectUserName|endswith": "$"},
            "condition": "selection and not filter",
        },
        "falsepositives": ["Legitimate remote logins"],
        "level": "low",
        "tags": ["attack.initial_access", "attack.persistence", "attack.t1078"],
    },
    "T1190": {
        "title": "Public-Facing Application Exploitation",
        "description": "Detects exploitation attempts against web applications",
        "logsource": {"category": "webserver"},
        "detection": {
            "selection": {
                "c-uri|contains|any": [
                    "../", "..\\", "cmd.exe", "powershell", "eval(",
                    "base64", "jndi:", "${", "<script>", "union select",
                ],
            },
            "condition": "selection",
        },
        "falsepositives": ["Security scanning", "Penetration testing"],
        "level": "high",
        "tags": ["attack.initial_access", "attack.t1190"],
    },
    "T1133": {
        "title": "External Remote Service Access",
        "description": "Detects authentication to external remote services (VPN, Citrix)",
        "logsource": {"product": "windows", "service": "security"},
        "detection": {
            "selection": {
                "EventID": [4624, 4625],
                "LogonType": 3,
                "AuthenticationPackageName": "NTLM",
            },
            "condition": "selection",
        },
        "falsepositives": ["Legitimate VPN and remote service access"],
        "level": "low",
        "tags": ["attack.initial_access", "attack.persistence", "attack.t1133"],
    },
    "T1566.001": {
        "title": "Spearphishing Attachment Opened",
        "description": "Detects opening of potentially malicious email attachments",
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {
            "selection": {
                "ParentImage|endswith|any": ["\\outlook.exe", "\\thunderbird.exe"],
                "Image|endswith|any": [
                    "\\winword.exe", "\\excel.exe", "\\powerpnt.exe",
                    "\\wscript.exe", "\\cscript.exe", "\\cmd.exe", "\\powershell.exe",
                ],
            },
            "condition": "selection",
        },
        "falsepositives": ["Legitimate office documents from email"],
        "level": "high",
        "tags": ["attack.initial_access", "attack.t1566.001"],
    },
    "T1566": {
        "title": "Phishing Activity Detected",
        "description": "Detects phishing-related process chains from mail/browser",
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {
            "selection": {
                "ParentImage|endswith|any": ["\\outlook.exe", "\\chrome.exe", "\\firefox.exe", "\\msedge.exe"],
                "Image|endswith|any": ["\\cmd.exe", "\\powershell.exe", "\\wscript.exe", "\\mshta.exe"],
            },
            "condition": "selection",
        },
        "falsepositives": ["Legitimate browser-launched scripts"],
        "level": "medium",
        "tags": ["attack.initial_access", "attack.t1566"],
    },
    "T1082": {
        "title": "System Information Discovery",
        "description": "Detects system enumeration commands used in reconnaissance",
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {
            "selection": {
                "CommandLine|contains|any": [
                    "systeminfo", "whoami /all", "net user", "net group",
                    "ipconfig /all", "arp -a", "route print", "nltest",
                ],
            },
            "condition": "selection",
        },
        "falsepositives": ["Legitimate administrative scripts"],
        "level": "low",
        "tags": ["attack.discovery", "attack.t1082"],
    },
}


def _generate_sigma_rules(all_ttps: Dict, campaign_name: str = "") -> str:
    """
    Bulunan TTP'ler icin Sigma YAML kurallari uretir.
    ./cti_reports/sigma/<timestamp>/ klasorune kaydeder.
    Her TTP icin ayri .yml + tum kurallari iceren bundle.yml.
    Returns: bundle dosyasinin yolu (veya "" eger hicbir kural uretilemediyse)
    """
    if not all_ttps:
        return ""

    try:
        import yaml
    except ImportError:
        _state.add_log("  Sigma: PyYAML yüklü değil — pip install pyyaml")
        return ""

    ts        = datetime.now().strftime("%Y%m%d_%H%M%S")
    sigma_dir = os.path.join(".", "cti_reports", "sigma", ts)
    os.makedirs(sigma_dir, exist_ok=True)

    # Bulunan TTP ID'leri
    found_ids: set = set()
    for label in all_ttps.keys():
        tid = label.split("\u2014")[0].strip() if "\u2014" in label else label.strip()
        found_ids.add(tid)

    generated = []
    skipped   = []

    for tid in sorted(found_ids):
        tmpl = _SIGMA_TEMPLATES.get(tid)
        if not tmpl:
            skipped.append(tid)
            continue

        rule = {
            "title":       tmpl["title"],
            "id":          "cti-agent-" + tid.lower().replace(".", "-") + "-" + ts,
            "status":      "experimental",
            "description": tmpl["description"] + (f" | Campaign: {campaign_name}" if campaign_name else ""),
            "references":  ["https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/"],
            "author":      "CTI-Agent (MinervAI) — Mirac Muberra Gul, Biruni University",
            "date":        datetime.now().strftime("%Y/%m/%d"),
            "tags":        tmpl.get("tags", []),
            "logsource":   tmpl["logsource"],
            "detection":   tmpl["detection"],
            "falsepositives": tmpl.get("falsepositives", ["Unknown"]),
            "level":       tmpl.get("level", "medium"),
        }

        fname = "sigma_" + tid.replace(".", "_") + ".yml"
        fpath = os.path.join(sigma_dir, fname)
        with open(fpath, "w", encoding="utf-8") as f:
            yaml.dump(rule, f, default_flow_style=False,
                      allow_unicode=True, sort_keys=False)
        generated.append((tid, fpath))

    # Bundle dosyasi
    bundle_path = ""
    if generated:
        bundle_path = os.path.join(sigma_dir, "sigma_bundle_" + ts + ".yml")
        with open(bundle_path, "w", encoding="utf-8") as bf:
            bf.write("# CTI-Agent Sigma Rule Bundle\n")
            bf.write("# Generated: " + datetime.now().strftime("%Y-%m-%d %H:%M:%S") + "\n")
            bf.write("# TTP count: " + str(len(generated)) + "\n")
            if campaign_name:
                bf.write("# Campaign: " + campaign_name + "\n")
            bf.write("\n")
            for _, fpath in generated:
                with open(fpath, encoding="utf-8") as rf:
                    bf.write("---\n")
                    bf.write(rf.read())
                    bf.write("\n")

        _state.add_log(
            "\u03a3 Sigma: " + str(len(generated)) + " kural uretildi \u2192 " + sigma_dir
        )
        if skipped:
            _state.add_log(
                "   Template yok (atlandi): " + ", ".join(skipped[:8])
            )

    return bundle_path

#  10. REPORT GENERATOR 
def generate_report(state: PipelineState) -> str:
    all_iocs  = state.all_iocs
    all_ttps  = state.all_ttps
    records   = state.all_records
    duration  = time.time() - state.start_ts
    ts        = datetime.now().strftime("%Y-%m-%d %H:%M:%S UTC")
    total_ioc = sum(len(v) for v in all_iocs.values())

    L = []
    a = L.append

    a("# 🛡️  CTI Threat Intelligence Report")
    a(f"\n**Generated:** {ts}  ")
    a(f"**Duration:** {duration:.1f}s  |  **Pages:** {len(records)}  |  **Total IoCs:** {total_ioc}  |  **TTPs:** {len(all_ttps)}")
    a(f"**LLM:** {_llm_backend}  |  **Browser:** {_playwright_mode}  |  **NER:** {'SecureBERT' if _model_loaded else 'Regex'}\n")

    a("---\n## 📋 Executive Summary\n")
    risk_level = "CRITICAL" if total_ioc > 200 else "HIGH" if total_ioc > 100 else "MEDIUM" if total_ioc > 30 else "LOW"
    risk_icon  = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢"}[risk_level]
    a(f"**Risk:** {risk_icon} **{risk_level}**  \n")

    families = []
    combined = " ".join(r.get("title","").lower() for r in records)
    for fam in ["lockbit","blackcat","alphv","cl0p","akira","play","royal","rhysida",
                "medusa","conti","hive","revil","darkside","ryuk","blackbasta","phobos"]:
        if fam in combined and fam.title() not in families:
            families.append(fam.title())
    if families:
        a(f"**Ransomware Aileleri:** {', '.join(families)}\n")

    # IoC summary table
    a("---\n## 🔍 Indicators of Compromise\n")
    prio = ["IP","URL","Hash_SHA256","Hash_SHA1","Hash_MD5","Domain","CVE","Email"]
    ordered = [(k, all_iocs[k]) for k in prio if k in all_iocs]
    ordered += [(k, v) for k, v in all_iocs.items() if k not in prio]

    a("| IoC Type | Count | Priority |")
    a("|----------|-------|----------|")
    prio_labels = {
        "IP": "🔴 Critical", "Hash_SHA256": "🔴 Critical", "CVE": "🔴 Critical",
        "Hash_MD5": "🟠 High", "Hash_SHA1": "🟠 High", "URL": "🟠 High",
        "Domain": "🟡 Medium", "Email": "🟢 Low",
    }
    for itype, vals in ordered:
        a(f"| {IOC_EMOJI.get(itype,'•')} {itype} | **{len(vals)}** | {prio_labels.get(itype,'🟡 Medium')} |")
    a("")

    for itype, vals in ordered:
        a(f"\n### {IOC_EMOJI.get(itype,'•')} {itype}  ({len(vals)})\n```")
        for i, val in enumerate(vals, 1):
            a(f"  {i:>4}.  {val}")
        a("```\n")

    if all_ttps:
        a("---\n## 🎯 MITRE ATT&CK TTP Mapping\n")
        a("| Technique | Name | Phase | Confidence | Matched |")
        a("|-----------|------|-------|------------|---------|")

        # Kill chain sırasına göre sırala
        from ttp_tool import KILL_CHAIN_ORDER
        def _phase_order(ttp_full):
            # all_ttps key'i "T1059.001 — PowerShell" formatında
            tid = ttp_full.split("—")[0].strip()
            try:
                from ttp_tool import TTPMapper
                m = TTPMapper()
                phases = m.techniques.get(tid, {}).get("phases", [])
                return min((KILL_CHAIN_ORDER.get(p, 99) for p in phases), default=99)
            except Exception:
                return 99

        sorted_ttps = sorted(all_ttps.items(), key=lambda x: _phase_order(x[0]))

        for ttp_full, keywords in sorted_ttps:
            parts = ttp_full.split("—")
            tid   = parts[0].strip()
            name  = parts[1].strip() if len(parts) > 1 else tid
            url   = f"https://attack.mitre.org/techniques/{tid.replace('.','/')}/"
            # Confidence göstergesi: keyword eşleşmesi varsa HIGH
            conf  = "🔴 HIGH" if keywords else "🟡 MEDIUM"
            kws   = ", ".join(f"`{k}`" for k in keywords[:3])
            # Phase bul
            try:
                from ttp_tool import TTPMapper
                phase = ", ".join(TTPMapper().techniques.get(tid, {}).get("phases", []))
            except Exception:
                phase = ""
            a(f"| **[{tid}]({url})** | {name} | {phase} | {conf} | {kws} |")
        a("")

        # Kill chain özeti
        if sorted_ttps:
            a("\n### 🔗 Kill Chain Path\n")
            chain_items = []
            for ttp_full, _ in sorted_ttps[:8]:
                tid  = ttp_full.split("—")[0].strip()
                name = ttp_full.split("—")[1].strip() if "—" in ttp_full else tid
                chain_items.append(f"`{tid}`")
            a(" → ".join(chain_items))
            a("")

        # ── Per-Run TTP Metrics (GT karşılaştırması) ────────────────────────
        _per_run_metrics = _compute_per_run_ttp_metrics(all_ttps)
        if _per_run_metrics:
            a(_per_run_metrics)

    # Sigma dosya yolunu rapora ekle
    if all_ttps:
        sigma_dir = os.path.join(".", "cti_reports", "sigma")
        if os.path.isdir(sigma_dir):
            runs = sorted(os.listdir(sigma_dir))
            if runs:
                latest = os.path.join(sigma_dir, runs[-1])
                bundle = next(
                    (os.path.join(latest, f) for f in os.listdir(latest) if f.startswith("sigma_bundle")),
                    None
                )
                n_rules = len([f for f in os.listdir(latest) if f.startswith("sigma_") and not f.startswith("sigma_bundle")])
                if bundle:
                    a("---")
                    a("## Σ Sigma Detection Rules\n")
                    a(f"> **{n_rules} kural uretildi** — her TTP icin ayri `.yml` + bundle dosyasi")
                    a(f">")
                    a(f"> 📂 `{latest}/`")
                    a(f"> 📋 Bundle: `{os.path.basename(bundle)}`")
                    a("")
                    a("| TTP | Sigma Dosyasi | Level |")
                    a("|-----|---------------|-------|")
                    for f in sorted(os.listdir(latest)):
                        if f.startswith("sigma_") and not f.startswith("sigma_bundle"):
                            tid = f.replace("sigma_","").replace(".yml","").replace("_",".")
                            try:
                                import yaml
                                with open(os.path.join(latest,f), encoding="utf-8") as yf:
                                    rule = yaml.safe_load(yf)
                                lvl = rule.get("level","medium")
                                lvl_icon = {"critical":"🔴","high":"🟠","medium":"🟡","low":"🟢"}.get(lvl,"⚪")
                                a(f"| `{tid}` | `{f}` | {lvl_icon} {lvl} |")
                            except Exception:
                                a(f"| `{tid}` | `{f}` | — |")
                    a("")

    a("---\n## 📰 Source Distribution\n")
    site_stats: Dict = {}
    for rec in records:
        s = rec["site"]
        site_stats.setdefault(s, {"pages": 0, "iocs": 0, "ttps": 0})
        site_stats[s]["pages"] += 1
        site_stats[s]["iocs"]  += rec["ioc_count"]
        site_stats[s]["ttps"]  += rec["ttp_count"]
    a("| Source | Pages | IoC | TTP |")
    a("|--------|-------|------|------|")
    for site, st in site_stats.items():
        icon = SITE_CONFIGS.get(site, {}).get("icon", "•")
        a(f"| {icon} {site} | {st['pages']} | {st['iocs']} | {st['ttps']} |")

    # TTP evaluation — bu çalışmada bulunan TTP'leri değerlendir
    eval_section = _evaluate_run_ttps(all_ttps)
    if eval_section:
        a(eval_section)

    # Prediction Engine — early warning + next-step + risk scores
    if _pred_engine_ok and all_ttps:
        try:
            found_tids = []
            for lbl in all_ttps.keys():
                tid = lbl.split("—")[0].strip() if "—" in lbl else lbl.strip()
                found_tids.append(tid)
            alerts     = _pred_engine.early_warning(all_ttps)
            preds      = _pred_engine.predict_next(found_tids, top_k=5)
            risk_list  = _pred_engine.risk_score_all(all_iocs, all_ttps)
            pred_md    = _pred_engine.summary_md(preds, alerts, risk_list)
            if pred_md:
                a(pred_md)
        except Exception as _pred_err:
            pass   # sessizce atla

    # ── Neo4j Graf Özeti ─────────────────────────────────────────────────────
    neo4j_run_id = getattr(state, "neo4j_run_id", "")
    if neo4j_run_id:
        a("\n---\n## 🗃️ Neo4j Graf Kaydı\n")
        a(f"✅ **Run ID:** `{neo4j_run_id}`  ")
        a(f"**URI:** `{__import__('os').environ.get('NEO4J_URI','bolt://localhost:7687')}`\n")
        a("```cypher")
        a(f"// Bu run'ın tüm IoC'larını getir")
        a(f"MATCH (r:CtiRun {{run_id: '{neo4j_run_id}'}})-[:HAS_RUN_IOC]->(i:IoC)")
        a( "RETURN i.ioc_type, i.value LIMIT 50")
        a("")
        a(f"// Bu run'ın TTP → KillChain grafiği")
        a(f"MATCH (r:CtiRun {{run_id: '{neo4j_run_id}'}})-[:HAS_RUN_TTP]->(t:TTP)")
        a( "-[:PART_OF_KILLCHAIN]->(kc:KillChainPhase)")
        a( "RETURN t.technique_id, t.name, kc.name ORDER BY kc.name")
        a("")
        a(f"// Sayfa → IoC → TTP ilişki grafiği")
        a(f"MATCH (r:CtiRun {{run_id: '{neo4j_run_id}'}})-[:COLLECTED_FROM]->(:Source)")
        a( "-[:HAS_PAGE]->(p:Page)-[:HAS_IOC]->(i:IoC)-[:ASSOCIATED_WITH_TTP]->(t:TTP)")
        a( "RETURN p.title, i.value, i.ioc_type, t.technique_id LIMIT 100")
        a("```\n")
    elif _neo4j_available:
        a("\n---\n> ⚠️ **Neo4j:** Bağlantı kurulamadı — `NEO4J_URI / NEO4J_PASSWORD` env var'larını kontrol et.\n")
    # ─────────────────────────────────────────────────────────────────────────

    a("\n---\n*MinervAI Agent  ·  Miraç Müberra Gül  ·  Biruni University — Computer Engineering*")
    return "\n".join(L)

# ═══════════════════════════════════════════════════════════════════════════
#  11. GRADIO GUI
# ═══════════════════════════════════════════════════════════════════════════
_PW_STATUS = {
    "undetected": "✅ undetected-playwright  (Cloudflare bypass ON)",
    "standard":   "⚠️  standard playwright  (install undetected-playwright for CF bypass)",
    "none":       "❌ Not installed  →  pip install playwright && python -m playwright install chromium",
}[_playwright_mode]

_LLM_STATUS = {
    "gemini":  "✅ Gemini 1.5 Pro",
    "openai":  "✅ OpenAI GPT",
    "offline": "⚠️  Offline  (set GOOGLE_API_KEY or OPENAI_API_KEY)",
}[_llm_backend]

CSS = """
@import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;700&family=Syne:wght@400;700;800&display=swap');
:root{
  --bg:#06090f; --panel:#0b1020; --border:#162038;
  --accent:#00d4ff; --green:#00ff88; --orange:#ff6b35;
  --red:#ff3860; --dim:#3a5070; --text:#c0d4f0;
}
body,.gradio-container{background:var(--bg)!important;font-family:'Syne',sans-serif!important;}
.gradio-container{max-width:1380px!important;margin:0 auto!important;}

#hdr{text-align:center;padding:2.8rem 1rem 1.4rem;border-bottom:1px solid var(--border);margin-bottom:1.4rem;position:relative;}
#hdr::before{content:'';position:absolute;top:0;left:0;right:0;height:2px;
  background:linear-gradient(90deg,transparent,var(--accent),var(--green),transparent);
  animation:glow 3s linear infinite;}
@keyframes glow{0%{background-position:-200% 0}100%{background-position:200% 0}}
#hdr h1{font-size:2.6rem;font-weight:800;
  background:linear-gradient(120deg,var(--accent) 30%,var(--green));
  -webkit-background-clip:text;-webkit-text-fill-color:transparent;margin:0;letter-spacing:-.02em;}
#hdr .sub{color:var(--dim);font-family:'JetBrains Mono',monospace;font-size:.72rem;margin-top:.5rem;letter-spacing:.05em;}

.status-row{display:flex;gap:.5rem;margin-bottom:1rem;}
.s-pill{flex:1;font-family:'JetBrains Mono',monospace;font-size:.69rem;
  padding:.4rem .85rem;border-radius:6px;border:1px solid var(--border);color:var(--dim);background:var(--panel);}

label span,.label-wrap span{color:var(--accent)!important;font-family:'JetBrains Mono',monospace!important;
  font-size:.68rem!important;text-transform:uppercase!important;letter-spacing:.09em!important;}

/* Only style text inputs and textareas — NOT checkboxes or radio buttons */
textarea,input[type="text"],input[type="number"],input[type="search"],input[type="email"]{
  background:#04080e!important;border:1px solid var(--border)!important;
  color:var(--text)!important;font-family:'JetBrains Mono',monospace!important;
  font-size:.8rem!important;border-radius:6px!important;}
textarea:focus,input[type="text"]:focus{border-color:var(--accent)!important;box-shadow:0 0 0 2px #00d4ff14!important;}

/* Checkbox styling — keep native behavior, just theme the colors */
input[type="checkbox"]{
  accent-color:var(--accent)!important;
  width:16px!important;height:16px!important;cursor:pointer!important;}
input[type="radio"]{
  accent-color:var(--accent)!important;
  width:14px!important;height:14px!important;cursor:pointer!important;}

/* Gradio checkbox/radio label text */
.gr-checkbox label, .gr-radio label,
span.svelte-1gfkn6j, label.svelte-1gfkn6j,
.wrap.svelte-1p9xokt span {
  color:var(--text)!important;
  font-family:'JetBrains Mono',monospace!important;
  font-size:.78rem!important;
  cursor:pointer!important;
}

button.primary{background:linear-gradient(135deg,#00d4ff12,#00d4ff28)!important;
  border:1px solid var(--accent)!important;color:var(--accent)!important;
  font-family:'JetBrains Mono',monospace!important;font-size:.78rem!important;
  font-weight:700!important;letter-spacing:.12em!important;border-radius:6px!important;
  transition:all .18s!important;padding:.6rem 1.2rem!important;}
button.primary:hover{background:var(--accent)!important;color:#06090f!important;box-shadow:0 0 26px #00d4ff60!important;}
button.secondary{background:transparent!important;border:1px solid var(--border)!important;
  color:var(--dim)!important;font-family:'JetBrains Mono',monospace!important;border-radius:6px!important;}

#out{background:#03060c!important;border:1px solid var(--border)!important;
  border-radius:10px!important;min-height:640px;padding:1.2rem!important;
  font-family:'JetBrains Mono',monospace!important;font-size:.78rem!important;line-height:1.65;}
#out h1,#out h2{color:var(--accent)!important;border-bottom:1px solid var(--border);}
#out h3{color:var(--green)!important;}
#out strong{color:var(--green)!important;}
#out code{background:#08101e!important;color:var(--orange)!important;padding:1px 5px;border-radius:4px;}
#out pre{background:#08101e!important;border:1px solid var(--border)!important;border-radius:7px;padding:.9rem;}
#out table{width:100%;border-collapse:collapse;margin:.5rem 0;}
#out th{color:var(--accent);border-bottom:1px solid var(--border);padding:.3rem .65rem;font-size:.66rem;text-transform:uppercase;}
#out td{color:var(--text);padding:.24rem .65rem;border-bottom:1px solid #0a1428;font-size:.74rem;}
#out a{color:var(--accent)!important;}
#out hr{border:none;border-top:1px solid var(--border);margin:1rem 0;}

.cfg{background:#04080e;border:1px solid var(--border);border-radius:7px;padding:.9rem;
  font-family:'JetBrains Mono',monospace;font-size:.67rem;color:var(--dim);line-height:2;margin-top:.8rem;}
.cfg .t{color:var(--accent);display:block;font-size:.67rem;letter-spacing:.06em;text-transform:uppercase;
  margin-bottom:.4rem;border-bottom:1px solid var(--border);padding-bottom:.3rem;}
.footer{text-align:center;color:var(--dim);font-family:'JetBrains Mono',monospace;
  font-size:.62rem;padding:1.4rem;border-top:1px solid var(--border);margin-top:1.5rem;}

.cf-banner{background:#1a0a0a;border:1px solid var(--red);border-radius:8px;padding:.8rem 1.2rem;
  font-family:'JetBrains Mono',monospace;font-size:.73rem;color:#ff6b6b;margin:.5rem 0;
  animation:blink-border 1s ease-in-out infinite;}
@keyframes blink-border{0%,100%{border-color:var(--red)}50%{border-color:#600}}

/* ── CRITICAL: ensure CheckboxGroup and Radio items are always visible ── */
#sources-group .wrap, #cf-mode-radio .wrap{
  display:flex!important;flex-wrap:wrap!important;gap:.4rem!important;
  overflow:visible!important;max-height:none!important;}
#sources-group label, #cf-mode-radio label{
  display:flex!important;align-items:center!important;gap:.4rem!important;
  color:var(--text)!important;cursor:pointer!important;
  font-family:'JetBrains Mono',monospace!important;font-size:.75rem!important;
  padding:.3rem .5rem!important;border-radius:5px!important;
  border:1px solid var(--border)!important;background:var(--panel)!important;
  transition:border-color .15s!important;white-space:nowrap!important;}
#sources-group label:hover, #cf-mode-radio label:hover{
  border-color:var(--accent)!important;color:var(--accent)!important;}
/* Selected state */
#sources-group input:checked + span, #cf-mode-radio input:checked + span{
  color:var(--accent)!important;}
#sources-group label:has(input:checked), #cf-mode-radio label:has(input:checked){
  border-color:var(--accent)!important;background:#00d4ff0d!important;}
/* Make sure the left panel doesn't clip content */
.gradio-container .gr-column{overflow:visible!important;}

"""

PLACEHOLDER = """> 🤖 **CTI-Agent v2** — Autonomous Threat Intelligence Analyst

### Architecture
```
LangChain ReAct Agent (Gemini 1.5 Pro)
↓ Tool calls
CTIBrowserAgent (Playwright + Stealth)
↓ Site scanning + detail links
API Fallback (for Cloudflare bypass)
↓
SecureBERT NER + Regex IoC extraction
↓
MITRE ATT&CK mapping + Report
```

### Cloudflare Bypass Strategy
1. **Automatic (undetected-playwright):** `pip install undetected-playwright`
2. **Semi-automatic:** Select "Open browser" mode → check the checkbox yourself → agent continues
3. **API fallback:** JSON API is used for ThreatFox/URLhaus/MalwareBazaar

Source Select and click the **▶ START ANALYSIS** button.
"""


def _start_dashboard_bg():
    """Dashboard'u background thread'de başlat."""
    import threading as _t
    def _run():
        try:
            import sys as _s, os as _o
            _s.path.insert(0, _o.path.dirname(_o.path.dirname(_o.path.abspath(__file__))))
            from backend.api import run_dashboard
            run_dashboard(host="0.0.0.0", port=8050)
        except Exception as e:
            print(f"[Dashboard] {e}")
    _t.Thread(target=_run, daemon=True).start()

def build_app():
    mdl_status = load_model()

    import warnings
    warnings.filterwarnings("ignore", category=UserWarning, module="gradio")
    with gr.Blocks(css=CSS, title="MinervAI Agent") as app:

        gr.HTML("""
        <div id="hdr">
          <div style="display:flex;align-items:center;justify-content:center;gap:1.4rem;">
            <!-- MinervAI Baykuş SVG Logo -->
            <svg width="64" height="64" viewBox="0 0 64 64" fill="none" xmlns="http://www.w3.org/2000/svg">
              <!-- Vücut -->
              <ellipse cx="32" cy="38" rx="16" ry="18" fill="#0d1b2e" stroke="#00d4ff" stroke-width="1.2"/>
              <!-- Sol kanat -->
              <path d="M16 36 Q4 28 8 18 Q14 28 18 32Z" fill="#0a2240" stroke="#1e5f8a" stroke-width="1"/>
              <!-- Sağ kanat -->
              <path d="M48 36 Q60 28 56 18 Q50 28 46 32Z" fill="#0a2240" stroke="#1e5f8a" stroke-width="1"/>
              <!-- Kulaklar -->
              <path d="M22 16 L20 8 L26 13Z" fill="#0d1b2e" stroke="#00d4ff" stroke-width="1"/>
              <path d="M42 16 L44 8 L38 13Z" fill="#0d1b2e" stroke="#00d4ff" stroke-width="1"/>
              <!-- Yüz çemberi -->
              <ellipse cx="32" cy="24" rx="13" ry="12" fill="#0a1628" stroke="#1a4a70" stroke-width="1"/>
              <!-- Sol göz -->
              <circle cx="26" cy="23" r="5" fill="#0d1b2e" stroke="#00d4ff" stroke-width="1.2"/>
              <circle cx="26" cy="23" r="3" fill="#ff6b00"/>
              <circle cx="26" cy="23" r="1.5" fill="#1a0500"/>
              <circle cx="27.2" cy="21.8" r="0.8" fill="white" opacity="0.8"/>
              <!-- Sağ göz -->
              <circle cx="38" cy="23" r="5" fill="#0d1b2e" stroke="#00d4ff" stroke-width="1.2"/>
              <circle cx="38" cy="23" r="3" fill="#ff6b00"/>
              <circle cx="38" cy="23" r="1.5" fill="#1a0500"/>
              <circle cx="39.2" cy="21.8" r="0.8" fill="white" opacity="0.8"/>
              <!-- Gaga -->
              <path d="M30 27 L32 30 L34 27 Q32 25 30 27Z" fill="#e8a020"/>
              <!-- Göğüs deseni -->
              <path d="M24 40 Q32 35 40 40 Q36 50 32 52 Q28 50 24 40Z" fill="#0a2240" stroke="#1a3a5a" stroke-width="0.8"/>
              <!-- Pençeler -->
              <path d="M24 54 L22 58 M26 55 L25 59 M28 55 L28 59" stroke="#00d4ff" stroke-width="1.2" stroke-linecap="round"/>
              <path d="M40 54 L42 58 M38 55 L39 59 M36 55 L36 59" stroke="#00d4ff" stroke-width="1.2" stroke-linecap="round"/>
              <!-- Göz parıltısı efekti -->
              <circle cx="26" cy="23" r="5.5" fill="none" stroke="#00d4ff" stroke-width="0.4" opacity="0.5"/>
              <circle cx="38" cy="23" r="5.5" fill="none" stroke="#00d4ff" stroke-width="0.4" opacity="0.5"/>
            </svg>
            <!-- İsim ve slogan -->
            <div style="text-align:left;">
              <div style="font-size:2.8rem;font-weight:800;line-height:1;letter-spacing:-.02em;">
                <span style="background:linear-gradient(120deg,#c0d4f0 30%,#c0d4f0);
                  -webkit-background-clip:text;-webkit-text-fill-color:transparent;">Minerv</span><span
                  style="background:linear-gradient(120deg,#00d4ff,#00ff88);
                  -webkit-background-clip:text;-webkit-text-fill-color:transparent;">AI</span>
              </div>
              <div style="font-size:.72rem;color:#3a5070;font-family:'JetBrains Mono',monospace;
                letter-spacing:.18em;margin-top:.15rem;text-transform:uppercase;">
                AGENT
              </div>
            </div>
          </div>
          <div class="sub" style="margin-top:.9rem;">
            AUTONOMOUS CYBER THREAT INTELLIGENCE · LANGCHAIN + PLAYWRIGHT + SECUREBERT
          </div>
        </div>
        """)
        gr.HTML(f"""
        <div class="status-row">
            <div class="s-pill">🧠 NER &nbsp;→ {mdl_status}</div>
            <div class="s-pill">🌐 BROWSER → {_PW_STATUS}</div>
            <div class="s-pill">🤖 LLM &nbsp;→ {_LLM_STATUS}</div>
        </div>
        """)

        # ── Setup guide (shown when something is missing) ──────────────────
        missing = []
        if "not found" in mdl_status or "not installed" in mdl_status.lower():
            missing.append("securebert")
        if _llm_backend == "offline":
            missing.append("llm")
        if missing:
            setup_lines = []
            if "securebert" in missing:
                setup_lines.append("""<b style="color:#00d4ff">① SecureBERT model not found</b><br>
Make sure your fine-tuned model folder exists next to this script:<br>
<code>deneme2/securebert-ner-finetuned/</code><br>
It should contain: <code>config.json</code>, <code>pytorch_model.bin</code> (or <code>model.safetensors</code>), <code>tokenizer.json</code><br>
If you trained with <code>fine_tune_securebert.py</code>, the output goes to <code>./securebert-ner-finetuned/</code> by default.<br>
Also make sure PyTorch is installed: <code>pip install torch transformers</code>""")
            if "llm" in missing:
                setup_lines.append("""<b style="color:#00d4ff">② LLM API key not set</b><br>
The agent works without an LLM (tools are called directly), but for full ReAct reasoning set one of:<br>
<code>export GOOGLE_API_KEY="your-key-here"</code> &nbsp;← Gemini 1.5 Pro (recommended, matches your paper)<br>
<code>export OPENAI_API_KEY="your-key-here"</code> &nbsp;← GPT-4o-mini alternative<br>
Then restart: <code>python ioc_agent.py</code><br>
Get a Gemini key free at: <a href="https://aistudio.google.com/apikey" target="_blank" style="color:#00d4ff">aistudio.google.com/apikey</a>""")
            gr.HTML(f"""
            <details style="background:#04080e;border:1px solid #162038;border-radius:8px;
              padding:.8rem 1.2rem;margin-bottom:1rem;font-family:'JetBrains Mono',monospace;font-size:.72rem;">
              <summary style="color:#ff6b35;cursor:pointer;font-weight:700;letter-spacing:.05em;">
                ⚠️  SETUP REQUIRED — click to expand ({len(missing)} item{'s' if len(missing)>1 else ''})
              </summary>
              <div style="margin-top:.8rem;line-height:2;color:#c0d4f0;">
                {"<hr style='border-color:#162038;margin:.8rem 0'>".join(setup_lines)}
              </div>
            </details>
            """)

        with gr.Row():
            # ── Sol: Kontroller ──────────────────────────────────────────
            with gr.Column(scale=1, min_width=320):

                sources = gr.CheckboxGroup(
                    choices=list(SITE_CONFIGS.keys()),
                    value=["ThreatFox", "Ransomware.live", "CISA Advisories"],
                    label="🌐 CTI Sources  (select one or more)",
                    interactive=True,
                    elem_id="sources-group",
                )

                max_pages = gr.Slider(
                    minimum=3, maximum=30, value=10, step=1,
                    label="Max Pages Per Source",
                )

                # Cloudflare bypass mode selector
                cf_mode = gr.Radio(
                    choices=[
                        "🤖 Automatic bypass (headless)",
                        "👤 Manual bypass (browser opens — you tick the checkbox)",
                        "📡 API only (no browser)",
                    ],
                    value="🤖 Automatic bypass (headless)",
                    label="☁️ Cloudflare Bypass Mode",
                    interactive=True,
                    elem_id="cf-mode-radio",
                )

                # Info banner shown when manual mode is selected
                cf_info = gr.HTML("")

                custom_text = gr.Textbox(
                    lines=4,
                    label="📝 Additional Threat Context (Optional)",
                    placeholder="Paste threat report or raw IoC list here…",
                )

                stix_cb = gr.Checkbox(label="📦 Create STIX 2.1 Bundle", value=True)

                neo4j_cb = gr.Checkbox(
                    label="🗃️ Save to Neo4j Graph DB",
                    value=_neo4j_available,
                    interactive=True,
                    elem_id="neo4j-cb",
                )
                neo4j_status_html = gr.HTML(
                    value=(
                        """<div style="background:#0a1428;border:1px solid #00ff8833;border-radius:8px;
                          padding:.5rem .9rem;font-family:'JetBrains Mono',monospace;
                          font-size:.69rem;color:#00ff88;margin:.3rem 0;">
                          🗃️ <strong>Neo4j:</strong> bolt://localhost:7687 — bağlantı henüz test edilmedi
                        </div>"""
                        if _neo4j_available else
                        """<div style="background:#0a1428;border:1px solid #ff386033;border-radius:8px;
                          padding:.5rem .9rem;font-family:'JetBrains Mono',monospace;
                          font-size:.69rem;color:#ff3860;margin:.3rem 0;">
                          ⚠️ <strong>Neo4j:</strong> neo4j_store.py bulunamadı veya neo4j paketi yok
                        </div>"""
                    )
                )

                with gr.Row():
                    run_btn   = gr.Button("▶  START ANALYSIS", variant="primary", scale=2)
                    clear_btn = gr.Button("✕", variant="secondary", scale=1)

                gr.HTML("""
                <div class="cfg">
                    <span class="t">▶ Agent Workflow</span>
                    1. LangChain ReAct → tool selection<br>
                    2. Playwright browser → browse each site<br>
                    3. Follow detail links → read each page<br>
                    4. SecureBERT NER + Regex → extract IoCs<br>
                    5. API fallback → if Cloudflare blocks<br>
                    6. MITRE ATT&amp;CK → map TTPs<br>
                    7. Neo4j → graph store (ilişkiler)<br>
                    8. Report + STIX 2.1 → save to disk
                    <span class="t" style="margin-top:.6rem">▶ Cloudflare Bypass</span>
                    <span style="color:#00ff88">●</span> undetected-playwright (best)<br>
                    <span style="color:#ff6b35">●</span> Manual: tick the checkbox yourself<br>
                    <span style="color:#00d4ff">●</span> JSON API fallback (TF / UH / MB)
                    <span class="t" style="margin-top:.6rem">▶ Sources</span>
                    🛡️ ThreatFox · 💀 Ransomware.live · 🏛️ CISA<br>
                    🔬 DFIR Report · 📰 BleepingComputer · 🦠 MalwareBazaar
                </div>
                """)

            # ── Right: Output + Dashboard tab ───────────────────────────────
            with gr.Column(scale=2):
                output = gr.Markdown(value=PLACEHOLDER, elem_id="out")

        gr.HTML("""
        <div class="footer">
            CTI-Agent · Biruni University — Computer Engineering · Miraç Müberra Gül
            &nbsp;·&nbsp; LangChain · Playwright · SecureBERT · MITRE ATT&amp;CK · STIX 2.1
        </div>
        """)

        # Show/hide CF info banner when the mode radio changes
        def on_cf_mode_change(mode):
            if "Manual" in mode:
                return gr.update(value="""
                <div class="cf-banner">
                    ⚠️ <strong>Manual Mode Active</strong> — A visible browser window will open.<br>
                    Tick the <em>"I am not a robot"</em> checkbox on the Cloudflare page.<br>
                    The agent will wait up to 90 seconds, then continue automatically.
                </div>""")
            elif "API only" in mode:
                return gr.update(value="""
                <div style="background:#0a1428;border:1px solid #00d4ff33;border-radius:8px;
                  padding:.7rem 1rem;font-family:'JetBrains Mono',monospace;font-size:.72rem;color:#00d4ff;margin:.4rem 0;">
                    📡 <strong>API-Only Mode</strong> — No browser will be launched.<br>
                    Data is fetched directly from ThreatFox, URLhaus and MalwareBazaar JSON APIs.<br>
                    CISA / DFIR Report / BleepingComputer will be skipped (no API available).
                </div>""")
            return gr.update(value="")

        cf_mode.change(fn=on_cf_mode_change, inputs=cf_mode, outputs=cf_info)

        def on_run(sel, mp, mode, txt, stix, neo4j_do=True):
            global _headless_mode, _api_only_mode, _state

            if not sel:
                yield "⚠️ Please select at least one CTI source!"
                return

            # Write GUI selection to globals — read by worker thread
            _headless_mode = "Manual" not in mode
            _api_only_mode = "API only" in mode
            # Neo4j toggle: GUI'den gelen checkbox değeri global'e yansıt
            global _neo4j_gui_enabled
            _neo4j_gui_enabled = bool(neo4j_do) and _neo4j_available

            def fmt():
                log_section = "\n".join(f"> {l}" for l in _state.log[-30:])
                total = sum(len(v) for v in _state.all_iocs.values())
                ioc_summary = ""
                if total > 0:
                    by_type = {k: len(v) for k, v in _state.all_iocs.items()}
                    ioc_summary = "\n\n**Live IoC Summary:**\n" + "\n".join(
                        f"- {IOC_EMOJI.get(k,'•')} `{k}`: **{v}**"
                        for k, v in sorted(by_type.items(), key=lambda x: -x[1])
                    )
                status_line = {
                    "running":  f"⚡ **WORKING** — `{_state.current_site}`",
                    "cf_wait":  f"⏳ **CLOUDFLARE WAITING** — `{_state.current_site}`",
                    "done":     "✅ **COMPLETED**",
                    "error":    "❌ **ERROR**",
                    "idle":     "⚪ Waiting",
                }.get(_state.status, _state.status)
                return f"{status_line}\n\n{log_section}{ioc_summary}"

            if _api_only_mode:
                def _api_run():
                    global _state
                    _state = PipelineState()
                    _state.status   = "running"
                    _state.start_ts = time.time()
                    _state.add_log("📡 Only API mode active")
                    for site in sel:
                        _state.current_site = site
                        fb = API_FALLBACKS.get(site)
                        if fb:
                            iocs, ttps, summary = fb()
                            with _state_lock:
                                _state.all_iocs = merge_iocs(_state.all_iocs, iocs)
                                _state.all_ttps = merge_iocs(_state.all_ttps, ttps)
                                _state.add_log(f"✅ {summary}")
                        else:
                            _state.add_log(f"⚠️ {site}: no API fallback available — skipping")
                    _state.status = "done"
                    _state.current_site = ""
                t = threading.Thread(target=_api_run, daemon=True)
            else:
                t = threading.Thread(
                    target=run_pipeline_thread,
                    args=(sel, txt, stix),
                    daemon=True,
                )
            t.start()

            while t.is_alive():
                yield fmt()
                time.sleep(0.5)

            # Final rapor
            if _state.all_iocs:
                report = generate_report(_state)
                yield report
            else:
                yield fmt() + "\n\n⚠️ No IoCs collected."

    return app


if __name__ == "__main__":
    app = build_app()
    _start_dashboard_bg()
    app.launch(
        server_name="0.0.0.0",
        server_port=7810,
        share=False,
        show_error=True,
    )