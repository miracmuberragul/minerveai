#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
backend/api.py  —  MinervAI CTI Platform API
Proje : AI-Powered Autonomous Cyber Threat Intelligence System
Yazar : Miraç Müberra Gül — Biruni University
"""
from __future__ import annotations
import os, sys, json, threading, time

# .env yükle (varsa)
try:
    import dotenv; dotenv.load_dotenv(override=True)
except ImportError:
    pass
from typing import Optional

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "agent"))
sys.path.insert(0, os.path.join(ROOT, "engines"))

try:
    from fastapi import FastAPI, Query
    from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
    from fastapi.middleware.cors import CORSMiddleware
    import uvicorn
    _fastapi_ok = True
except ImportError:
    _fastapi_ok = False

# Neo4j creds from neo4j_store
try:
    sys.path.insert(0, os.path.join(ROOT,"agent"))
    from neo4j_store import (NEO4J_URI as _U, NEO4J_USER as _N,
                              NEO4J_PASSWORD as _P, NEO4J_DATABASE as _D)
    NEO4J_URI, NEO4J_USER, NEO4J_PASS, NEO4J_DB = _U, _N, _P, _D
except Exception:
    NEO4J_URI  = "neo4j+s://65410fe4.databases.neo4j.io"
    NEO4J_USER = "65410fe4"
    NEO4J_PASS = "MGRW1Eb1zr0c6r4KRA7ucr5pJiP0jzMFEnXQursZPwE"
    NEO4J_DB   = "65410fe4"

NEO4J_URI  = os.environ.get("NEO4J_URI",      NEO4J_URI)
NEO4J_USER = os.environ.get("NEO4J_USER",     NEO4J_USER)
NEO4J_PASS = os.environ.get("NEO4J_PASSWORD", NEO4J_PASS)
NEO4J_DB   = os.environ.get("NEO4J_DATABASE", NEO4J_DB)

try:
    from neo4j import GraphDatabase
    _neo4j_ok = True
except ImportError:
    _neo4j_ok = False

_driver = None
_driver_lock   = threading.Lock()
_driver_logged = False

def _get_driver():
    global _driver, _driver_logged
    with _driver_lock:
        if _driver is None and _neo4j_ok:
            try:
                _driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASS))
                _driver.verify_connectivity()
                _driver_logged = False
                print("[API] Neo4j connected")
            except Exception as e:
                if not _driver_logged:
                    print(f"[API] Neo4j unavailable — demo data active. ({e})")
                    _driver_logged = True
                _driver = None
    return _driver

def _q(cypher: str, **params) -> list:
    drv = _get_driver()
    if not drv: return []
    try:
        with drv.session(database=NEO4J_DB) as s:
            return [dict(r) for r in s.run(cypher, **params)]
    except Exception as e:
        print(f"[Neo4j] {e}")
        return []

# LLM
_llm  = None
_pred = None
_risk = None

#  Multi-LLM Ensemble — Gemini + Groq + OpenRouter paralel çalışır
#  En iyi cevabı confidence scoring ile seçer
import asyncio as _asyncio
import re as _re_llm

_llm_lock = threading.Lock()

# ── CTI keyword seti — scoring için ──────────────────────────────────────────
_CTI_KEYWORDS = {
    "mitre","att&ck","ttp","t1","ioc","ransomware","lockbit","blackcat",
    "alphv","threat","actor","campaign","c2","command","control","lateral",
    "movement","exfiltration","persistence","privilege","escalation",
    "initial access","execution","defense","evasion","credential","discovery",
    "collection","impact","sigma","yara","stix","indicator","compromise",
    "malware","payload","backdoor","exploit","vulnerability","cve","hash",
    "ip address","domain","kill chain","tactic","technique","procedure",
}

def _confidence_score(text: str, provider: str) -> float:
    """
    Cevap kalitesini 0.0-1.0 arasında puanlar.
    Kriterler:
      - Uzunluk (çok kısa veya hata mesajı → düşük puan)
      - CTI keyword yoğunluğu
      - Hata ifadesi içeriyor mu
      - Markdown yapısı var mı (profesyonellik)
    """
    if not text or len(text) < 20:
        return 0.0

    t_lower = text.lower()

    # Hata / quota içeriyorsa sıfır puan
    error_signals = ["error","quota","rate limit","429","403","unavailable",
                     "i cannot","i'm unable","i am unable","as an ai"]
    for sig in error_signals:
        if sig in t_lower:
            return 0.0

    score = 0.0

    # 1. Uzunluk skoru (50-2000 arası ideal)
    length = len(text)
    if   length < 50:   score += 0.05
    elif length < 200:  score += 0.20
    elif length < 500:  score += 0.35
    elif length < 2000: score += 0.40
    else:               score += 0.30

    # 2. CTI keyword yoğunluğu
    words = set(t_lower.split())
    kw_hits = len(words & _CTI_KEYWORDS)
    kw_score = min(kw_hits / 5.0, 0.35)
    score += kw_score

    # 3. Markdown yapısı
    if any(m in text for m in ["**","##","- ","```","| "]):
        score += 0.10

    # 4. Kaynak güven bonusu (Gemini biraz daha iyi CTI context'i var)
    if provider == "gemini":
        score += 0.05

    return min(round(score, 3), 1.0)


# ── Gemini (google-genai yeni SDK) ───────────────────────────────────────────
def _call_gemini(prompt: str) -> str:
    key = os.environ.get("GOOGLE_API_KEY","")
    if not key: return ""
    try:
        from google import genai as _gnai
        cl   = _gnai.Client(api_key=key)
        resp = cl.models.generate_content(model="gemini-2.5-flash", contents=prompt)
        return resp.text or ""
    except Exception as e:
        print(f"[Gemini] {e}")
        return ""

def _call_groq(prompt: str) -> str:
    key = os.environ.get("GROQ_API_KEY","")
    if not key: return ""
    try:
        import requests as _req
        resp = _req.post(
            "https://api.groq.com/openai/v1/chat/completions",
            headers={"Authorization": f"Bearer {key}",
                     "Content-Type": "application/json"},
            json={
                "model": "llama-3.3-70b-versatile",
                "messages": [{"role":"user","content": prompt}],
                "max_tokens": 1024,
                "temperature": 0.3,
            },
            timeout=30,
        )
        data = resp.json()
        return data["choices"][0]["message"]["content"] or ""
    except Exception as e:
        print(f"[Groq] {e}")
        return ""


# ── OpenRouter (Llama 3.3 70B free) ──────────────────────────────────────────
def _call_openrouter(prompt: str) -> str:
    key = os.environ.get("OPENROUTER_API_KEY","")
    if not key: return ""
    try:
        import requests as _req
        resp = _req.post(
            "https://openrouter.ai/api/v1/chat/completions",
            headers={"Authorization": f"Bearer {key}",
                     "Content-Type": "application/json",
                     "HTTP-Referer": "https://minervaai.local",
                     "X-Title": "MinervAI CTI"},
            json={
                "model": "meta-llama/llama-3.3-70b-instruct:free",
                "messages": [{"role":"user","content": prompt}],
                "max_tokens": 1024,
                "temperature": 0.3,
            },
            timeout=30,
        )
        data = resp.json()
        return data["choices"][0]["message"]["content"] or ""
    except Exception as e:
        print(f"[OpenRouter] {e}")
        return ""


# ── Paralel çalıştırıcı ───────────────────────────────────────────────────────
def _run_all_llms_parallel(prompt: str) -> dict:
    """
    3 LLM'i paralel thread'lerde çalıştırır.
    Her birinin cevabını ve confidence score'unu döner.
    """
    import concurrent.futures as _cf

    providers = {
        "gemini":     _call_gemini,
        "groq":       _call_groq,
        "openrouter": _call_openrouter,
    }

    results = {}
    with _cf.ThreadPoolExecutor(max_workers=3) as executor:
        futures = {
            name: executor.submit(fn, prompt)
            for name, fn in providers.items()
        }
        for name, future in futures.items():
            try:
                text  = future.result(timeout=35)
                score = _confidence_score(text, name)
                results[name] = {"text": text, "score": score}
                print(f"[MultiLLM] {name}: score={score:.2f}, len={len(text)}")
            except Exception as e:
                print(f"[MultiLLM] {name} timeout/error: {e}")
                results[name] = {"text": "", "score": 0.0}

    return results


def _select_best(results: dict) -> tuple:
    """
    En yüksek score'lu cevabı seç.
    Döner: (best_text, best_provider, all_scores)
    """
    if not results:
        return "", "none", {}

    scores = {k: v["score"] for k, v in results.items()}
    best   = max(scores, key=scores.get)

    # En iyi cevap boşsa fallback sırasıyla dene
    if results[best]["text"]:
        return results[best]["text"], best, scores

    for fallback in ["gemini","groq","openrouter"]:
        if fallback in results and results[fallback]["text"]:
            return results[fallback]["text"], fallback, scores

    return "Tüm LLM'ler cevap üretemedi. API key'leri kontrol edin.", "none", scores


def _get_available_providers() -> list:
    """Hangi provider'ların key'i var?"""
    p = []
    if os.environ.get("GOOGLE_API_KEY"):     p.append("gemini")
    if os.environ.get("GROQ_API_KEY"):       p.append("groq")
    if os.environ.get("OPENROUTER_API_KEY"): p.append("openrouter")
    return p


def _get_pred():
    global _pred
    if _pred is None:
        try:
            from prediction_engine import get_engine
            _pred = get_engine()
            drv = _get_driver()
            if drv:
                _pred._driver = drv
                _pred._db = NEO4J_DB
                _pred.load_from_neo4j()
        except Exception as e:
            print(f"[API] PredEngine: {e}")
    return _pred

def _get_risk():
    global _risk
    if _risk is None:
        try:
            from risk_engine import RiskEngine
            _risk = RiskEngine(neo4j_driver=_get_driver(), neo4j_db=NEO4J_DB)
        except Exception as e:
            print(f"[API] RiskEngine: {e}")
    return _risk

# =============================================================================
# DATA — Real Neo4j + demo fallback
# =============================================================================

def get_summary():
    n = lambda q: (_q(q) or [{"n":0}])[0]["n"]
    ioc_cnt  = n("MATCH (i:IoC) RETURN count(i) AS n")
    ttp_cnt  = n("MATCH (t:TTP) RETURN count(t) AS n")
    cooc_cnt = n("MATCH ()-[r:CO_OCCURS_WITH]->() RETURN count(r) AS n")
    kc_cnt   = n("MATCH (k:KillChainPhase) RETURN count(k) AS n")
    page_cnt = n("MATCH (p:Page) RETURN count(p) AS n")
    src_cnt  = n("MATCH (s:Source) RETURN count(s) AS n")
    active_t = n("MATCH (t:TTP)<-[:USES_TTP]-(p:Page) WITH count(DISTINCT t) AS n RETURN n") or ttp_cnt
    camp_cnt = n("MATCH (s:Source) RETURN count(s) AS n")

    # High risk IoC — credibility veya ttp bağlantısı üzerinden
    hr_cnt = n("""
        MATCH (i:IoC)-[:ASSOCIATED_WITH_TTP]->(t:TTP)
        WHERE t.technique_id IN ['T1486','T1490','T1489','T1055','T1003']
        RETURN count(DISTINCT i) AS n
    """)

    # Avg risk — credibility yoksa TTP bağlantı sayısından hesapla
    risk_r = _q("""
        MATCH (i:IoC)
        OPTIONAL MATCH (i)-[:ASSOCIATED_WITH_TTP]->(t:TTP)
        WITH i, count(t) AS ttp_cnt
        RETURN avg(CASE WHEN ttp_cnt > 3 THEN 0.85
                        WHEN ttp_cnt > 1 THEN 0.65
                        WHEN ttp_cnt = 1 THEN 0.45
                        ELSE 0.2 END) AS r
    """)
    avg_risk = round((risk_r[0]["r"] or 0)*100, 1) if risk_r and risk_r[0].get("r") else 0

    top_src = _q("MATCH (s:Source)-[:HAS_PAGE]->(p:Page)-[:HAS_IOC]->(i:IoC) WITH s.name AS src,count(DISTINCT i) AS n ORDER BY n DESC LIMIT 1 RETURN src,n")
    last_run = _q("MATCH (r:CtiRun) RETURN r.run_id AS rid ORDER BY r.run_id DESC LIMIT 1")
    return {
        "total_iocs":      int(ioc_cnt),
        "ttps_mapped":     int(ttp_cnt),
        "active_threats":  int(active_t),
        "cooccurrences":   int(cooc_cnt),
        "kc_phases":       int(kc_cnt),
        "pages_scanned":   int(page_cnt),
        "sources":         int(src_cnt),
        "campaigns":       int(camp_cnt),
        "high_risk_iocs":  int(hr_cnt),
        "avg_risk_score":  float(avg_risk),
        "most_active":     top_src[0]["src"] if top_src else "—",
        "last_run":        last_run[0]["rid"] if last_run else "—",
        "neo4j_connected": _get_driver() is not None,
    }

def get_cooccurrence():
    rows = _q("MATCH (p:Page)-[:USES_TTP]->(a:TTP) MATCH (p)-[:USES_TTP]->(b:TTP) WHERE a.technique_id < b.technique_id WITH a.technique_id AS src,b.technique_id AS dst,count(p) AS cnt ORDER BY cnt DESC LIMIT 120 RETURN src,dst,cnt")
    if not rows:
        import random; random.seed(42)
        demo=["T1566","T1059","T1486","T1190","T1055","T1027","T1021","T1041"]
        rows=[{"src":a,"dst":b,"cnt":random.randint(8,95)} for i,a in enumerate(demo) for j,b in enumerate(demo) if i<j]
    return {"rows":rows}

def get_killchains():
    # SADECE gerçek şemayı kullan: Source → Page → TTP
    rows = _q("""
        MATCH (s:Source)-[:HAS_PAGE]->(p:Page)-[:USES_TTP]->(t:TTP)
        WITH s.name AS family,
             collect(DISTINCT t.technique_id) AS ttps,
             count(DISTINCT p) AS campaigns
        WHERE size(ttps) >= 2
        RETURN family, ttps, campaigns
        ORDER BY campaigns DESC LIMIT 6
    """)
    if not rows:
        rows=[{"family":"LockBit 3.0","campaigns":23,"ttps":["T1566","T1059","T1055","T1021","T1486"]},
              {"family":"BlackCat/ALPHV","campaigns":11,"ttps":["T1190","T1059","T1027","T1041","T1486"]},
              {"family":"Cl0p","campaigns":8,"ttps":["T1190","T1055","T1041","T1486"]},
              {"family":"Play","campaigns":6,"ttps":["T1059","T1027","T1021","T1486"]},
              {"family":"8Base","campaigns":5,"ttps":["T1566","T1059","T1486"]}]
    return rows

def get_ip_geo():
    import re as _re, requests as _req, time as _time

    _PRIVATE = _re.compile(
        r"^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|127\.|0\.|255\.)"
    )

    ip_rows = _q("""
        MATCH (i:IoC)
        WHERE i.ioc_type IN ['ip','IP','IPv4','ip_address']
        RETURN DISTINCT i.value AS ip
    """)
    ips = [r["ip"] for r in (ip_rows or []) if r.get("ip")]
    ips = [ip for ip in ips if ip and not _PRIVATE.match(str(ip))]

    if not ips:
        return [
            {"ip":"185.220.101.45","country":"DE","lat":51.3,"lon":9.5,"org":"Tor Exit"},
            {"ip":"91.215.85.209","country":"RU","lat":55.8,"lon":37.6,"org":"Bulletproof"},
            {"ip":"45.142.212.100","country":"RU","lat":59.9,"lon":30.3,"org":"VPS"},
        ]

    results = []
    for i in range(0, len(ips), 100):
        batch = ips[i:i+100]
        try:
            resp = _req.post(
                "http://ip-api.com/batch?fields=status,query,countryCode,lat,lon,org",
                json=[{"query": ip} for ip in batch],
                timeout=15,
            )
            if resp.status_code == 200:
                for item in resp.json():
                    if item.get("status") == "success":
                        results.append({
                            "ip":      item["query"],
                            "country": item.get("countryCode", ""),
                            "lat":     item.get("lat", 0),
                            "lon":     item.get("lon", 0),
                            "org":     item.get("org", ""),
                        })
            if i + 100 < len(ips):
                _time.sleep(1.1)
        except Exception as e:
            print(f"[GeoIP] batch {i//100}: {e}")

    if not results:
        return [
            {"ip":"185.220.101.45","country":"DE","lat":51.3,"lon":9.5,"org":"Tor Exit"},
            {"ip":"91.215.85.209","country":"RU","lat":55.8,"lon":37.6,"org":"Bulletproof"},
        ]

    return results

def get_recent_iocs(limit=50):
    rows = _q("""
        MATCH (i:IoC)
        OPTIONAL MATCH (i)-[:ASSOCIATED_WITH_TTP]->(t:TTP)
        WITH i, collect(DISTINCT t.technique_id)[..3] AS ttps,
             count(DISTINCT t) AS ttp_cnt
        WITH i, ttps,
             CASE
               WHEN any(x IN ttps WHERE x IN ['T1486','T1490','T1489']) THEN 0.92
               WHEN ttp_cnt >= 4 THEN 0.85
               WHEN ttp_cnt >= 2 THEN 0.72
               WHEN ttp_cnt = 1 THEN 0.45
               ELSE 0.20
             END AS risk_score
        RETURN i.value AS value,
               i.ioc_type AS type,
               risk_score,
               toString(i.first_seen) AS first_seen,
               ttps
        ORDER BY i.first_seen DESC
        LIMIT $limit
    """, limit=limit)
    if not rows:
        rows=[{"value":"185.220.101.45","type":"IP","risk_score":0.92,"first_seen":"2024-05-19","ttps":["T1071","T1486"]},
              {"value":"malicious-domain.com","type":"Domain","risk_score":0.88,"first_seen":"2024-05-19","ttps":["T1566"]},
              {"value":"a3f7c8e7b1c","type":"Hash","risk_score":0.81,"first_seen":"2024-05-18","ttps":["T1486"]},
              {"value":"http://bad-site.ru","type":"URL","risk_score":0.78,"first_seen":"2024-05-18","ttps":["T1105"]},
              {"value":"37.120.45.67","type":"IP","risk_score":0.75,"first_seen":"2024-05-17","ttps":["T1021"]},
              {"value":"evil-payload.net","type":"Domain","risk_score":0.70,"first_seen":"2024-05-17","ttps":["T1071"]}]
    return rows

def get_predictions_data():
    try:
        eng = _get_pred()
        if eng:
            # Hem CtiRun hem Page üzerinden aktif TTP'leri çek
            tr = _q("""
                MATCH (t:TTP)
                OPTIONAL MATCH (t)<-[:HAS_RUN_TTP]-(r:CtiRun)
                OPTIONAL MATCH (t)<-[:USES_TTP]-(p:Page)
                WITH t.technique_id AS tid,
                     count(DISTINCT r) + count(DISTINCT p) AS freq
                WHERE freq > 0
                ORDER BY freq DESC LIMIT 10
                RETURN tid
            """)
            active = [r["tid"] for r in tr] if tr else ["T1059","T1021","T1027","T1486","T1190"]
            preds = eng.predict_next(active, top_k=3)
            return [{"ttp":p.ttp,"phase":p.phase,
                     "probability":round(p.probability,2),
                     "explanation":p.explanation} for p in preds]
    except Exception as e:
        print(f"[Pred] get_predictions_data: {e}")
    return [{"ttp":"T1059","phase":"execution","probability":0.82,"explanation":"Follows initial access"},
            {"ttp":"T1021","phase":"lateral-movement","probability":0.71,"explanation":"After credential theft"},
            {"ttp":"T1486","phase":"impact","probability":0.64,"explanation":"Ransomware final stage"}]

def get_trend():
    rows = _q("MATCH (i:IoC) WHERE i.first_seen IS NOT NULL RETURN toString(date(i.first_seen)) AS day,i.ioc_type AS type,count(i) AS cnt ORDER BY day ASC")
    if not rows:
        import random; random.seed(7)
        days=["May 13","May 14","May 15","May 16","May 17","May 18","May 19"]
        rows=[]
        for d in days:
            for t,base in [("ip",1200),("domain",800),("hash",600),("url",300)]:
                rows.append({"day":d,"type":t,"cnt":base+random.randint(-200,400)})
    return {"rows":rows}

def get_all_iocs(limit=200, ioc_type=None, min_risk=0.0, search=None):
    w = "WHERE i.risk_score >= $min_risk"
    if ioc_type: w += " AND i.ioc_type = $ioc_type"
    if search:   w += " AND i.value CONTAINS $search"
    rows = _q(f"MATCH (i:IoC) {w} OPTIONAL MATCH (i)-[:ASSOCIATED_WITH_TTP]->(t:TTP) WITH i,collect(DISTINCT t.technique_id)[..4] AS ttps RETURN i.value AS value,i.ioc_type AS type,coalesce(i.risk_score,0.0) AS risk_score,toString(i.first_seen) AS first_seen,i.country AS country,ttps ORDER BY i.risk_score DESC,i.first_seen DESC LIMIT $limit",
              min_risk=min_risk, ioc_type=ioc_type, search=search, limit=limit)
    return rows or get_recent_iocs(limit)

def get_threats():
    rows = _q("""
        MATCH (t:TTP)<-[:USES_TTP]-(p:Page)
        WITH t, count(DISTINCT p) AS page_cnt
        OPTIONAL MATCH (t)<-[:HAS_RUN_TTP]-(r:CtiRun)
        WITH t, page_cnt, count(DISTINCT r) AS run_cnt
        OPTIONAL MATCH (t)-[:PART_OF_KILLCHAIN]->(k:KillChainPhase)
        RETURN t.technique_id AS ttp_id,
               coalesce(t.name,'') AS name,
               page_cnt, run_cnt,
               coalesce(k.name,'unknown') AS phase
        ORDER BY page_cnt DESC, run_cnt DESC LIMIT 50
    """)
    if not rows:
        rows=[{"ttp_id":"T1486","name":"Data Encrypted for Impact","page_cnt":23,"run_cnt":5,"phase":"impact"},
              {"ttp_id":"T1059","name":"Command and Scripting Interpreter","page_cnt":19,"run_cnt":4,"phase":"execution"},
              {"ttp_id":"T1490","name":"Inhibit System Recovery","page_cnt":18,"run_cnt":4,"phase":"impact"},
              {"ttp_id":"T1027","name":"Obfuscated Files","page_cnt":15,"run_cnt":3,"phase":"defense-evasion"},
              {"ttp_id":"T1021","name":"Remote Services","page_cnt":14,"run_cnt":3,"phase":"lateral-movement"},
              {"ttp_id":"T1566","name":"Phishing","page_cnt":12,"run_cnt":3,"phase":"initial-access"},
              {"ttp_id":"T1041","name":"Exfiltration Over C2","page_cnt":11,"run_cnt":2,"phase":"exfiltration"},
              {"ttp_id":"T1003","name":"OS Credential Dumping","page_cnt":9,"run_cnt":2,"phase":"credential-access"}]
    return rows


# Ransomware family keyword map
_FAMILY_MAP = {
    "lockbit":"LockBit","blackcat":"BlackCat/ALPHV","alphv":"BlackCat/ALPHV",
    "cl0p":"Cl0p","clop":"Cl0p","play ransomware":"Play","8base":"8Base",
    "akira":"Akira","royal":"Royal","hive":"Hive","darkside":"DarkSide",
    "revil":"REvil","conti":"Conti","ryuk":"Ryuk","blackbasta":"BlackBasta",
    "medusa":"Medusa","rhysida":"Rhysida","scattered spider":"Scattered Spider",
}
_KNOWN_ACTORS = ["LockBit","BlackCat","ALPHV","Cl0p","Play","8Base","Akira",
                 "Royal","Hive","DarkSide","REvil","Conti","Ryuk","BlackBasta",
                 "Medusa","Rhysida","Scattered Spider","Lazarus"]

def _extract_actor(title: str, source: str) -> str:
    t = (title or "").lower()
    for actor in _KNOWN_ACTORS:
        if actor.lower() in t:
            return actor
    s = (source or "").lower()
    for k, v in _FAMILY_MAP.items():
        if k in s: return v
    return source or "Unknown"

def get_campaigns():
    rows = _q("""
        MATCH (s:Source)-[:HAS_PAGE]->(p:Page)
        OPTIONAL MATCH (p)-[:HAS_IOC]->(i:IoC)
        OPTIONAL MATCH (p)-[:USES_TTP]->(t:TTP)
        WITH p.title AS title, s.name AS source,
             count(DISTINCT i) AS ioc_cnt,
             count(DISTINCT t) AS ttp_cnt,
             collect(DISTINCT t.technique_id)[..5] AS top_ttps,
             max(toString(p.scraped_at)) AS last_seen
        RETURN title, source, ioc_cnt, ttp_cnt, top_ttps, last_seen
        ORDER BY ioc_cnt DESC LIMIT 200
    """)
    from collections import defaultdict
    groups = defaultdict(lambda:{"pages":0,"ioc_cnt":0,"ttp_cnt":0,"top_ttps":set(),"last_seen":""})
    for r in (rows or []):
        actor = _extract_actor(r.get("title",""), r.get("source",""))
        g = groups[actor]
        g["pages"] += 1
        g["ioc_cnt"] += int(r.get("ioc_cnt") or 0)
        g["ttp_cnt"] += int(r.get("ttp_cnt") or 0)
        g["top_ttps"].update(r.get("top_ttps") or [])
        ls = str(r.get("last_seen") or "")
        if ls > g["last_seen"]: g["last_seen"] = ls
    if groups:
        return [{"name":k,"pages":v["pages"],"ioc_cnt":v["ioc_cnt"],
                 "ttp_cnt":v["ttp_cnt"],"top_ttps":list(v["top_ttps"])[:5],
                 "last_seen":v["last_seen"]}
                for k,v in sorted(groups.items(),key=lambda x:-x[1]["ioc_cnt"])[:20]]
    return [{"name":"LockBit 3.0","pages":23,"ioc_cnt":106,"ttp_cnt":28,"top_ttps":["T1486","T1490","T1059","T1021","T1027"],"last_seen":"2024-05-19"},
            {"name":"BlackCat/ALPHV","pages":15,"ioc_cnt":91,"ttp_cnt":24,"top_ttps":["T1190","T1059","T1041","T1486","T1027"],"last_seen":"2024-05-18"},
            {"name":"Play","pages":10,"ioc_cnt":74,"ttp_cnt":16,"top_ttps":["T1059","T1021","T1486","T1490"],"last_seen":"2024-05-17"},
            {"name":"8Base","pages":8,"ioc_cnt":62,"ttp_cnt":14,"top_ttps":["T1566","T1059","T1486"],"last_seen":"2024-05-16"},
            {"name":"Cl0p","pages":7,"ioc_cnt":58,"ttp_cnt":13,"top_ttps":["T1190","T1041","T1486","T1055"],"last_seen":"2024-05-15"},
            {"name":"Akira","pages":5,"ioc_cnt":41,"ttp_cnt":11,"top_ttps":["T1059","T1027","T1486"],"last_seen":"2024-05-14"}]

def get_ttp_explorer():
    rows = _q("MATCH (t:TTP) OPTIONAL MATCH (t)<-[:USES_TTP]-(p:Page) WITH t,count(DISTINCT p) AS page_cnt OPTIONAL MATCH (t)<-[:ASSOCIATED_WITH_TTP]-(i:IoC) WITH t,page_cnt,count(DISTINCT i) AS ioc_cnt OPTIONAL MATCH (t)-[:IN_KILL_CHAIN]->(k:KillChainPhase) RETURN t.technique_id AS ttp_id,coalesce(t.name,'') AS name,page_cnt,ioc_cnt,coalesce(k.name,'unknown') AS phase ORDER BY page_cnt DESC LIMIT 100")
    if not rows:
        rows=[{"ttp_id":"T1486","name":"Data Encrypted for Impact","page_cnt":23,"ioc_cnt":45,"phase":"impact"},
              {"ttp_id":"T1059","name":"Command and Scripting Interpreter","page_cnt":19,"ioc_cnt":38,"phase":"execution"},
              {"ttp_id":"T1490","name":"Inhibit System Recovery","page_cnt":18,"ioc_cnt":29,"phase":"impact"},
              {"ttp_id":"T1027","name":"Obfuscated Files","page_cnt":15,"ioc_cnt":22,"phase":"defense-evasion"},
              {"ttp_id":"T1021","name":"Remote Services","page_cnt":14,"ioc_cnt":31,"phase":"lateral-movement"},
              {"ttp_id":"T1566","name":"Phishing","page_cnt":12,"ioc_cnt":17,"phase":"initial-access"},
              {"ttp_id":"T1041","name":"Exfiltration Over C2","page_cnt":11,"ioc_cnt":19,"phase":"exfiltration"},
              {"ttp_id":"T1003","name":"OS Credential Dumping","page_cnt":9,"ioc_cnt":14,"phase":"credential-access"},
              {"ttp_id":"T1055","name":"Process Injection","page_cnt":8,"ioc_cnt":12,"phase":"defense-evasion"},
              {"ttp_id":"T1190","name":"Exploit Public App","page_cnt":7,"ioc_cnt":10,"phase":"initial-access"}]
    return rows

def get_alerts(threshold=0.65):
    """
    IoC'ları TTP bağlantı sayısı ve tehlike seviyesine göre risk skoru hesapla.
    risk_score property olmasa bile çalışır.
    """
    rows = _q("""
        MATCH (i:IoC)-[:ASSOCIATED_WITH_TTP]->(t:TTP)
        WITH i, collect(DISTINCT t.technique_id) AS ttps,
             count(DISTINCT t) AS ttp_cnt
        WITH i, ttps, ttp_cnt,
             CASE
               WHEN any(x IN ttps WHERE x IN ['T1486','T1490','T1489']) THEN 0.92
               WHEN ttp_cnt >= 4 THEN 0.85
               WHEN ttp_cnt >= 2 THEN 0.72
               ELSE 0.55
             END AS risk_score
        WHERE risk_score >= $threshold
        RETURN i.value AS value,
               i.ioc_type AS type,
               risk_score,
               toString(i.first_seen) AS first_seen,
               ttps
        ORDER BY risk_score DESC
        LIMIT 100
    """, threshold=threshold)

    if not rows:
        rows = [
            {"value":"185.220.101.45","type":"IP","risk_score":0.92,"first_seen":"2024-05-19","ttps":["T1071","T1486","T1021"]},
            {"value":"malicious-domain.com","type":"Domain","risk_score":0.88,"first_seen":"2024-05-19","ttps":["T1566","T1071"]},
            {"value":"a3f7c8e7b1c","type":"Hash","risk_score":0.81,"first_seen":"2024-05-18","ttps":["T1486"]},
            {"value":"37.120.45.67","type":"IP","risk_score":0.75,"first_seen":"2024-05-17","ttps":["T1021","T1059"]},
        ]
    return rows

def get_rules():
    """Sigma ve YARA kurallarını cti_reports/ klasöründen okur."""
    import glob, os as _os
    rules = []

    # Sigma kuralları — ./cti_reports/sigma/**/*.yml
    sigma_dirs = glob.glob("./cti_reports/sigma/*/")
    sigma_dirs += glob.glob("cti_reports/sigma/*/")
    for d in sorted(sigma_dirs, reverse=True)[:5]:  # son 5 run
        for f in glob.glob(os.path.join(d,"*.yml")):
            try:
                with open(f,"r",encoding="utf-8") as fh:
                    content = fh.read()
                fname = os.path.basename(f)
                # TTP ID'yi dosya adından çıkar: sigma_T1059_001.yml
                tid = fname.replace("sigma_","").replace(".yml","").replace("_",".")
                tid = tid.upper() if tid.startswith("t") or "T" in tid else tid
                # Level'ı içerikten çıkar
                level = "medium"
                for ln in content.split(chr(10)):
                    if ln.strip().startswith("level:"):
                        level = ln.split(":",1)[1].strip()
                        break
                title = ""
                for ln in content.split(chr(10)):
                    if ln.strip().startswith("title:"):
                        title = ln.split(":",1)[1].strip()
                        break
                ts = os.path.basename(d.rstrip("/"))
                rules.append({
                    "rule_id":    fname.replace(".yml",""),
                    "type":       "sigma",
                    "title":      title or fname,
                    "level":      level,
                    "confidence": 0.85 if level=="critical" else 0.75 if level=="high" else 0.60,
                    "ttp_ids":    [tid] if tid else [],
                    "family":     None,
                    "created_at": ts,
                    "path":       f,
                })
            except Exception:
                pass

    # YARA kuralları — ./cti_reports/yara/**/*.yar
    yara_dirs = glob.glob("./cti_reports/yara/*/")
    yara_dirs += glob.glob("cti_reports/yara/*/")
    for d in sorted(yara_dirs, reverse=True)[:5]:
        for f in glob.glob(os.path.join(d,"*.yar")):
            try:
                fname = os.path.basename(f)
                with open(f,"r",encoding="utf-8") as fh:
                    content = fh.read()
                # TTP ID'yi kural içinden çıkar
                tid = ""
                for ln in content.split(chr(10)):
                    if "mitre_technique" in ln:
                        tid = ln.split("=",1)[1].strip().strip('"')
                        break
                title = fname.replace(".yar","").replace("_"," ").title()
                ts = os.path.basename(d.rstrip("/"))
                rules.append({
                    "rule_id":    fname.replace(".yar",""),
                    "type":       "yara",
                    "title":      title,
                    "level":      "high" if "hash" in fname.lower() else "medium",
                    "confidence": 0.90 if "hash" in fname.lower() else 0.70,
                    "ttp_ids":    [tid] if tid else [],
                    "family":     None,
                    "created_at": ts,
                    "path":       f,
                })
            except Exception:
                pass

    # Dosya yoksa Neo4j'den dene, yoksa demo
    if not rules:
        db_rules = _q("MATCH (r:Rule) RETURN r.rule_id AS rule_id,r.type AS type,r.title AS title,r.level AS level,coalesce(r.confidence,0.75) AS confidence,r.ttp_ids AS ttp_ids,r.family AS family,toString(r.created_at) AS created_at LIMIT 100")
        if db_rules: return db_rules

    if not rules:
        return [
            {"rule_id":"sigma_T1486_001","type":"sigma","title":"Ransomware File Encryption Activity","level":"critical","confidence":0.92,"ttp_ids":["T1486"],"family":"LockBit","created_at":"2024-05-19"},
            {"rule_id":"yara_lockbit_hash","type":"yara","title":"LockBit 3.0 Known Hashes","level":"high","confidence":0.88,"ttp_ids":["T1486","T1490"],"family":"LockBit","created_at":"2024-05-18"},
            {"rule_id":"sigma_T1059_pwsh","type":"sigma","title":"Suspicious PowerShell Execution","level":"high","confidence":0.85,"ttp_ids":["T1059"],"family":None,"created_at":"2024-05-17"},
            {"rule_id":"sigma_T1490_vss","type":"sigma","title":"VSS Shadow Copy Deletion","level":"critical","confidence":0.82,"ttp_ids":["T1490"],"family":"BlackCat","created_at":"2024-05-16"},
        ]

    # Confidence'a göre sırala
    return sorted(rules, key=lambda x: -x["confidence"])

def get_risk_prediction(ioc_values=None):
    try:
        eng = _get_pred()
        warnings = []

        # TTP'leri hem CtiRun->TTP hem de Page->TTP'den çek
        active_r = _q("""
            MATCH (t:TTP)
            OPTIONAL MATCH (t)<-[:HAS_RUN_TTP]-(r:CtiRun)
            OPTIONAL MATCH (t)<-[:USES_TTP]-(p:Page)
            WITH t.technique_id AS tid, t.name AS name,
                 count(DISTINCT r) + count(DISTINCT p) AS freq
            WHERE freq > 0
            ORDER BY freq DESC LIMIT 20
            RETURN tid, name, freq
        """)

        if eng and active_r:
            active_set = {f"{r['tid']} — {r['name']}": set() for r in active_r}
            try:
                ws = eng.early_warning(active_set)
                warnings = [{"severity":w.severity,"rule":w.rule,
                             "message":w.message,"ttps":w.matched_ttps} for w in ws]
            except Exception as ew:
                print(f"[Pred] early_warning: {ew}")
        elif eng:
            # fallback: builtin corpus ile çalış
            fallback_set = {"T1059 — Command Scripting":set(),
                           "T1486 — Data Encrypted":set(),
                           "T1021 — Remote Services":set(),
                           "T1566 — Phishing":set()}
            try:
                ws = eng.early_warning(fallback_set)
                warnings = [{"severity":w.severity,"rule":w.rule,
                             "message":w.message,"ttps":w.matched_ttps} for w in ws]
            except Exception as ew:
                print(f"[Pred] early_warning fallback: {ew}")

        # IoC risk scoring
        risk_results = []
        if ioc_values:
            risk_eng = _get_risk()
            if risk_eng:
                try:
                    batch = risk_eng.score_batch(ioc_values[:20])
                    risk_results = [r.to_dict() for r in batch.results]
                except Exception as er:
                    print(f"[Pred] risk_engine: {er}")
        if not risk_results:
            hr = get_alerts(0.7)
            risk_results = [{"value":r["value"],"ioc_type":r["type"],
                             "risk_score":r["risk_score"],
                             "risk_level":"CRITICAL" if r["risk_score"]>=0.85 else "HIGH"}
                            for r in hr[:10]]

        # Kill chain progress
        kc_progress = 0.0
        ttp_ids = [r["tid"] for r in active_r] if active_r else []
        if eng and ttp_ids:
            try:
                kc_progress = eng.kill_chain_progress(ttp_ids)
            except Exception as ek:
                print(f"[Pred] kc_progress: {ek}")

        return {
            "warnings":          warnings,
            "risk_results":      risk_results,
            "kc_progress":       kc_progress,
            "active_ttp_count":  len(ttp_ids),
        }
    except Exception as e:
        print(f"[Pred] get_risk_prediction: {e}")
        return {"warnings":[],"risk_results":[],"kc_progress":0,
                "active_ttp_count":0,"error":str(e)}

def llm_chat(message, history=None):
    """
    Multi-LLM ensemble: Gemini + Groq + OpenRouter paralel çalışır.
    Confidence scoring ile en iyi cevabı seçer.
    """
    providers = _get_available_providers()
    if not providers:
        return ("**LLM bağlantısı yok.**\n\n"
                "`.env` dosyanıza ekleyin:\n"
                "```\n"
                "GOOGLE_API_KEY=...\n"
                "GROQ_API_KEY=...\n"
                "OPENROUTER_API_KEY=...\n"
                "```")

    summary = get_summary()
    ctx = (f"DB: {summary.get('total_iocs',0)} IoCs, "
           f"{summary.get('ttps_mapped',0)} TTPs, "
           f"{summary.get('high_risk_iocs',0)} high-risk, "
           f"{summary.get('campaigns',0)} campaigns.")

    # Konuşma geçmişini prompt'a ekle
    hist_txt = ""
    if history:
        for turn in (history or [])[-4:]:
            role = "Kullanıcı" if turn.get("role") == "user" else "MinervAI"
            hist_txt += f"{role}: {turn.get('content','')[:300]}\n"

    prompt = (
        "Sen MinervAI — ransomware ve APT tehditleri konusunda uzman bir CTI analistisin.\n"
        "Bilgi alanın: MITRE ATT&CK, LockBit/BlackCat/Cl0p/Play/8Base/Akira, "
        "IoC analizi, kill chain, SIGMA/YARA kuralları, Neo4j threat graph.\n"
        f"Mevcut veritabanı: {ctx}\n"
        "Kurallar: Kullanıcı Türkçe yazarsa Türkçe cevap ver. "
        "Markdown kullan. MITRE ID'leri ekle (T1486 gibi). "
        "Kısa ve profesyonel ol.\n"
        + (f"\nÖnceki konuşma:\n{hist_txt}" if hist_txt else "")
        + f"\nKullanıcı: {message}\nMinervAI:"
    )

    # 3 LLM paralel çalıştır
    results = _run_all_llms_parallel(prompt)
    best_text, best_provider, scores = _select_best(results)

    # Hangi provider kazandı bilgisini ekle (debug amaçlı)
    score_info = " · ".join(
        f"{p}: {s:.2f}" for p, s in sorted(scores.items(), key=lambda x: -x[1])
    )
    print(f"[MultiLLM] Winner: {best_provider} | Scores: {score_info}")

    return best_text

# =============================================================================
# FastAPI
# =============================================================================

def create_app():
    app = FastAPI(title="MinervAI CTI API", version="2.1.0")
    app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

    _html_cache = [None]
    def _html():
        if _html_cache[0] is None:
            p = os.path.join(ROOT,"frontend","index.html")
            try:
                with open(p,"r",encoding="utf-8") as f:
                    _html_cache[0] = f.read()
            except FileNotFoundError:
                _html_cache[0] = "<h1>frontend/index.html not found</h1>"
        return _html_cache[0]

    @app.get("/", response_class=HTMLResponse)
    async def index(): return _html()

    @app.get("/api/summary",      response_class=JSONResponse) 
    async def ep_summary():       return get_summary()
    @app.get("/api/cooccurrence", response_class=JSONResponse)
    async def ep_cooc():          return get_cooccurrence()
    @app.get("/api/killchains",   response_class=JSONResponse)
    async def ep_kc():            return get_killchains()
    @app.get("/api/ip_geo",       response_class=JSONResponse)
    async def ep_geo():           return get_ip_geo()
    @app.get("/api/recent_iocs",  response_class=JSONResponse)
    async def ep_recent():        return get_recent_iocs(50)
    @app.get("/api/predictions",  response_class=JSONResponse)
    async def ep_preds():         return get_predictions_data()
    @app.get("/api/trend",        response_class=JSONResponse)
    async def ep_trend():         return get_trend()
    @app.get("/api/threats",      response_class=JSONResponse)
    async def ep_threats():       return get_threats()
    @app.get("/api/campaigns",    response_class=JSONResponse)
    async def ep_campaigns():     return get_campaigns()
    @app.get("/api/ttp_explorer", response_class=JSONResponse)
    async def ep_ttp():           return get_ttp_explorer()
    @app.get("/api/rules",        response_class=JSONResponse)
    async def ep_rules():         return get_rules()

    @app.get("/api/iocs", response_class=JSONResponse)
    async def ep_iocs(limit:int=Query(100,le=500), type:str=Query(None),
                      min_risk:float=Query(0.0), search:str=Query(None)):
        return get_all_iocs(limit, type, min_risk, search)

    @app.get("/api/alerts", response_class=JSONResponse)
    async def ep_alerts(threshold:float=Query(0.65)):
        return get_alerts(threshold)

    @app.get("/api/risk_prediction", response_class=JSONResponse)
    async def ep_risk_get():      return get_risk_prediction(None)

    @app.post("/api/risk_prediction", response_class=JSONResponse)
    async def ep_risk_post(body:dict):
        return get_risk_prediction((body or {}).get("iocs"))

    @app.post("/api/analyst/chat", response_class=JSONResponse)
    async def ep_chat(body:dict):
        msg = body.get("message","")
        if not msg: return {"response":"Mesajınızı yazın."}
        providers = _get_available_providers()
        resp = llm_chat(msg, body.get("history",[]))
        return {
            "response":  resp,
            "providers": providers,
            "count":     len(providers),
        }

    @app.get("/api/llm/status", response_class=JSONResponse)
    async def ep_llm_status():
        """Hangi LLM provider'ları aktif? Key varlığı + kısa ping testi."""
        import concurrent.futures as _cf2

        def _ping_gemini():
            key = os.environ.get("GOOGLE_API_KEY","")
            if not key: return False
            try:
                from google import genai as _gn
                _gn.Client(api_key=key).models.generate_content(
                    model="gemini-2.5-flash", contents="Reply OK")
                return True
            except Exception:
                return False

        def _ping_groq():
            key = os.environ.get("GROQ_API_KEY","")
            if not key: return False
            try:
                import requests as _r
                resp = _r.post(
                    "https://api.groq.com/openai/v1/chat/completions",
                    headers={"Authorization":f"Bearer {key}","Content-Type":"application/json"},
                    json={"model":"llama-3.3-70b-versatile",
                          "messages":[{"role":"user","content":"Reply OK"}],
                          "max_tokens":5},
                    timeout=10)
                return resp.status_code == 200
            except Exception: return False

        def _ping_openrouter():
            key = os.environ.get("OPENROUTER_API_KEY","")
            if not key: return False
            try:
                import requests as _r
                resp = _r.post(
                    "https://openrouter.ai/api/v1/chat/completions",
                    headers={"Authorization":f"Bearer {key}","Content-Type":"application/json",
                             "HTTP-Referer":"https://minervaai.local","X-Title":"MinervAI"},
                    json={"model":"meta-llama/llama-3.3-70b-instruct:free",
                          "messages":[{"role":"user","content":"Reply OK"}],
                          "max_tokens":5},
                    timeout=10)
                return resp.status_code == 200
            except Exception: return False

        # Paralel ping
        with _cf2.ThreadPoolExecutor(max_workers=3) as ex:
            fg = ex.submit(_ping_gemini)
            fr = ex.submit(_ping_groq)
            fo = ex.submit(_ping_openrouter)
            g_ok = fg.result(timeout=15)
            r_ok = fr.result(timeout=15)
            o_ok = fo.result(timeout=15)

        p = []
        if g_ok: p.append("gemini")
        if r_ok: p.append("groq")
        if o_ok: p.append("openrouter")

        return {
            "providers":    p,
            "count":        len(p),
            "gemini":       g_ok,
            "groq":         r_ok,
            "openrouter":   o_ok,
            "gemini_key":   bool(os.environ.get("GOOGLE_API_KEY")),
            "groq_key":     bool(os.environ.get("GROQ_API_KEY")),
            "openrouter_key": bool(os.environ.get("OPENROUTER_API_KEY")),
        }

    @app.get("/api/agent/sources", response_class=JSONResponse)
    async def ep_ag_sources():
        try:
            from agent.pipeline import CTI_SOURCES
            return {"sources":list(CTI_SOURCES.keys())}
        except Exception:
            return {"sources":["THREATFOX","RANSOMWARE.LIVE","CISA ADVISORIES",
                                "THE DFIR REPORT","BLEEPINGCOMPUTER","MALWAREBAZAAR"]}

    @app.get("/api/agent/status", response_class=JSONResponse)
    async def ep_ag_status():
        try:
            from agent.pipeline import _state
            return {"status":_state.status,"current_site":_state.current_site,
                    "log":_state.log[-50:],"ioc_counts":{k:len(v) for k,v in _state.all_iocs.items()},
                    "ttp_count":len(_state.all_ttps),"total_iocs":sum(len(v) for v in _state.all_iocs.values())}
        except Exception:
            return {"status":"idle","log":[],"ioc_counts":{},"ttp_count":0,"total_iocs":0}

    @app.post("/api/agent/run")
    async def ep_ag_run(body:dict):
        import asyncio, threading as _th, json as _j
        sources  = body.get("sources",[])
        api_only = body.get("api_only",False)
        extra    = body.get("extra_text","")
        do_stix  = body.get("do_stix",True)
        do_neo4j = body.get("do_neo4j",True)

        async def _nosrc():
            yield 'data: {"type":"error","msg":"Kaynak seçilmedi"}\n\n'
        if not sources:
            return StreamingResponse(_nosrc(), media_type="text/event-stream")

        try:
            from agent.pipeline import (run_pipeline_thread, generate_report,
                                        PipelineState, API_FALLBACKS, merge_iocs)
            import agent.pipeline as _pl
        except ImportError as e:
            async def _err():
                yield f'data: {{"type":"error","msg":"pipeline: {e}"}}\n\n'
            return StreamingResponse(_err(), media_type="text/event-stream")

        _pl._state            = PipelineState()
        _pl._headless_mode    = not body.get("manual_mode", False)
        _pl._api_only_mode    = api_only
        _pl._neo4j_gui_enabled = do_neo4j

        if api_only:
            def _api_run():
                _pl._state.status = "running"
                _pl._state.add_log("📡 API-Only mode aktif")
                # Site adı normalizasyonu (UPPERCASE → PascalCase)
                _site_norm = {k.upper().replace(" ","").replace(".",""):k for k in API_FALLBACKS}
                for site in sources:
                    _pl._state.current_site = site
                    # Case-insensitive lookup
                    _key = site.upper().replace(" ","").replace(".","")
                    _site_real = _site_norm.get(_key, site)
                    fb = API_FALLBACKS.get(_site_real) or API_FALLBACKS.get(site)
                    if fb:
                        iocs, ttps, summary = fb()
                        with _pl._state_lock:
                            _pl._state.all_iocs = merge_iocs(_pl._state.all_iocs, iocs)
                            _pl._state.all_ttps = merge_iocs(_pl._state.all_ttps, ttps)
                            _pl._state.add_log(f"✅ {summary}")
                    else:
                        _pl._state.add_log(f"⚠️ {site}: API fallback yok")
                _pl._state.status = "done"
            t = _th.Thread(target=_api_run, daemon=True)
        else:
            import concurrent.futures as _cf
            _executor = _cf.ThreadPoolExecutor(max_workers=1)
            # Site adlarını pipeline'ın beklediği formata çevir
            _norm_map = {}
            try:
                from agent.pipeline import SITE_CONFIGS as _SC
                _norm_map = {k.upper().replace(" ","").replace(".",""):k for k in _SC}
            except Exception: pass
            _sources_norm = [_norm_map.get(s.upper().replace(" ","").replace(".",""), s) for s in sources]
            t = _th.Thread(target=run_pipeline_thread, args=(_sources_norm,extra,do_stix), daemon=True)
        t.start()

        async def stream():
            last = 0
            for _ in range(1200):
                await asyncio.sleep(0.5)
                logs   = _pl._state.log[last:]
                status = _pl._state.status
                site   = _pl._state.current_site
                ioc_c       = sum(len(v) for v in _pl._state.all_iocs.values())
                ioc_by_type = {k:len(v) for k,v in _pl._state.all_iocs.items()}
                ttp_c       = len(_pl._state.all_ttps)
                last       += len(logs)
                for lg in logs:
                    yield f"data: {_j.dumps({'type':'log','msg':lg,'status':status,'site':site,'iocs':ioc_c,'ttps':ttp_c,'iocs_by_type':ioc_by_type})}\n\n"
                if not t.is_alive(): break
            try:
                report = generate_report(_pl._state)
                yield f"data: {_j.dumps({'type':'report','content':report,'status':'done'})}\n\n"
            except Exception as e:
                yield f"data: {_j.dumps({'type':'error','msg':str(e)})}\n\n"
            yield 'data: {"type":"done"}\n\n'

        return StreamingResponse(stream(), media_type="text/event-stream",
                                 headers={"Cache-Control":"no-cache","X-Accel-Buffering":"no"})

    return app


_server_thread = None

def run_dashboard(host="0.0.0.0", port=8050):
    global _server_thread
    if not _fastapi_ok:
        print("[Dashboard] pip install fastapi uvicorn"); return None
    app    = create_app()
    config = uvicorn.Config(app, host=host, port=port, log_level="warning", access_log=False)
    server = uvicorn.Server(config)
    _server_thread = threading.Thread(target=server.run, daemon=True)
    _server_thread.start()
    print(f"[MinervAI] http://localhost:{port}")
    return _server_thread

if __name__ == "__main__":
    run_dashboard()
    try:
        while True: time.sleep(1)
    except KeyboardInterrupt: pass
