# MinervAI CTI Platform v2.0

**AI-Powered Autonomous Cyber Threat Intelligence System**  
Biruni University · Miraç Müberra Gül · 2026

---

## Proje Yapısı

```
minervaai/
├── main.py                  ← GİRİŞ NOKTASI — buradan çalıştır
├── requirements.txt
├── .env.example             ← Kopyalayıp .env yap
│
├── agent/                   ← CTI Agent (Gradio UI)
│   ├── ioc_agent.py         ← Ana agent — LangChain ReAct + pipeline
│   ├── neo4j_store.py       ← Neo4j graph store
│   └── ttp_tool.py          ← MITRE ATT&CK TTP mapper
│
├── backend/                 ← Dashboard API (FastAPI)
│   └── api.py               ← Tüm /api/* endpoint'leri
│
├── engines/                 ← İstihbarat motorları
│   ├── prediction_engine.py ← TTP co-occurrence + next-step tahmin
│   ├── risk_engine.py       ← IoC risk scoring (0.0–1.0)
│   └── neo4j_store_patch.py ← Neo4j store genişletme
│
└── frontend/
    └── index.html           ← Dashboard UI (D3.js + vanilla JS)
```

---

## Kurulum

```bash
# 1. Bağımlılıkları yükle
pip install -r requirements.txt
playwright install chromium

# 2. Ortam değişkenlerini ayarla
cp .env.example .env
# .env dosyasını düzenle → GOOGLE_API_KEY ekle

# 3. Çalıştır
python main.py
```

## Portlar

| Port | Servis |
|------|--------|
| **:7810** | MinervAI Agent — Gradio pipeline UI |
| **:8050** | MinervAI Dashboard — CTI platform |

---

## API Endpoints (Dashboard)

| Endpoint | Açıklama |
|----------|----------|
| `GET /` | Dashboard HTML |
| `GET /api/summary` | Özet istatistikler |
| `GET /api/cooccurrence` | TTP co-occurrence matrix |
| `GET /api/killchains` | Kill chain verileri |
| `GET /api/ip_geo` | IP coğrafi dağılım |
| `GET /api/recent_iocs` | Son IoC'lar |
| `GET /api/predictions` | Tahmin motoru çıktısı |
| `GET /api/trend` | IoC trend verisi |
| `GET /api/iocs` | Tüm IoC'lar |
| `GET /api/threats` | Aktif tehditler |


IEEEExplore: https://ieeexplore.ieee.org/document/11647893
