#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
neo4j_store.py  —  CTI-Agent Neo4j Graph Store
================================================
Proje : AI-Powered Autonomous Cyber Threat Intelligence System
Yazar : Miraç Müberra Gül — Biruni University

Graf Şeması
───────────
Node Labels:
  :CtiRun          — her pipeline çalışması (run_id UNIQUE)
  :Source          — CTI kaynağı (ThreatFox, CISA, …)
  :Page            — ziyaret edilen her detay sayfası
  :IoC             — indicator of compromise (value UNIQUE)
  :TTP             — MITRE ATT&CK tekniği (technique_id UNIQUE)
  :KillChainPhase  — öldürme zinciri aşaması

İlişkiler:
  (:CtiRun)  -[:COLLECTED_FROM]──▶  (:Source)
  (:Source)  -[:HAS_PAGE]───────▶   (:Page)
  (:Page)    -[:HAS_IOC]─────────▶  (:IoC)
  (:Page)    -[:USES_TTP]────────▶  (:TTP)       [evidence: keywords]
  (:CtiRun)  -[:HAS_RUN_IOC]────▶  (:IoC)        [aggregate]
  (:CtiRun)  -[:HAS_RUN_TTP]────▶  (:TTP)        [aggregate, confidence]
  (:IoC)     -[:CO_OCCURS_WITH]──▶  (:IoC)        [count, pages]
  (:IoC)     -[:ASSOCIATED_WITH_TTP]▶(:TTP)       [source_page]
  (:TTP)     -[:SUB_TECHNIQUE_OF]──▶ (:TTP)       (T1059.001 → T1059)
  (:TTP)     -[:PART_OF_KILLCHAIN]──▶(:KillChainPhase)

Env vars (hepsi opsiyonel):
  NEO4J_URI       bolt://localhost:7687
  NEO4J_USER      neo4j
  NEO4J_PASSWORD  ctiagent2026
  NEO4J_DATABASE  neo4j
"""

from __future__ import annotations

import os
import hashlib
from datetime import datetime
from typing import Dict, List, Optional, Any

# ── Neo4j driver — graceful fallback if not installed ─────────────────────────
_neo4j_ok = False
try:
    from neo4j import GraphDatabase
    _neo4j_ok = True
except ImportError:
    print("[WARNING] neo4j paketi bulunamadı → pip install neo4j")


# ── Bağlantı ayarları (env vars override) ────────────────────────────────────



# Eski hali:
# NEO4J_URI      = os.environ.get("NEO4J_URI",      "bolt://localhost:7687")
# NEO4J_USER     = os.environ.get("NEO4J_USER",     "neo4j")
# NEO4J_PASSWORD = os.environ.get("NEO4J_PASSWORD", "ctiagent2026")


# ── Yardımcı fonksiyonlar ─────────────────────────────────────────────────────
# .env dosyası varsa yükle
import dotenv as _dotenv  # type: ignore
try:
    _dotenv.load_dotenv(override=True)
except Exception:
    pass

# Env var öncelikli — yoksa hardcoded fallback
NEO4J_URI      = os.environ.get("NEO4J_URI",      "neo4j+s://df60eac5.databases.neo4j.io")
NEO4J_USER     = os.environ.get("NEO4J_USER",     "df60eac5")
NEO4J_PASSWORD = os.environ.get("NEO4J_PASSWORD", "ETCmWcoH2Xvq4P1SHgvFdl94DXGg2VMH_xfUOixAudY")
NEO4J_DATABASE = os.environ.get("NEO4J_DATABASE", "df60eac5")
def _norm_tid(label: str) -> str:
    """'T1059.001 — PowerShell'  →  'T1059.001'"""
    for sep in ("—", "\u2014"):
        if sep in label:
            return label.split(sep)[0].strip()
    return label.strip()


def _ttp_name(label: str) -> str:
    """'T1059.001 — PowerShell'  →  'PowerShell'"""
    for sep in ("—", "\u2014"):
        if sep in label:
            return label.split(sep, 1)[1].strip()
    return label.strip()


# ─────────────────────────────────────────────────────────────────────────────
#  ANA SINIF
# ─────────────────────────────────────────────────────────────────────────────

class Neo4jCTIStore:
    """
    CTI pipeline çıktısını Neo4j'e yazar.

    Kullanım (doğrudan):
        store = Neo4jCTIStore()
        if store.connected:
            run_id = store.save_run(state, run_meta)
            store.close()

    Kullanım (context manager):
        with Neo4jCTIStore() as store:
            if store.connected:
                store.save_run(state, run_meta)
    """

    # ── Kurucu ───────────────────────────────────────────────────────────────

    def __init__(
        self,
        uri:      str = NEO4J_URI,
        user:     str = NEO4J_USER,
        password: str = NEO4J_PASSWORD,
        database: str = NEO4J_DATABASE,
        log_fn        = None,
    ):
        self._db     = database
        self._log    = log_fn or (lambda msg: print(f"[Neo4j] {msg}"))
        self._driver = None
        self.connected = False

        if not _neo4j_ok:
            self._log("⚠️  neo4j paketi yüklü değil → pip install neo4j")
            return

        try:
            self._driver = GraphDatabase.driver(uri, auth=(user, password))
            self._driver.verify_connectivity()
            self.connected = True
            self._log(f"✅ Neo4j bağlantısı kuruldu  →  {uri}  [{database}]")
            self._ensure_schema()
        except Exception as e:
            self._log(f"❌ Neo4j bağlantı hatası: {e}")

    # ── Schema (idempotent) ───────────────────────────────────────────────────

    def _ensure_schema(self):
        """Constraint ve index'leri oluşturur. IF NOT EXISTS → idempotent."""
        stmts = [
            # Unique constraints
            "CREATE CONSTRAINT cti_run_id    IF NOT EXISTS FOR (n:CtiRun)        REQUIRE n.run_id       IS UNIQUE",
            "CREATE CONSTRAINT ioc_value     IF NOT EXISTS FOR (n:IoC)           REQUIRE n.value        IS UNIQUE",
            "CREATE CONSTRAINT ttp_tid       IF NOT EXISTS FOR (n:TTP)           REQUIRE n.technique_id IS UNIQUE",
            "CREATE CONSTRAINT page_url      IF NOT EXISTS FOR (n:Page)          REQUIRE n.url          IS UNIQUE",
            "CREATE CONSTRAINT source_name   IF NOT EXISTS FOR (n:Source)        REQUIRE n.name         IS UNIQUE",
            "CREATE CONSTRAINT kc_name       IF NOT EXISTS FOR (n:KillChainPhase) REQUIRE n.name        IS UNIQUE",
            # Lookup indexes
            "CREATE INDEX ioc_type_idx  IF NOT EXISTS FOR (n:IoC) ON (n.ioc_type)",
            "CREATE INDEX ttp_name_idx  IF NOT EXISTS FOR (n:TTP) ON (n.name)",
        ]
        with self._driver.session(database=self._db) as s:
            for stmt in stmts:
                try:
                    s.run(stmt)
                except Exception as e:
                    self._log(f"  Schema uyarısı (görmezden gelindi): {e}")
        self._log("  📐 Schema hazır")

    # ── Ana kayıt yöntemi ─────────────────────────────────────────────────────

    def save_run(
        self,
        state,                          # PipelineState instance
        run_meta: Optional[Dict] = None,
    ) -> str:
        """
        Tüm pipeline state'ini graffe yazar.

        Adımlar:
          1. CtiRun node
          2. Source + Page node'ları + bağlantılar
          3. Sayfa bazlı IoC node'ları  (:Page)-[:HAS_IOC]->(:IoC)
          4. Sayfa bazlı TTP node'ları  (:Page)-[:USES_TTP]->(:TTP)
          5. Global IoC node'ları       (:CtiRun)-[:HAS_RUN_IOC]->(:IoC)
          6. Global TTP node'ları       (:CtiRun)-[:HAS_RUN_TTP]->(:TTP)
          7. SUB_TECHNIQUE_OF zinciri   (T1059.001 → T1059)
          8. IoC ↔ TTP ilişkileri       (aynı sayfadan)
          9. IoC co-occurrence          (aynı sayfada birlikte bulunan)
         10. KillChainPhase node'ları   (:TTP)-[:PART_OF_KILLCHAIN]->(:KCPhase)

        Returns:
            run_id (str)  —  yazım başarılıysa, aksi hâlde ""
        """
        if not self.connected:
            self._log("⚠️  Bağlantı yok — Neo4j'e yazılamıyor")
            return ""

        run_meta = run_meta or {}
        ts       = datetime.now()
        run_id   = f"run_{ts.strftime('%Y%m%d_%H%M%S')}"

        self._log(f"📥 Neo4j'e yazılıyor  (run_id={run_id})  …")

        try:
            with self._driver.session(database=self._db) as ses:

                # 1. CtiRun node
                ses.execute_write(
                    self._write_run_node, run_id, ts, state, run_meta
                )
                self._log("  ✅ [1/10] CtiRun node")

                # 2-4. Source → Page → IoC/TTP (sayfa bazlı)
                pstats = self._write_sources_and_pages(
                    ses, run_id, state,
                    site_configs=getattr(state, "_site_configs", {}),
                )
                self._log(
                    f"  ✅ [2-4/10] {pstats['sources']} Source  "
                    f"| {pstats['pages']} Page  "
                    f"| {pstats['ioc_rels']} Page→IoC  "
                    f"| {pstats['ttp_rels']} Page→TTP"
                )

                # 5. Global IoC'lar
                ioc_cnt = self._write_global_iocs(ses, run_id, state.all_iocs)
                self._log(f"  ✅ [5/10] {ioc_cnt} CtiRun→IoC")

                # 6. Global TTP'ler
                ttp_cnt = self._write_global_ttps(ses, run_id, state.all_ttps)
                self._log(f"  ✅ [6/10] {ttp_cnt} CtiRun→TTP")

                # 7. Sub-technique zinciri
                sub_cnt = self._write_sub_technique_rels(ses, state.all_ttps)
                self._log(f"  ✅ [7/10] {sub_cnt} SUB_TECHNIQUE_OF")

                # 8. IoC ↔ TTP ilişkileri
                it_cnt = self._write_ioc_ttp_rels(ses, state.all_records)
                self._log(f"  ✅ [8/10] {it_cnt} IoC↔TTP")

                # 9. IoC co-occurrence
                co_cnt = self._write_co_occurrence(ses, state.all_records)
                self._log(f"  ✅ [9/10] {co_cnt} CO_OCCURS_WITH")

                # 10. KillChainPhase
                kc_cnt = self._write_kill_chain_phases(ses, state.all_ttps)
                self._log(f"  ✅ [10/10] {kc_cnt} PART_OF_KILLCHAIN")

            self._log(f"✅ Neo4j yazımı tamamlandı  →  run_id = {run_id}")
            return run_id

        except Exception as e:
            self._log(f"❌ Neo4j yazım hatası: {e}")
            import traceback
            self._log(traceback.format_exc())
            return ""

    # ── 1. CtiRun ─────────────────────────────────────────────────────────────

    @staticmethod
    def _write_run_node(tx, run_id, ts, state, meta):
        import time as _time
        duration = round(
            _time.time() - float(getattr(state, "start_ts", 0) or _time.time()), 1
        )
        total_ioc = sum(len(v) for v in state.all_iocs.values())
        tx.run(
            """
            MERGE (r:CtiRun {run_id: $run_id})
            SET   r.timestamp    = $ts,
                  r.total_iocs   = $total_iocs,
                  r.total_ttps   = $total_ttps,
                  r.total_pages  = $total_pages,
                  r.duration_s   = $duration,
                  r.llm_backend  = $llm,
                  r.ner_mode     = $ner,
                  r.browser_mode = $browser
            """,
            run_id     = run_id,
            ts         = ts.isoformat(),
            total_iocs = total_ioc,
            total_ttps = len(state.all_ttps),
            total_pages= len(state.all_records),
            duration   = duration,
            llm        = meta.get("llm_backend",  "unknown"),
            ner        = meta.get("ner_mode",     "regex"),
            browser    = meta.get("browser_mode", "unknown"),
        )

    # ── 2-4. Source / Page / sayfa bazlı IoC & TTP ────────────────────────────

    def _write_sources_and_pages(
        self, ses, run_id: str, state, site_configs: Dict = None
    ) -> Dict:
        """Source + Page + sayfa bazlı IoC/TTP node ve ilişkileri."""
        SITE_CONFIGS = site_configs or {}

        # Records'u site adına göre grupla
        by_site: Dict[str, list] = {}
        for rec in state.all_records:
            by_site.setdefault(rec.get("site", "Unknown"), []).append(rec)

        stats = {"sources": 0, "pages": 0, "ioc_rels": 0, "ttp_rels": 0}

        for site_name, records in by_site.items():
            cfg = SITE_CONFIGS.get(site_name, {})

            # Source node + CtiRun → Source bağlantısı
            ses.execute_write(
                self._upsert_source,
                run_id, site_name,
                cfg.get("browse_url", ""),
                cfg.get("icon", "•"),
                bool(cfg.get("cloudflare", False)),
            )
            stats["sources"] += 1

            for rec in records:
                url   = rec.get("url", "")
                title = (rec.get("title") or "")[:200]

                # Page node + Source → Page bağlantısı
                ses.execute_write(
                    self._upsert_page,
                    site_name, url, title,
                    rec.get("ioc_count", 0),
                    rec.get("ttp_count", 0),
                )
                stats["pages"] += 1

                # Sayfa bazlı IoC'lar
                for itype, vals in rec.get("iocs", {}).items():
                    for val in vals:
                        ses.execute_write(
                            self._upsert_page_ioc_rel,
                            url, val, itype,
                        )
                        stats["ioc_rels"] += 1

                # Sayfa bazlı TTP'ler
                for label, kws in rec.get("ttps", {}).items():
                    tid   = _norm_tid(label)
                    tname = _ttp_name(label)
                    ses.execute_write(
                        self._upsert_page_ttp_rel,
                        url, tid, tname, list(kws) if kws else [],
                    )
                    stats["ttp_rels"] += 1

        return stats

    @staticmethod
    def _upsert_source(tx, run_id, name, url, icon, cloudflare):
        tx.run(
            """
            MERGE (s:Source {name: $name})
            SET   s.browse_url = $url,
                  s.icon       = $icon,
                  s.cloudflare = $cloudflare
            WITH  s
            MATCH (r:CtiRun {run_id: $run_id})
            MERGE (r)-[:COLLECTED_FROM]->(s)
            """,
            name=name, url=url, icon=icon,
            cloudflare=cloudflare, run_id=run_id,
        )

    @staticmethod
    def _upsert_page(tx, site_name, url, title, ioc_count, ttp_count):
        tx.run(
            """
            MERGE (p:Page {url: $url})
            SET   p.title     = $title,
                  p.site      = $site,
                  p.ioc_count = $ioc_count,
                  p.ttp_count = $ttp_count
            WITH  p
            MATCH (s:Source {name: $site})
            MERGE (s)-[:HAS_PAGE]->(p)
            """,
            url=url, title=title, site=site_name,
            ioc_count=ioc_count, ttp_count=ttp_count,
        )

    @staticmethod
    def _upsert_page_ioc_rel(tx, page_url, value, ioc_type):
        tx.run(
            """
            MERGE (i:IoC {value: $value})
            ON CREATE SET i.ioc_type   = $ioc_type,
                          i.first_seen = datetime()
            ON MATCH  SET i.ioc_type   = $ioc_type
            WITH i
            MATCH (p:Page {url: $page_url})
            MERGE (p)-[:HAS_IOC]->(i)
            """,
            value=value, ioc_type=ioc_type, page_url=page_url,
        )

    @staticmethod
    def _upsert_page_ttp_rel(tx, page_url, tid, name, keywords):
        tx.run(
            """
            MERGE (t:TTP {technique_id: $tid})
            ON CREATE SET t.name = $name
            ON MATCH  SET t.name = $name
            WITH t
            MATCH (p:Page {url: $page_url})
            MERGE (p)-[r:USES_TTP]->(t)
            SET r.evidence = $keywords
            """,
            tid=tid, name=name, keywords=keywords, page_url=page_url,
        )

    # ── 5. Global IoC'lar ─────────────────────────────────────────────────────

    def _write_global_iocs(self, ses, run_id: str, all_iocs: Dict) -> int:
        count = 0
        for itype, vals in all_iocs.items():
            for val in vals:
                ses.execute_write(self._upsert_run_ioc, run_id, val, itype)
                count += 1
        return count

    @staticmethod
    def _upsert_run_ioc(tx, run_id, value, ioc_type):
        tx.run(
            """
            MERGE (i:IoC {value: $value})
            ON CREATE SET i.ioc_type   = $ioc_type,
                          i.first_seen = datetime()
            ON MATCH  SET i.ioc_type   = $ioc_type
            WITH i
            MATCH (r:CtiRun {run_id: $run_id})
            MERGE (r)-[:HAS_RUN_IOC]->(i)
            """,
            value=value, ioc_type=ioc_type, run_id=run_id,
        )

    # ── 6. Global TTP'ler ─────────────────────────────────────────────────────

    def _write_global_ttps(self, ses, run_id: str, all_ttps: Dict) -> int:
        count = 0
        for label, keywords in all_ttps.items():
            tid   = _norm_tid(label)
            tname = _ttp_name(label)
            ses.execute_write(
                self._upsert_run_ttp, run_id, tid, tname,
                list(keywords) if keywords else [],
            )
            count += 1
        return count

    @staticmethod
    def _upsert_run_ttp(tx, run_id, tid, name, keywords):
        tx.run(
            """
            MERGE (t:TTP {technique_id: $tid})
            ON CREATE SET t.name = $name
            ON MATCH  SET t.name = $name
            WITH t
            MATCH (r:CtiRun {run_id: $run_id})
            MERGE (r)-[rel:HAS_RUN_TTP]->(t)
            SET rel.keywords = $keywords
            """,
            tid=tid, name=name, keywords=keywords, run_id=run_id,
        )

    # ── 7. Sub-technique zinciri ──────────────────────────────────────────────

    def _write_sub_technique_rels(self, ses, all_ttps: Dict) -> int:
        count = 0
        for label in all_ttps.keys():
            tid = _norm_tid(label)
            if "." in tid:
                parent = tid.split(".")[0]
                ses.execute_write(self._upsert_sub_technique, tid, parent)
                count += 1
        return count

    @staticmethod
    def _upsert_sub_technique(tx, child_tid, parent_tid):
        tx.run(
            """
            MERGE (child:TTP  {technique_id: $child_tid})
            MERGE (parent:TTP {technique_id: $parent_tid})
            MERGE (child)-[:SUB_TECHNIQUE_OF]->(parent)
            """,
            child_tid=child_tid, parent_tid=parent_tid,
        )

    # ── 8. IoC ↔ TTP ilişkileri ───────────────────────────────────────────────

    def _write_ioc_ttp_rels(self, ses, records: List[Dict]) -> int:
        """
        Aynı sayfada bulunan her (IoC, TTP) çifti için
        (:IoC)-[:ASSOCIATED_WITH_TTP]->(:TTP) yazar.
        Büyük sayfaları sınırlamak için max 20 IoC × TTP çifti.
        """
        count = 0
        for rec in records:
            iocs_vals = [v for vals in rec.get("iocs", {}).values() for v in vals][:20]
            ttps_ids  = [_norm_tid(lbl) for lbl in rec.get("ttps", {}).keys()]
            page_url  = rec.get("url", "")
            for val in iocs_vals:
                for tid in ttps_ids:
                    ses.execute_write(
                        self._upsert_ioc_ttp_rel, val, tid, page_url
                    )
                    count += 1
        return count

    @staticmethod
    def _upsert_ioc_ttp_rel(tx, ioc_value, tid, page_url):
        tx.run(
            """
            MATCH (i:IoC {value: $ioc_value})
            MATCH (t:TTP {technique_id: $tid})
            MERGE (i)-[r:ASSOCIATED_WITH_TTP]->(t)
            SET r.source_page = $page_url
            """,
            ioc_value=ioc_value, tid=tid, page_url=page_url,
        )

    # ── 9. IoC co-occurrence ──────────────────────────────────────────────────

    def _write_co_occurrence(self, ses, records: List[Dict]) -> int:
        """
        Aynı sayfada birlikte bulunan IoC çiftleri arasında
        [:CO_OCCURS_WITH] ilişkisi.  Büyük sayfalar için max 25 IoC.
        """
        count = 0
        for rec in records:
            vals     = [v for vs in rec.get("iocs", {}).values() for v in vs][:25]
            page_url = rec.get("url", "")
            for i in range(len(vals)):
                for j in range(i + 1, len(vals)):
                    # Alfabetik sıra → MERGE yönünü sabitler
                    a, b = (vals[i], vals[j]) if vals[i] <= vals[j] \
                           else (vals[j], vals[i])
                    ses.execute_write(self._upsert_co_occ, a, b, page_url)
                    count += 1
        return count

    @staticmethod
    def _upsert_co_occ(tx, val_a, val_b, page_url):
        tx.run(
            """
            MATCH (a:IoC {value: $val_a})
            MATCH (b:IoC {value: $val_b})
            MERGE (a)-[r:CO_OCCURS_WITH]->(b)
            ON CREATE SET r.count = 1,
                          r.pages = [$page_url]
            ON MATCH  SET r.count = r.count + 1,
                          r.pages = CASE WHEN $page_url IN r.pages
                                         THEN r.pages
                                         ELSE r.pages + [$page_url] END
            """,
            val_a=val_a, val_b=val_b, page_url=page_url,
        )

    # ── 10. KillChainPhase ───────────────────────────────────────────────────

    def _write_kill_chain_phases(self, ses, all_ttps: Dict) -> int:
        """
        TTP phase bilgisini ttp_tool.TTPMapper'dan okur;
        KillChainPhase node + [:PART_OF_KILLCHAIN] bağlantısı yazar.
        """
        try:
            from ttp_tool import TTPMapper
            mapper = TTPMapper()
        except Exception:
            return 0

        count = 0
        for label in all_ttps.keys():
            tid    = _norm_tid(label)
            phases = mapper.techniques.get(tid, {}).get("phases", [])
            for phase in phases:
                ses.execute_write(self._upsert_kill_chain_phase, tid, phase)
                count += 1
        return count

    @staticmethod
    def _upsert_kill_chain_phase(tx, tid, phase):
        tx.run(
            """
            MERGE (kc:KillChainPhase {name: $phase})
            WITH  kc
            MATCH (t:TTP {technique_id: $tid})
            MERGE (t)-[:PART_OF_KILLCHAIN]->(kc)
            """,
            tid=tid, phase=phase,
        )

    # ── Yardımcı / durum ─────────────────────────────────────────────────────

    def status(self) -> str:
        """Grafttaki node sayılarını döner (GUI debug için)."""
        if not self.connected:
            return "⚠️  Bağlantı yok"
        try:
            with self._driver.session(database=self._db) as s:
                rows = {
                    rec["lbl"]: rec["cnt"]
                    for rec in s.run(
                        "MATCH (n) RETURN labels(n)[0] AS lbl, count(n) AS cnt"
                    )
                }
            lines = [f"**Neo4j Graf Durumu** (`{NEO4J_URI}`)"]
            for lbl, cnt in sorted(rows.items()):
                lines.append(f"  `:{lbl}` → **{cnt}** node")
            return "\n".join(lines)
        except Exception as e:
            return f"❌ Durum alınamadı: {e}"


    def _write_threat_actors(self, ses, run_id: str, state) -> int:
        """RansomwareFamily, Campaign, Victim — tez Figure 3.1 schema."""
        count = 0
        threat_actors = dict(getattr(state, "threat_actors", {}))
        for rec in getattr(state, "all_records", []):
            actor = rec.get("threat_actor")
            if actor and actor != "Unknown":
                if actor not in threat_actors:
                    threat_actors[actor] = []
                victim = rec.get("victim_domain","").strip()
                if victim:
                    threat_actors[actor].append({
                        "victim":  victim,
                        "country": rec.get("victim_country",""),
                        "sector":  "",
                        "source":  rec.get("site",""),
                    })
        for family_name, victims in threat_actors.items():
            if not family_name or family_name == "Unknown":
                continue
            try:
                ses.execute_write(
                    self._upsert_family_campaign_victim,
                    run_id, family_name, victims
                )
                count += 1
            except Exception as e:
                self._log(f"  ⚠️ ThreatActor [{family_name}]: {e}")
        return count

    @staticmethod
    def _upsert_family_campaign_victim(tx, run_id, family_name, victims):
        from datetime import datetime as _dt
        ts = _dt.now().isoformat()
        camp_id = f"{family_name}_{run_id}"

        tx.run("""
            MERGE (f:RansomwareFamily {name: $name})
            SET f.last_seen = $ts
            WITH f
            MATCH (r:CtiRun {run_id: $run_id})
            MERGE (r)-[:OBSERVED_FAMILY]->(f)
        """, name=family_name, ts=ts, run_id=run_id)

        tx.run("""
            MERGE (c:Campaign {camp_id: $camp_id})
            SET c.name = $cname, c.date = $ts, c.run_id = $run_id
            WITH c
            MATCH (f:RansomwareFamily {name: $family})
            MERGE (f)-[:LAUNCHED]->(c)
        """, camp_id=camp_id,
             cname=f"{family_name} — {ts[:10]}",
             ts=ts, run_id=run_id, family=family_name)

        for v in victims:
            domain = (v.get("victim") or "").strip()
            if not domain:
                continue
            tx.run("""
                MERGE (vic:Victim {domain: $domain})
                SET vic.country = $country, vic.sector = $sector
                WITH vic
                MATCH (c:Campaign {camp_id: $camp_id})
                MERGE (c)-[:ATTACKED]->(vic)
            """, domain=domain,
                 country=v.get("country",""),
                 sector=v.get("sector",""),
                 camp_id=camp_id)

    def close(self):
        if self._driver:
            self._driver.close()
            self._log("🔌 Neo4j bağlantısı kapatıldı")

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


# ─────────────────────────────────────────────────────────────────────────────
#  Singleton factory  (ioc_agent.py tarafından import edilir)
# ─────────────────────────────────────────────────────────────────────────────

_store: Optional[Neo4jCTIStore] = None


def get_store(log_fn=None) -> Neo4jCTIStore:
    """
    Modül başına tek Neo4jCTIStore örneği döner.
    Bağlantı kopuksa yeniden oluşturur.
    """
    global _store
    if _store is None or not _store.connected:
        _store = Neo4jCTIStore(log_fn=log_fn)
    elif log_fn is not None:
        # Log fonksiyonunu güncelle (her run için farklı _state.add_log gelebilir)
        _store._log = log_fn
    return _store