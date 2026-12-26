#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
neo4j_store_patch.py  —  Neo4jCTIStore Genişletme Metotları
============================================================
Proje : AI-Powered Autonomous Cyber Threat Intelligence System
Yazar : Miraç Müberra Gül — Biruni University

Bu dosya mevcut neo4j_store.py'e EKLENMESI gereken metotları içerir.
İki yeni işlev grubu:

  A) Risk Score Yazma / Okuma
     - save_risk_scores(results)      → IoC node'larına risk_score atar
     - get_high_risk_iocs(threshold)  → risk_score > threshold olan IoC'lar
     - get_risk_stats()               → risk dağılımı özet istatistiği

  B) Rule Node Yazma / Okuma
     - save_rules(rules)              → Rule node'ları yazar, TTP'ye bağlar
     - get_rules(filters)             → Filtreli kural sorgulama
     - rule_count()                   → Toplam kural sayısı

KURULUM:
  Aşağıdaki metotları mevcut Neo4jCTIStore sınıfına kopyala/yapıştır.
  Schema güncellemesi _ensure_schema() içindeki stmts listesine eklenir.

  Alternatif olarak bu dosyayı import ederek monkey-patch uygulayabilirsin:
      from neo4j_store_patch import patch_store
      patch_store()  # Neo4jCTIStore'a metotları ekler

Yeni Neo4j şema elemanları:
  (:IoC)  {risk_score: float, risk_level: str, risk_scored_at: datetime}
  (:Rule) {rule_id, type, title, content, level, confidence, ttp_ids, family}
  (:TTP)-[:HAS_RULE]->(:Rule)
  (:CtiRun)-[:GENERATED_RULE]->(:Rule)
"""

from __future__ import annotations

from datetime import datetime
from typing import Dict, List, Optional, Any


# ═══════════════════════════════════════════════════════════════════════════════
#  BÖLÜM 1 — _ensure_schema() EKLEMELER
#  neo4j_store.py içindeki _ensure_schema metodundaki stmts listesine ekle:
# ═══════════════════════════════════════════════════════════════════════════════

SCHEMA_ADDITIONS = [
    # Rule node unique constraint
    "CREATE CONSTRAINT rule_id IF NOT EXISTS FOR (n:Rule) REQUIRE n.rule_id IS UNIQUE",
    # Risk score ve level index'leri
    "CREATE INDEX ioc_risk_idx   IF NOT EXISTS FOR (n:IoC)  ON (n.risk_score)",
    "CREATE INDEX ioc_level_idx  IF NOT EXISTS FOR (n:IoC)  ON (n.risk_level)",
    # Rule arama index'leri
    "CREATE INDEX rule_type_idx  IF NOT EXISTS FOR (n:Rule) ON (n.type)",
    "CREATE INDEX rule_level_idx IF NOT EXISTS FOR (n:Rule) ON (n.level)",
    "CREATE INDEX rule_fam_idx   IF NOT EXISTS FOR (n:Rule) ON (n.family)",
]


# ═══════════════════════════════════════════════════════════════════════════════
#  BÖLÜM 2 — RISK SCORE METOTLARI
#  Bu metotları Neo4jCTIStore sınıfının içine kopyala
# ═══════════════════════════════════════════════════════════════════════════════

class _RiskScoreMethods:
    """
    Mixin sınıf — Neo4jCTIStore'a risk score metotları ekler.
    Doğrudan kullanma, patch_store() ile birleştir.
    """

    def save_risk_scores(
        self,
        results,                # List[IoCRiskResult] — risk_engine.py çıktısı
        run_id: Optional[str] = None,
    ) -> int:
        """
        risk_engine.py'den gelen IoCRiskResult listesini Neo4j'e yazar.
        Her IoC node'una risk_score, risk_level ve risk_scored_at ekler.

        Parametreler
        ------------
        results : risk_engine.RiskEngine.score_batch() çıktısı.
        run_id  : Opsiyonel CtiRun bağlantısı için.

        Döndürür
        --------
        Yazılan IoC sayısı.
        """
        if not self.connected:
            self._log("⚠️  Neo4j bağlantısı yok — risk skorları yazılamadı")
            return 0

        if not results:
            return 0

        count = 0
        try:
            with self._driver.session(database=self._db) as ses:
                # UNWIND ile batch yazım — tek transaction
                rows = [
                    {
                        "value":      r.value,
                        "risk_score": r.risk_score,
                        "risk_level": r.risk_level,
                        "ioc_type":   r.ioc_type,
                        "ttp_count":  r.breakdown.ttp_count,
                        "is_ransom":  r.breakdown.is_ransomware,
                    }
                    for r in results
                ]

                result = ses.execute_write(
                    self._batch_write_risk_scores, rows
                )
                count = result or len(rows)

                # CtiRun bağlantısı (opsiyonel)
                if run_id:
                    ses.execute_write(
                        self._link_run_high_risk, run_id, rows
                    )

        except Exception as e:
            self._log(f"❌ Risk score yazma hatası: {e}")
            return 0

        self._log(f"  ✅ {count} IoC için risk skoru yazıldı")
        return count

    @staticmethod
    def _batch_write_risk_scores(tx, rows: List[dict]) -> int:
        """UNWIND ile tüm IoC'ları tek seferde günceller."""
        result = tx.run(
            """
            UNWIND $rows AS row
            MATCH (i:IoC {value: row.value})
            SET i.risk_score      = row.risk_score,
                i.risk_level      = row.risk_level,
                i.risk_scored_at  = datetime(),
                i.ioc_type        = CASE WHEN i.ioc_type IS NULL
                                         THEN row.ioc_type
                                         ELSE i.ioc_type END
            RETURN count(i) AS updated
            """,
            rows=rows,
        )
        rec = result.single()
        return rec["updated"] if rec else 0

    @staticmethod
    def _link_run_high_risk(tx, run_id: str, rows: List[dict]) -> None:
        """Yüksek riskli IoC'ları CtiRun'a bağlar."""
        high_risk_values = [
            r["value"] for r in rows
            if r.get("risk_level") in ("CRITICAL", "HIGH")
        ]
        if not high_risk_values:
            return
        tx.run(
            """
            UNWIND $values AS val
            MATCH (i:IoC {value: val})
            MATCH (r:CtiRun {run_id: $run_id})
            MERGE (r)-[:HAS_HIGH_RISK_IOC]->(i)
            """,
            values=high_risk_values,
            run_id=run_id,
        )

    def get_high_risk_iocs(
        self,
        threshold: float = 0.65,
        limit: int = 100,
        ioc_type: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """
        risk_score >= threshold olan IoC'ları döndürür.

        Döndürür
        --------
        [{"value": ..., "ioc_type": ..., "risk_score": ...,
          "risk_level": ..., "ttp_ids": [...], "first_seen": ...}, ...]
        Azalan risk_score sırasıyla.
        """
        if not self.connected:
            return []
        try:
            with self._driver.session(database=self._db) as s:
                cypher = """
                    MATCH (i:IoC)
                    WHERE i.risk_score >= $threshold
                    {}
                    OPTIONAL MATCH (i)-[:ASSOCIATED_WITH_TTP]->(t:TTP)
                    WITH i, collect(t.technique_id) AS ttp_ids
                    RETURN i.value      AS value,
                           i.ioc_type   AS ioc_type,
                           i.risk_score AS risk_score,
                           i.risk_level AS risk_level,
                           i.first_seen AS first_seen,
                           ttp_ids
                    ORDER BY i.risk_score DESC
                    LIMIT $limit
                """.format(
                    "AND i.ioc_type = $ioc_type" if ioc_type else ""
                )
                params = {"threshold": threshold, "limit": limit}
                if ioc_type:
                    params["ioc_type"] = ioc_type

                return [dict(r) for r in s.run(cypher, **params)]

        except Exception as e:
            self._log(f"❌ get_high_risk_iocs hatası: {e}")
            return []

    def get_risk_stats(self) -> Dict[str, Any]:
        """
        Risk skoru dağılım istatistiklerini döndürür.
        Dashboard özet kartları için.
        """
        if not self.connected:
            return {}
        try:
            with self._driver.session(database=self._db) as s:
                result = s.run("""
                    MATCH (i:IoC)
                    WHERE i.risk_score IS NOT NULL
                    RETURN
                        count(i)                                    AS total_scored,
                        avg(i.risk_score)                           AS avg_score,
                        max(i.risk_score)                           AS max_score,
                        sum(CASE WHEN i.risk_level = 'CRITICAL' THEN 1 ELSE 0 END) AS critical_cnt,
                        sum(CASE WHEN i.risk_level = 'HIGH'     THEN 1 ELSE 0 END) AS high_cnt,
                        sum(CASE WHEN i.risk_level = 'MEDIUM'   THEN 1 ELSE 0 END) AS medium_cnt,
                        sum(CASE WHEN i.risk_level = 'LOW'      THEN 1 ELSE 0 END) AS low_cnt
                """).single()

                if result is None:
                    return {"total_scored": 0}

                return {
                    "total_scored": result["total_scored"],
                    "avg_score":    round(float(result["avg_score"] or 0), 3),
                    "max_score":    round(float(result["max_score"] or 0), 3),
                    "by_level": {
                        "CRITICAL": result["critical_cnt"],
                        "HIGH":     result["high_cnt"],
                        "MEDIUM":   result["medium_cnt"],
                        "LOW":      result["low_cnt"],
                    },
                }

        except Exception as e:
            self._log(f"❌ get_risk_stats hatası: {e}")
            return {}

    def get_ioc_risk_timeline(
        self,
        days: int = 30,
        risk_level: str = "HIGH",
    ) -> List[Dict[str, Any]]:
        """
        Son N gün için risk_level >= belirtilen seviyedeki IoC'ları
        tarih bazında gruplar (trend grafikleri için).
        """
        if not self.connected:
            return []
        try:
            with self._driver.session(database=self._db) as s:
                levels = {
                    "CRITICAL": ["CRITICAL"],
                    "HIGH":     ["CRITICAL", "HIGH"],
                    "MEDIUM":   ["CRITICAL", "HIGH", "MEDIUM"],
                }.get(risk_level, ["CRITICAL", "HIGH"])

                rows = list(s.run("""
                    MATCH (i:IoC)
                    WHERE i.risk_level IN $levels
                      AND i.risk_scored_at >= datetime() - duration({days: $days})
                    RETURN date(i.risk_scored_at) AS day,
                           count(i)               AS count,
                           i.risk_level           AS level
                    ORDER BY day DESC
                """, levels=levels, days=days))

                return [dict(r) for r in rows]

        except Exception as e:
            self._log(f"❌ get_ioc_risk_timeline hatası: {e}")
            return []


# ═══════════════════════════════════════════════════════════════════════════════
#  BÖLÜM 3 — RULE NODE METOTLARI
#  Bu metotları da Neo4jCTIStore sınıfının içine kopyala
# ═══════════════════════════════════════════════════════════════════════════════

class _RuleNodeMethods:
    """
    Mixin sınıf — Neo4jCTIStore'a rule node metotları ekler.
    """

    def save_rules(
        self,
        rules,                 # List[SigmaRule | YARARule] — rule_engine.py çıktısı
        run_id: Optional[str] = None,
        rule_type: str = "sigma",
    ) -> int:
        """
        rule_engine.py'den gelen kural listesini Neo4j'e yazar.

        Her kural için:
          - (:Rule) node oluşturur (MERGE → idempotent)
          - İlgili TTP'lere [:HAS_RULE] bağlantısı ekler
          - Opsiyonel CtiRun'a [:GENERATED_RULE] bağlar

        Parametreler
        ------------
        rules     : SigmaRule veya YARARule listesi (her ikisi de .rule_id,
                    .title, .confidence, .level attribute'una sahip olmalı).
        run_id    : Opsiyonel CtiRun bağlantısı.
        rule_type : "sigma" veya "yara".

        Döndürür
        --------
        Yazılan kural sayısı.
        """
        if not self.connected or not rules:
            return 0

        count = 0
        try:
            with self._driver.session(database=self._db) as ses:
                for rule in rules:
                    rule_id    = getattr(rule, "rule_id",    None) or getattr(rule, "name", "unknown")
                    title      = getattr(rule, "title",      None) or getattr(rule, "name", "")
                    confidence = getattr(rule, "confidence", 0.5)
                    level      = getattr(rule, "level",      "medium")
                    family     = getattr(rule, "generated_from", {}).get("campaign") if hasattr(rule, "generated_from") else None
                    ttp_ids    = []

                    # Sigma kuralı için TTP listesi
                    if hasattr(rule, "tags"):
                        ttp_ids = [
                            t.replace("attack.", "").upper()
                            for t in (rule.tags or [])
                            if t.startswith("attack.T")
                        ]
                    elif hasattr(rule, "generated_from") and isinstance(rule.generated_from, dict):
                        ttp_str = rule.generated_from.get("ttp", "")
                        if ttp_str:
                            ttp_ids = [ttp_str.upper()]

                    # YARA için meta'dan ttp al
                    if not ttp_ids and hasattr(rule, "meta"):
                        meta_ttp = rule.meta.get("ttp") or rule.meta.get("mitre_attack", "")
                        if meta_ttp:
                            ttp_ids = [meta_ttp.upper()]

                    # Rule içeriği (YAML / YARA text)
                    content = ""
                    if hasattr(rule, "_yaml_cache"):
                        content = rule._yaml_cache
                    # sigma/yara generator to_yaml/to_text dışarıda çağrılıp
                    # content attr'una set edilebilir, veya burada boş bırakılır

                    ses.execute_write(
                        self._upsert_rule_node,
                        rule_id=rule_id,
                        rule_type=rule_type,
                        title=title,
                        content=content,
                        level=level,
                        confidence=confidence,
                        ttp_ids=ttp_ids,
                        family=family or "",
                    )

                    # TTP bağlantıları
                    for tid in ttp_ids:
                        ses.execute_write(
                            self._link_rule_to_ttp, rule_id, tid
                        )

                    # CtiRun bağlantısı
                    if run_id:
                        ses.execute_write(
                            self._link_run_to_rule, run_id, rule_id
                        )

                    count += 1

        except Exception as e:
            self._log(f"❌ save_rules hatası: {e}")
            return count

        self._log(f"  ✅ {count} {rule_type.upper()} kuralı Neo4j'e yazıldı")
        return count

    @staticmethod
    def _upsert_rule_node(
        tx,
        rule_id: str,
        rule_type: str,
        title: str,
        content: str,
        level: str,
        confidence: float,
        ttp_ids: List[str],
        family: str,
    ) -> None:
        tx.run(
            """
            MERGE (r:Rule {rule_id: $rule_id})
            SET r.type        = $rule_type,
                r.title       = $title,
                r.content     = $content,
                r.level       = $level,
                r.confidence  = $confidence,
                r.ttp_ids     = $ttp_ids,
                r.family      = $family,
                r.updated_at  = datetime()
            ON CREATE SET r.created_at = datetime()
            """,
            rule_id=rule_id,
            rule_type=rule_type,
            title=title,
            content=content,
            level=level,
            confidence=confidence,
            ttp_ids=ttp_ids,
            family=family,
        )

    @staticmethod
    def _link_rule_to_ttp(tx, rule_id: str, ttp_id: str) -> None:
        tx.run(
            """
            MATCH (r:Rule {rule_id: $rule_id})
            MERGE (t:TTP {technique_id: $ttp_id})
            MERGE (t)-[:HAS_RULE]->(r)
            """,
            rule_id=rule_id,
            ttp_id=ttp_id,
        )

    @staticmethod
    def _link_run_to_rule(tx, run_id: str, rule_id: str) -> None:
        tx.run(
            """
            MATCH (run:CtiRun {run_id: $run_id})
            MATCH (r:Rule   {rule_id: $rule_id})
            MERGE (run)-[:GENERATED_RULE]->(r)
            """,
            run_id=run_id,
            rule_id=rule_id,
        )

    def get_rules(
        self,
        rule_type: Optional[str] = None,      # "sigma" | "yara" | None (ikisi de)
        ttp_id: Optional[str] = None,          # Belirli bir TTP'e bağlı kurallar
        family: Optional[str] = None,
        min_confidence: float = 0.0,
        level: Optional[str] = None,           # "critical" | "high" | "medium" | "low"
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        """
        Rule Center API'si için kural sorgulama.

        Tüm filtreler opsiyonel — filtre verilmezse tüm kurallar döner.
        """
        if not self.connected:
            return []
        try:
            with self._driver.session(database=self._db) as s:
                wheres = ["r.confidence >= $min_confidence"]
                params: Dict[str, Any] = {
                    "min_confidence": min_confidence,
                    "limit":          limit,
                }

                if rule_type:
                    wheres.append("r.type = $rule_type")
                    params["rule_type"] = rule_type

                if family:
                    wheres.append("toLower(r.family) CONTAINS toLower($family)")
                    params["family"] = family

                if level:
                    wheres.append("r.level = $level")
                    params["level"] = level.lower()

                where_clause = " AND ".join(wheres)

                if ttp_id:
                    # TTP'ye bağlı kurallar
                    cypher = f"""
                        MATCH (t:TTP {{technique_id: $ttp_id}})-[:HAS_RULE]->(r:Rule)
                        WHERE {where_clause}
                        RETURN r.rule_id    AS rule_id,
                               r.type       AS type,
                               r.title      AS title,
                               r.level      AS level,
                               r.confidence AS confidence,
                               r.ttp_ids    AS ttp_ids,
                               r.family     AS family,
                               r.created_at AS created_at
                        ORDER BY r.confidence DESC
                        LIMIT $limit
                    """
                    params["ttp_id"] = ttp_id.upper()
                else:
                    cypher = f"""
                        MATCH (r:Rule)
                        WHERE {where_clause}
                        RETURN r.rule_id    AS rule_id,
                               r.type       AS type,
                               r.title      AS title,
                               r.level      AS level,
                               r.confidence AS confidence,
                               r.ttp_ids    AS ttp_ids,
                               r.family     AS family,
                               r.created_at AS created_at
                        ORDER BY r.confidence DESC
                        LIMIT $limit
                    """

                return [dict(r) for r in s.run(cypher, **params)]

        except Exception as e:
            self._log(f"❌ get_rules hatası: {e}")
            return []

    def get_rule_content(self, rule_id: str) -> Optional[str]:
        """Belirli bir kuralın ham YAML/YARA içeriğini döndürür."""
        if not self.connected:
            return None
        try:
            with self._driver.session(database=self._db) as s:
                result = s.run(
                    "MATCH (r:Rule {rule_id: $rule_id}) RETURN r.content AS content",
                    rule_id=rule_id,
                ).single()
                return result["content"] if result else None
        except Exception as e:
            self._log(f"❌ get_rule_content hatası: {e}")
            return None

    def rule_count(self) -> Dict[str, int]:
        """Tip bazında kural sayıları (dashboard için)."""
        if not self.connected:
            return {"sigma": 0, "yara": 0, "total": 0}
        try:
            with self._driver.session(database=self._db) as s:
                rows = list(s.run("""
                    MATCH (r:Rule)
                    RETURN r.type AS type, count(r) AS cnt
                """))
                counts = {r["type"]: r["cnt"] for r in rows}
                counts["total"] = sum(counts.values())
                counts.setdefault("sigma", 0)
                counts.setdefault("yara", 0)
                return counts
        except Exception as e:
            self._log(f"❌ rule_count hatası: {e}")
            return {"sigma": 0, "yara": 0, "total": 0}


# ═══════════════════════════════════════════════════════════════════════════════
#  BÖLÜM 4 — MONKEY PATCH FONKSİYONU
#  Bu fonksiyonu çağırarak Neo4jCTIStore'a tüm metotları ekle.
# ═══════════════════════════════════════════════════════════════════════════════

def patch_store() -> None:
    """
    Neo4jCTIStore sınıfına risk score ve rule metotlarını dinamik olarak ekler.

    Kullanım (ioc_agent.py başında):
        from neo4j_store_patch import patch_store
        patch_store()

    Ardından normal kullanım:
        store = Neo4jCTIStore()
        store.save_risk_scores(results)
        store.save_rules(sigma_rules, run_id=run_id, rule_type="sigma")
        high_risk = store.get_high_risk_iocs(threshold=0.65)
    """
    try:
        from neo4j_store import Neo4jCTIStore
    except ImportError:
        print("[patch_store] neo4j_store.py bulunamadı — patch uygulanamadı")
        return

    # Risk score metotları
    for name in [
        "save_risk_scores",
        "_batch_write_risk_scores",
        "_link_run_high_risk",
        "get_high_risk_iocs",
        "get_risk_stats",
        "get_ioc_risk_timeline",
    ]:
        if not hasattr(Neo4jCTIStore, name):
            setattr(Neo4jCTIStore, name, getattr(_RiskScoreMethods, name))

    # Rule node metotları
    for name in [
        "save_rules",
        "_upsert_rule_node",
        "_link_rule_to_ttp",
        "_link_run_to_rule",
        "get_rules",
        "get_rule_content",
        "rule_count",
    ]:
        if not hasattr(Neo4jCTIStore, name):
            setattr(Neo4jCTIStore, name, getattr(_RuleNodeMethods, name))

    # Schema eklemelerini mevcut _ensure_schema'ya zincirle
    original_ensure_schema = Neo4jCTIStore._ensure_schema

    def patched_ensure_schema(self):
        original_ensure_schema(self)
        try:
            with self._driver.session(database=self._db) as s:
                for stmt in SCHEMA_ADDITIONS:
                    try:
                        s.run(stmt)
                    except Exception as e:
                        self._log(f"  Patch schema uyarısı: {e}")
            self._log("  📐 Patch schema hazır (risk + rule index'leri)")
        except Exception as e:
            self._log(f"  Patch schema hatası: {e}")

    Neo4jCTIStore._ensure_schema = patched_ensure_schema

    print("[neo4j_store_patch] ✅ Neo4jCTIStore patch uygulandı "
          "(risk_score + rule node metotları eklendi)")


# ═══════════════════════════════════════════════════════════════════════════════
#  BÖLÜM 5 — ioc_agent.py ENTEGRASYON REHBERİ
#  Bu kodu ioc_agent.py içindeki run_pipeline_thread fonksiyonunun
#  sonuna ekle (store.save_run() çağrısından sonra):
# ═══════════════════════════════════════════════════════════════════════════════

INTEGRATION_SNIPPET = '''
# ── ioc_agent.py entegrasyon kodu ─────────────────────────────────────────────
# Bu bloğu run_pipeline_thread() fonksiyonunun sonuna, neo4j save_run'dan
# SONRA ekle.

# 1. Modülleri import et (dosyanın en üstüne)
# from neo4j_store_patch  import patch_store; patch_store()
# from prediction_engine  import get_engine   as get_pred_engine
# from risk_engine        import get_risk_engine

# 2. run_pipeline_thread sonunda:
if _neo4j_available and _state.all_iocs:

    # Risk Engine
    try:
        from risk_engine import get_risk_engine
        risk_eng = get_risk_engine(log_fn=_state.add_log)

        batch = risk_eng.score_from_pipeline_state(
            _state.all_iocs, _state.all_ttps
        )

        # Neo4j'e yaz
        if store and store.connected:
            store.save_risk_scores(batch.results, run_id=run_id)

        # State'e özet ekle
        _state.add_log(
            f"🎯 Risk scoring: {batch.scored_count} IoC, "
            f"{len(batch.critical)} CRITICAL, "
            f"{len(batch.high_risk)} HIGH+"
        )

        # High-risk alert'leri state'e ekle
        for r in batch.critical:
            _state.add_log(
                f"  🔴 CRITICAL IoC: {r.value[:40]} "
                f"(score={r.risk_score:.2f}) — {r.explanation[:60]}…"
            )

    except Exception as e:
        _state.add_log(f"⚠️  Risk engine hatası: {e}")

# 3. Prediction Engine (zaten _pred_engine olarak mevcut — early_warning çağrısı)
if _pred_engine_ok and _state.all_ttps:
    try:
        warnings = _pred_engine.early_warning(_state.all_ttps)
        for w in warnings[:3]:
            lvl_icon = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡"}.get(w.severity, "⚪")
            _state.add_log(f"  {lvl_icon} [{w.severity}] {w.rule}: {w.message[:80]}")
    except Exception as e:
        _state.add_log(f"⚠️  Early warning hatası: {e}")
'''

# ═══════════════════════════════════════════════════════════════════════════════
#  BÖLÜM 6 — DOĞRUDAN TEST
# ═══════════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    print("=" * 60)
    print("  neo4j_store_patch.py — Patch Test")
    print("=" * 60)

    # Patch uygula
    patch_store()

    # Test için Neo4j bağlantısı dene
    try:
        from neo4j_store import Neo4jCTIStore

        print("\n[1] Mevcut metot kontrol:")
        for method in [
            "save_risk_scores", "get_high_risk_iocs", "get_risk_stats",
            "save_rules", "get_rules", "rule_count",
        ]:
            has = hasattr(Neo4jCTIStore, method)
            print(f"  {'✅' if has else '❌'}  Neo4jCTIStore.{method}")

        print("\n[2] Store bağlantı testi:")
        store = Neo4jCTIStore()
        if store.connected:
            print(f"  ✅ Neo4j bağlandı")
            print(f"  Risk istatistikleri: {store.get_risk_stats()}")
            print(f"  Kural sayıları:      {store.rule_count()}")
        else:
            print("  ⚠️  Neo4j bağlantısı yok — metotlar çalışıyor ama veri yok")

    except Exception as e:
        print(f"  ❌ Test hatası: {e}")

    print("\n✅ Patch test tamamlandı.")
    print("\n" + "─" * 60)
    print("ioc_agent.py entegrasyon kodu:")
    print("─" * 60)
    print(INTEGRATION_SNIPPET)
