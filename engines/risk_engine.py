#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
risk_engine.py  —  MinervAI CTI Risk Scoring Engine
=====================================================
Proje : AI-Powered Autonomous Cyber Threat Intelligence System
Yazar : Miraç Müberra Gül — Biruni University

Bu modül her IoC için 0.0–1.0 arasında bir risk skoru hesaplar.
Skor, beş bağımsız faktörün ağırlıklı toplamıdır:

  Faktör                     Ağırlık   Kaynak
  ─────────────────────────  ───────   ──────────────────────────
  1. TTP İlişki Yoğunluğu    %30       Neo4j ASSOCIATED_WITH_TTP
  2. Ransomware Bağlamı       %25       Page.is_ransomware / Campaign
  3. Kaynak Çeşitliliği       %20       Farklı Source sayısı
  4. Co-occurrence Merkezi    %15       CO_OCCURS_WITH derece merkezi
  5. Temporal Yakınlık        %10       Son görülme tarihi

Her faktör 0.0–1.0 arasında normalize edilir, ardından ağırlıklı
toplam alınarak nihai skor üretilir.

Risk Eşikleri:
  CRITICAL : ≥ 0.85
  HIGH     : ≥ 0.65
  MEDIUM   : ≥ 0.40
  LOW      : < 0.40

Neo4j Şema Bağımlılıkları (neo4j_store.py ile uyumlu):
  (:IoC {value, ioc_type, first_seen})
  (:IoC)-[:ASSOCIATED_WITH_TTP]->(:TTP {technique_id})
  (:IoC)-[:CO_OCCURS_WITH]->(:IoC {count})
  (:IoC)<-[:HAS_IOC]-(:Page {is_ransomware, url})
  (:Page)<-[:HAS_PAGE]-(:Source {name})

Bağımsız kullanım (Neo4j olmadan):
  engine = RiskEngine()
  score  = engine.score_ioc_offline("1.2.3.4", ioc_type="ip",
               ttp_count=3, source_count=2, is_ransomware=True)

Neo4j ile kullanım:
  engine  = RiskEngine(neo4j_driver=driver, neo4j_db="df60eac5")
  result  = engine.score_ioc("1.2.3.4")
  results = engine.score_batch(["1.2.3.4", "evil.com", "abc123hash"])
"""

from __future__ import annotations

import time
import threading
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

# ── Neo4j (opsiyonel) ─────────────────────────────────────────────────────────
_neo4j_ok = False
try:
    from neo4j import GraphDatabase
    _neo4j_ok = True
except ImportError:
    pass

# ── Sabitler ──────────────────────────────────────────────────────────────────

# Risk skoru faktör ağırlıkları (toplamı 1.0 olmalı)
WEIGHT_TTP         = 0.30
WEIGHT_RANSOMWARE  = 0.25
WEIGHT_SOURCE_DIV  = 0.20
WEIGHT_CENTRALITY  = 0.15
WEIGHT_TEMPORAL    = 0.10

# TTP sayısına göre sigmoid parametreleri
# 1 TTP → ~0.35, 3 TTP → ~0.65, 7+ TTP → ~0.95
TTP_SATURATION = 7.0

# Yüksek riskli TTP'ler (bunlarla ilişkili IoC'lar ekstra bonus alır)
HIGH_RISK_TTPS = {
    "T1486", "T1490", "T1489",        # Impact (ransomware)
    "T1041", "T1048",                  # Exfiltration
    "T1055", "T1027",                  # Defense evasion (gelişmiş)
    "T1003", "T1003.001",             # Credential access
    "T1190",                           # Public exploit
}

# Kaynak çeşitliliği eşikleri
SOURCE_SATURATION = 5.0               # 5+ farklı kaynak → max skor

# Temporal decay: IoC son ne kadar önce görüldü (gün)
TEMPORAL_DECAY_DAYS = 90.0            # 90 günden eski → minimum skor

# Risk seviyeleri
RISK_LEVELS = [
    (0.85, "CRITICAL"),
    (0.65, "HIGH"),
    (0.40, "MEDIUM"),
    (0.00, "LOW"),
]


# ── Data Classes ──────────────────────────────────────────────────────────────

@dataclass
class FactorBreakdown:
    """Skor bileşenlerinin detayı."""
    ttp_score:        float = 0.0
    ransomware_score: float = 0.0
    source_score:     float = 0.0
    centrality_score: float = 0.0
    temporal_score:   float = 0.0

    ttp_count:        int   = 0
    high_risk_ttp:    bool  = False
    source_count:     int   = 0
    is_ransomware:    bool  = False
    cooccurrence_deg: int   = 0
    last_seen_days:   float = 0.0


@dataclass
class IoCRiskResult:
    """Tek bir IoC için risk skoru sonucu."""
    value:       str
    ioc_type:    str
    risk_score:  float                 # 0.0 – 1.0
    risk_level:  str                   # CRITICAL / HIGH / MEDIUM / LOW
    breakdown:   FactorBreakdown
    explanation: str
    scored_at:   float = field(default_factory=time.time)

    @property
    def is_high_risk(self) -> bool:
        return self.risk_score >= 0.65

    def to_dict(self) -> dict:
        return {
            "value":      self.value,
            "ioc_type":   self.ioc_type,
            "risk_score": round(self.risk_score, 3),
            "risk_level": self.risk_level,
            "breakdown": {
                "ttp_score":        round(self.breakdown.ttp_score, 3),
                "ransomware_score": round(self.breakdown.ransomware_score, 3),
                "source_score":     round(self.breakdown.source_score, 3),
                "centrality_score": round(self.breakdown.centrality_score, 3),
                "temporal_score":   round(self.breakdown.temporal_score, 3),
                "ttp_count":        self.breakdown.ttp_count,
                "high_risk_ttp":    self.breakdown.high_risk_ttp,
                "source_count":     self.breakdown.source_count,
                "is_ransomware":    self.breakdown.is_ransomware,
                "cooccurrence_deg": self.breakdown.cooccurrence_deg,
                "last_seen_days":   round(self.breakdown.last_seen_days, 1),
            },
            "explanation": self.explanation,
            "scored_at":   self.scored_at,
        }


@dataclass
class BatchScoreResult:
    """Toplu skorlama sonucu."""
    results:      List[IoCRiskResult]
    scored_count: int
    high_risk:    List[IoCRiskResult]   # risk_level IN (CRITICAL, HIGH)
    critical:     List[IoCRiskResult]
    avg_score:    float
    duration_ms:  float


# ── Ana Sınıf ─────────────────────────────────────────────────────────────────

class RiskEngine:
    """
    IoC risk skorlama motoru.

    Örnek (standalone):
        engine = RiskEngine()
        result = engine.score_ioc_offline(
            value="185.220.101.45",
            ioc_type="ip",
            ttp_count=4,
            source_count=3,
            is_ransomware=True,
            has_high_risk_ttp=True,
        )
        print(result.risk_level, result.risk_score)

    Örnek (Neo4j ile):
        engine = RiskEngine(neo4j_driver=driver, neo4j_db="df60eac5")
        result = engine.score_ioc("185.220.101.45")
        batch  = engine.score_batch(["185.220.101.45", "evil.com"])
    """

    def __init__(
        self,
        neo4j_driver=None,
        neo4j_db: str = "neo4j",
        cache_ttl: int = 300,           # saniye
        log_fn=None,
    ):
        self._driver    = neo4j_driver
        self._db        = neo4j_db
        self._cache_ttl = cache_ttl
        self._log       = log_fn or (lambda m: print(f"[RiskEngine] {m}"))
        self._lock      = threading.Lock()

        # Basit in-memory cache: {ioc_value: (IoCRiskResult, timestamp)}
        self._cache: Dict[str, Tuple[IoCRiskResult, float]] = {}

    # ── Neo4j Sorgular ─────────────────────────────────────────────────────────

    def _query_ioc_graph_data(self, ioc_value: str) -> Optional[dict]:
        """
        Neo4j'den IoC için tüm skorlama verilerini tek sorguda çeker.
        """
        if self._driver is None or not _neo4j_ok:
            return None
        try:
            with self._driver.session(database=self._db) as s:
                result = s.run("""
                    MATCH (i:IoC {value: $val})

                    // TTP ilişkileri
                    OPTIONAL MATCH (i)-[:ASSOCIATED_WITH_TTP]->(t:TTP)
                    WITH i,
                         collect(DISTINCT t.technique_id) AS ttp_ids,
                         count(DISTINCT t)                AS ttp_cnt

                    // Kaynak çeşitliliği (kaç farklı Source'dan geldi)
                    OPTIONAL MATCH (i)<-[:HAS_IOC]-(p:Page)<-[:HAS_PAGE]-(src:Source)
                    WITH i, ttp_ids, ttp_cnt,
                         count(DISTINCT src) AS src_cnt,
                         collect(DISTINCT p)  AS pages

                    // Ransomware bağlamı
                    WITH i, ttp_ids, ttp_cnt, src_cnt, pages,
                         ANY(p IN pages WHERE p.is_ransomware = true) AS in_ransom_page

                    // Co-occurrence derecesi (kaç farklı IoC ile birlikte görüldü)
                    OPTIONAL MATCH (i)-[co:CO_OCCURS_WITH]->(:IoC)
                    WITH i, ttp_ids, ttp_cnt, src_cnt, in_ransom_page,
                         count(co) AS cooc_deg

                    RETURN
                        i.ioc_type               AS ioc_type,
                        i.first_seen             AS first_seen,
                        ttp_ids                  AS ttp_ids,
                        ttp_cnt                  AS ttp_cnt,
                        src_cnt                  AS src_cnt,
                        in_ransom_page           AS is_ransomware,
                        cooc_deg                 AS cooc_deg
                """, val=ioc_value).single()

                if result is None:
                    return None

                return dict(result)

        except Exception as e:
            self._log(f"⚠️  Neo4j sorgu hatası [{ioc_value[:30]}]: {e}")
            return None

    # ── Faktör Hesaplamaları ───────────────────────────────────────────────────

    def _factor_ttp(
        self, ttp_count: int, ttp_ids: Optional[List[str]] = None
    ) -> Tuple[float, bool]:
        """
        TTP bağlantı faktörü.
        Sigmoid: f(x) = x / (x + k) — yumuşak doyma.
        Yüksek riskli TTP varsa +0.15 bonus.
        """
        base = ttp_count / (ttp_count + TTP_SATURATION) if ttp_count > 0 else 0.0

        has_high_risk = False
        if ttp_ids:
            high_risk_overlap = HIGH_RISK_TTPS.intersection(
                set(t.upper() for t in ttp_ids)
            )
            if high_risk_overlap:
                has_high_risk = True
                base = min(base + 0.15, 1.0)

        return min(base, 1.0), has_high_risk

    def _factor_ransomware(self, is_ransomware: bool) -> float:
        """Ransomware bağlamı: binary + kısmi."""
        return 1.0 if is_ransomware else 0.0

    def _factor_source_diversity(self, source_count: int) -> float:
        """
        Kaynak çeşitliliği faktörü.
        1 kaynak → ~0.20, 3 kaynak → ~0.60, 5+ kaynak → ~1.0
        """
        if source_count <= 0:
            return 0.0
        return min(source_count / SOURCE_SATURATION, 1.0)

    def _factor_centrality(self, cooc_degree: int) -> float:
        """
        Co-occurrence ağ merkezi faktörü.
        Daha fazla IoC ile birlikte görülen → daha merkezi.
        0 → 0.0, 5 → ~0.5, 15+ → ~0.9
        """
        if cooc_degree <= 0:
            return 0.0
        import math
        # log-scale normalization
        return min(math.log1p(cooc_degree) / math.log1p(20), 1.0)

    def _factor_temporal(self, first_seen) -> float:
        """
        Temporal yakınlık faktörü.
        Yeni görülen IoC → yüksek skor, 90 günden eski → 0.
        first_seen: Neo4j datetime objesi veya Python datetime ya da None.
        """
        if first_seen is None:
            return 0.5   # bilinmiyorsa orta değer

        try:
            # Neo4j DateTime → Python datetime
            if hasattr(first_seen, "to_native"):
                dt = first_seen.to_native()
            elif isinstance(first_seen, (int, float)):
                dt = datetime.fromtimestamp(first_seen, tz=timezone.utc)
            elif isinstance(first_seen, datetime):
                dt = first_seen
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
            else:
                return 0.5

            now = datetime.now(tz=timezone.utc)
            days_ago = (now - dt).total_seconds() / 86400.0

            if days_ago <= 0:
                return 1.0
            if days_ago >= TEMPORAL_DECAY_DAYS:
                return 0.05

            # Linear decay: 0 gün → 1.0, 90 gün → 0.05
            return max(1.0 - (days_ago / TEMPORAL_DECAY_DAYS) * 0.95, 0.05)

        except Exception:
            return 0.5

    # ── Risk Level ─────────────────────────────────────────────────────────────

    @staticmethod
    def _risk_level(score: float) -> str:
        for threshold, level in RISK_LEVELS:
            if score >= threshold:
                return level
        return "LOW"

    # ── Açıklama Üretici ───────────────────────────────────────────────────────

    def _build_explanation(
        self, value: str, score: float, level: str, bd: FactorBreakdown
    ) -> str:
        parts = []

        if bd.ttp_count > 0:
            parts.append(
                f"{bd.ttp_count} TTP ilişkisi"
                + (" (yüksek riskli TTP içeriyor)" if bd.high_risk_ttp else "")
            )
        if bd.is_ransomware:
            parts.append("ransomware kampanyasında görüldü")
        if bd.source_count > 1:
            parts.append(f"{bd.source_count} farklı kaynaktan raporlandı")
        if bd.cooccurrence_deg > 3:
            parts.append(f"ağ merkezinde ({bd.cooccurrence_deg} IoC ile bağlantılı)")
        if bd.last_seen_days < 7:
            parts.append(f"son {bd.last_seen_days:.0f} gün içinde aktif")
        elif bd.last_seen_days > 60:
            parts.append(f"{bd.last_seen_days:.0f} gün önce görüldü (eski)")

        context = "; ".join(parts) if parts else "yeterli bağlam verisi yok"
        return (
            f"{value[:40]} → {level} ({score:.2f}): {context}. "
            f"[TTP:{bd.ttp_score:.2f} | Ransom:{bd.ransomware_score:.2f} | "
            f"Src:{bd.source_score:.2f} | Central:{bd.centrality_score:.2f} | "
            f"Time:{bd.temporal_score:.2f}]"
        )

    # ── Ana Skorlama Metotları ─────────────────────────────────────────────────

    def score_ioc_offline(
        self,
        value: str,
        ioc_type: str = "unknown",
        ttp_count: int = 0,
        ttp_ids: Optional[List[str]] = None,
        source_count: int = 1,
        is_ransomware: bool = False,
        cooc_degree: int = 0,
        first_seen=None,
    ) -> IoCRiskResult:
        """
        Neo4j olmadan manuel parametrelerle skorlama.
        Pipeline sonunda özet istatistiklerden hızlı skor almak için.
        """
        ttp_score, has_hr_ttp = self._factor_ttp(ttp_count, ttp_ids)
        ransom_score  = self._factor_ransomware(is_ransomware)
        source_score  = self._factor_source_diversity(source_count)
        central_score = self._factor_centrality(cooc_degree)
        temporal_score = self._factor_temporal(first_seen)

        final = (
            ttp_score        * WEIGHT_TTP       +
            ransom_score     * WEIGHT_RANSOMWARE +
            source_score     * WEIGHT_SOURCE_DIV +
            central_score    * WEIGHT_CENTRALITY +
            temporal_score   * WEIGHT_TEMPORAL
        )
        final = round(min(final, 1.0), 4)
        level = self._risk_level(final)

        bd = FactorBreakdown(
            ttp_score=ttp_score,
            ransomware_score=ransom_score,
            source_score=source_score,
            centrality_score=central_score,
            temporal_score=temporal_score,
            ttp_count=ttp_count,
            high_risk_ttp=has_hr_ttp,
            source_count=source_count,
            is_ransomware=is_ransomware,
            cooccurrence_deg=cooc_degree,
            last_seen_days=0.0,
        )
        result = IoCRiskResult(
            value=value,
            ioc_type=ioc_type,
            risk_score=final,
            risk_level=level,
            breakdown=bd,
            explanation=self._build_explanation(value, final, level, bd),
        )
        return result

    def score_ioc(self, ioc_value: str) -> IoCRiskResult:
        """
        Neo4j'den veri çekerek tek bir IoC'u skorlar.
        Sonuç cache'lenir (cache_ttl saniye boyunca).
        Neo4j yoksa offline fallback döner.
        """
        # Cache kontrolü
        with self._lock:
            cached = self._cache.get(ioc_value)
            if cached:
                result, ts = cached
                if time.time() - ts < self._cache_ttl:
                    return result

        # Neo4j sorgusu
        data = self._query_ioc_graph_data(ioc_value)

        if data is None:
            # Grafta yok → varsayılan düşük skor
            result = self.score_ioc_offline(ioc_value, "unknown")
        else:
            ttp_ids_raw = data.get("ttp_ids") or []
            ttp_count   = int(data.get("ttp_cnt") or 0)
            src_count   = int(data.get("src_cnt") or 1)
            is_ransom   = bool(data.get("is_ransomware") or False)
            cooc_deg    = int(data.get("cooc_deg") or 0)
            first_seen  = data.get("first_seen")
            ioc_type    = data.get("ioc_type") or "unknown"

            # Faktörler
            ttp_score, has_hr_ttp = self._factor_ttp(ttp_count, ttp_ids_raw)
            ransom_score   = self._factor_ransomware(is_ransom)
            source_score   = self._factor_source_diversity(src_count)
            central_score  = self._factor_centrality(cooc_deg)
            temporal_score = self._factor_temporal(first_seen)

            # Temporal: son görülme gün hesabı
            last_seen_days = 0.0
            if first_seen:
                try:
                    if hasattr(first_seen, "to_native"):
                        dt = first_seen.to_native()
                    elif isinstance(first_seen, datetime):
                        dt = first_seen
                    else:
                        dt = None
                    if dt:
                        if dt.tzinfo is None:
                            dt = dt.replace(tzinfo=timezone.utc)
                        last_seen_days = (
                            datetime.now(tz=timezone.utc) - dt
                        ).total_seconds() / 86400.0
                except Exception:
                    pass

            final = (
                ttp_score       * WEIGHT_TTP       +
                ransom_score    * WEIGHT_RANSOMWARE +
                source_score    * WEIGHT_SOURCE_DIV +
                central_score   * WEIGHT_CENTRALITY +
                temporal_score  * WEIGHT_TEMPORAL
            )
            final = round(min(final, 1.0), 4)
            level = self._risk_level(final)

            bd = FactorBreakdown(
                ttp_score=ttp_score,
                ransomware_score=ransom_score,
                source_score=source_score,
                centrality_score=central_score,
                temporal_score=temporal_score,
                ttp_count=ttp_count,
                high_risk_ttp=has_hr_ttp,
                source_count=src_count,
                is_ransomware=is_ransom,
                cooccurrence_deg=cooc_deg,
                last_seen_days=last_seen_days,
            )
            result = IoCRiskResult(
                value=ioc_value,
                ioc_type=ioc_type,
                risk_score=final,
                risk_level=level,
                breakdown=bd,
                explanation=self._build_explanation(
                    ioc_value, final, level, bd
                ),
            )

        # Cache'e yaz
        with self._lock:
            self._cache[ioc_value] = (result, time.time())

        return result

    def score_batch(
        self,
        ioc_values: List[str],
        log_progress: bool = False,
    ) -> BatchScoreResult:
        """
        IoC listesini toplu skorlar.
        Neo4j için optimized: her IoC için tek tek bağlantı kurmak yerine
        tek sorguda tüm veriyi çeker.
        """
        start = time.time()
        results: List[IoCRiskResult] = []

        if self._driver and _neo4j_ok and ioc_values:
            results = self._score_batch_neo4j(ioc_values, log_progress)
        else:
            # Offline fallback: tüm IoC'lar için düşük temel skor
            results = [
                self.score_ioc_offline(v, "unknown")
                for v in ioc_values
            ]

        critical   = [r for r in results if r.risk_level == "CRITICAL"]
        high_risk  = [r for r in results if r.risk_level in ("CRITICAL", "HIGH")]
        avg_score  = (
            sum(r.risk_score for r in results) / len(results)
            if results else 0.0
        )

        if log_progress:
            self._log(
                f"✅ Batch tamamlandı: {len(results)} IoC, "
                f"{len(critical)} CRITICAL, {len(high_risk)} HIGH+, "
                f"ort. skor {avg_score:.2f}"
            )

        return BatchScoreResult(
            results=results,
            scored_count=len(results),
            high_risk=high_risk,
            critical=critical,
            avg_score=round(avg_score, 3),
            duration_ms=round((time.time() - start) * 1000, 1),
        )

    def _score_batch_neo4j(
        self, ioc_values: List[str], log_progress: bool
    ) -> List[IoCRiskResult]:
        """
        Tek Neo4j sorgusuyla tüm batch'i çeker.
        UNWIND ile optimize edilmiş.
        """
        try:
            with self._driver.session(database=self._db) as s:
                rows = list(s.run("""
                    UNWIND $values AS val
                    OPTIONAL MATCH (i:IoC {value: val})

                    // TTP
                    OPTIONAL MATCH (i)-[:ASSOCIATED_WITH_TTP]->(t:TTP)
                    WITH val, i,
                         collect(DISTINCT t.technique_id) AS ttp_ids,
                         count(DISTINCT t)                AS ttp_cnt

                    // Kaynak
                    OPTIONAL MATCH (i)<-[:HAS_IOC]-(p:Page)<-[:HAS_PAGE]-(src:Source)
                    WITH val, i, ttp_ids, ttp_cnt,
                         count(DISTINCT src) AS src_cnt,
                         collect(DISTINCT p) AS pages

                    // Ransomware
                    WITH val, i, ttp_ids, ttp_cnt, src_cnt,
                         ANY(pg IN pages WHERE pg.is_ransomware = true) AS is_ransom

                    // Co-occurrence
                    OPTIONAL MATCH (i)-[co:CO_OCCURS_WITH]->(:IoC)
                    RETURN val,
                           CASE WHEN i IS NULL THEN null ELSE i.ioc_type  END AS ioc_type,
                           CASE WHEN i IS NULL THEN null ELSE i.first_seen END AS first_seen,
                           CASE WHEN i IS NULL THEN []   ELSE ttp_ids     END AS ttp_ids,
                           CASE WHEN i IS NULL THEN 0    ELSE ttp_cnt     END AS ttp_cnt,
                           CASE WHEN i IS NULL THEN 1    ELSE src_cnt     END AS src_cnt,
                           CASE WHEN i IS NULL THEN false ELSE is_ransom  END AS is_ransom,
                           count(co) AS cooc_deg
                """, values=ioc_values))

            results = []
            for row in rows:
                val = row["val"]

                if row["ioc_type"] is None:
                    # Grafta yok
                    results.append(self.score_ioc_offline(val, "unknown"))
                    continue

                ttp_ids_raw = row["ttp_ids"] or []
                ttp_count   = int(row["ttp_cnt"] or 0)
                src_count   = int(row["src_cnt"] or 1)
                is_ransom   = bool(row["is_ransom"] or False)
                cooc_deg    = int(row["cooc_deg"] or 0)
                first_seen  = row["first_seen"]
                ioc_type    = row["ioc_type"] or "unknown"

                ttp_score, has_hr   = self._factor_ttp(ttp_count, ttp_ids_raw)
                ransom_score        = self._factor_ransomware(is_ransom)
                source_score        = self._factor_source_diversity(src_count)
                central_score       = self._factor_centrality(cooc_deg)
                temporal_score      = self._factor_temporal(first_seen)

                final = min(
                    ttp_score       * WEIGHT_TTP       +
                    ransom_score    * WEIGHT_RANSOMWARE +
                    source_score    * WEIGHT_SOURCE_DIV +
                    central_score   * WEIGHT_CENTRALITY +
                    temporal_score  * WEIGHT_TEMPORAL,
                    1.0
                )
                final = round(final, 4)
                level = self._risk_level(final)

                last_seen_days = 0.0
                if first_seen:
                    try:
                        dt = first_seen.to_native() if hasattr(first_seen, "to_native") else first_seen
                        if isinstance(dt, datetime):
                            if dt.tzinfo is None:
                                dt = dt.replace(tzinfo=timezone.utc)
                            last_seen_days = (
                                datetime.now(tz=timezone.utc) - dt
                            ).total_seconds() / 86400.0
                    except Exception:
                        pass

                bd = FactorBreakdown(
                    ttp_score=ttp_score,
                    ransomware_score=ransom_score,
                    source_score=source_score,
                    centrality_score=central_score,
                    temporal_score=temporal_score,
                    ttp_count=ttp_count,
                    high_risk_ttp=has_hr,
                    source_count=src_count,
                    is_ransomware=is_ransom,
                    cooccurrence_deg=cooc_deg,
                    last_seen_days=last_seen_days,
                )
                results.append(IoCRiskResult(
                    value=val,
                    ioc_type=ioc_type,
                    risk_score=final,
                    risk_level=level,
                    breakdown=bd,
                    explanation=self._build_explanation(val, final, level, bd),
                ))

                # Cache'e yaz
                with self._lock:
                    self._cache[val] = (results[-1], time.time())

            return results

        except Exception as e:
            self._log(f"❌ Batch Neo4j hatası: {e} — offline fallback")
            return [self.score_ioc_offline(v, "unknown") for v in ioc_values]

    # ── Pipeline Entegrasyon Yardımcıları ─────────────────────────────────────

    def score_from_pipeline_state(
        self,
        all_iocs: Dict[str, set],
        all_ttps: Dict[str, set],
        site_name: str = "",
    ) -> BatchScoreResult:
        """
        ioc_agent.py PipelineState'inden direkt skorlama.
        all_iocs: {"ip": {"1.2.3.4", ...}, "domain": {...}, ...}
        all_ttps: {"T1486 — ...": {keywords}, ...}
        """
        # Tüm IoC değerlerini düzleştir
        all_values = [
            v for vals in all_iocs.values() for v in vals
        ]
        if not all_values:
            return BatchScoreResult([], 0, [], [], 0.0, 0.0)

        # TTP ID'lerini normalize et
        ttp_ids = []
        for label in all_ttps.keys():
            for sep in ("—", "\u2014"):
                if sep in label:
                    ttp_ids.append(label.split(sep)[0].strip().upper())
                    break
            else:
                ttp_ids.append(label.strip().upper())

        # Neo4j yoksa offline mod: her IoC için TTP bağlamını taşı
        if self._driver is None or not _neo4j_ok:
            is_ransom = any(
                t in {"T1486", "T1490", "T1489"} for t in ttp_ids
            )
            results = [
                self.score_ioc_offline(
                    value=v,
                    ioc_type=self._detect_type(v),
                    ttp_count=len(ttp_ids),
                    ttp_ids=ttp_ids,
                    source_count=1,
                    is_ransomware=is_ransom,
                )
                for v in all_values
            ]
            critical  = [r for r in results if r.risk_level == "CRITICAL"]
            high_risk = [r for r in results if r.risk_level in ("CRITICAL", "HIGH")]
            avg = sum(r.risk_score for r in results) / len(results) if results else 0.0
            return BatchScoreResult(results, len(results), high_risk, critical, round(avg, 3), 0.0)

        return self.score_batch(all_values, log_progress=True)

    @staticmethod
    def _detect_type(value: str) -> str:
        """Basit IoC tip tespiti (graph verisi yoksa)."""
        import re
        if re.match(r'^\d{1,3}(\.\d{1,3}){3}$', value):
            return "ip"
        if re.match(r'^[a-fA-F0-9]{32,64}$', value):
            return "hash"
        if re.match(r'^https?://', value):
            return "url"
        if re.match(r'^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z]{2,})+$', value):
            return "domain"
        return "unknown"

    # ── Cache Yönetimi ─────────────────────────────────────────────────────────

    def clear_cache(self) -> int:
        """Cache'i temizler. Temizlenen entry sayısını döner."""
        with self._lock:
            count = len(self._cache)
            self._cache.clear()
        self._log(f"🗑️  Cache temizlendi ({count} entry)")
        return count

    def cache_stats(self) -> dict:
        with self._lock:
            now = time.time()
            valid   = sum(1 for _, (_, ts) in self._cache.items() if now - ts < self._cache_ttl)
            expired = len(self._cache) - valid
        return {"total": len(self._cache), "valid": valid, "expired": expired}


# ── Singleton Factory ─────────────────────────────────────────────────────────

_risk_engine_instance: Optional[RiskEngine] = None


def get_risk_engine(
    neo4j_driver=None,
    neo4j_db: str = "neo4j",
    log_fn=None,
    reload: bool = False,
) -> RiskEngine:
    """Modül başına tek RiskEngine örneği döner."""
    global _risk_engine_instance
    if _risk_engine_instance is None or reload:
        _risk_engine_instance = RiskEngine(
            neo4j_driver=neo4j_driver,
            neo4j_db=neo4j_db,
            log_fn=log_fn,
        )
    return _risk_engine_instance


# ── CLI / Test ────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("=" * 60)
    print("  MinervAI Risk Engine — Test Modu")
    print("=" * 60)

    engine = RiskEngine()

    # Test 1: Offline scoring — ransomware IoC
    print("\n[TEST 1] Ransomware C2 IP — offline mod")
    r = engine.score_ioc_offline(
        value="185.220.101.45",
        ioc_type="ip",
        ttp_count=5,
        ttp_ids=["T1071", "T1486", "T1490", "T1059", "T1021"],
        source_count=4,
        is_ransomware=True,
        cooc_degree=12,
    )
    print(f"  Skor: {r.risk_score:.3f}  Seviye: {r.risk_level}")
    print(f"  {r.explanation[:100]}…")

    # Test 2: Düşük riskli IoC
    print("\n[TEST 2] Düşük riskli domain — offline mod")
    r2 = engine.score_ioc_offline(
        value="updates.example.com",
        ioc_type="domain",
        ttp_count=1,
        source_count=1,
        is_ransomware=False,
    )
    print(f"  Skor: {r2.risk_score:.3f}  Seviye: {r2.risk_level}")

    # Test 3: Pipeline state simulasyonu
    print("\n[TEST 3] Pipeline state simülasyonu")
    mock_iocs = {
        "ip":     {"185.220.101.45", "194.165.16.98", "91.215.85.209"},
        "domain": {"c2-server.evil.net", "payload.dl.ru"},
        "hash":   {"d41d8cd98f00b204e9800998ecf8427e"},
    }
    mock_ttps = {
        "T1486 — Data Encrypted for Impact":    {"encrypt", "ransom"},
        "T1490 — Inhibit System Recovery":       {"vssadmin", "shadow"},
        "T1059 — Command and Scripting":         {"powershell", "cmd"},
        "T1021 — Remote Services":               {"rdp", "smb"},
    }
    batch = engine.score_from_pipeline_state(mock_iocs, mock_ttps)
    print(f"  Toplam: {batch.scored_count} IoC")
    print(f"  CRITICAL: {len(batch.critical)}, HIGH+: {len(batch.high_risk)}")
    print(f"  Ortalama skor: {batch.avg_score:.3f}")
    for r in sorted(batch.results, key=lambda x: x.risk_score, reverse=True)[:3]:
        print(f"    {r.value:35s} → {r.risk_level:8s} ({r.risk_score:.3f})")

    # Test 4: Factor breakdown görüntüle
    print("\n[TEST 4] Factor breakdown detayı")
    r3 = engine.score_ioc_offline(
        value="evil-payload.ru",
        ioc_type="domain",
        ttp_count=4,
        ttp_ids=["T1059", "T1027", "T1041", "T1486"],
        source_count=3,
        is_ransomware=True,
        cooc_degree=7,
    )
    bd = r3.breakdown
    print(f"  TTP       : {bd.ttp_score:.3f} × {WEIGHT_TTP}")
    print(f"  Ransomware: {bd.ransomware_score:.3f} × {WEIGHT_RANSOMWARE}")
    print(f"  Source div: {bd.source_score:.3f} × {WEIGHT_SOURCE_DIV}")
    print(f"  Centrality: {bd.centrality_score:.3f} × {WEIGHT_CENTRALITY}")
    print(f"  Temporal  : {bd.temporal_score:.3f} × {WEIGHT_TEMPORAL}")
    print(f"  ─────────────────────────────")
    print(f"  TOPLAM    : {r3.risk_score:.3f}  →  {r3.risk_level}")

    print("\n✅ Tüm testler tamamlandı.")
