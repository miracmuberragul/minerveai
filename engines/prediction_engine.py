#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
prediction_engine.py  —  MinervAI CTI Prediction Engine
=========================================================
Proje : AI-Powered Autonomous Cyber Threat Intelligence System
Yazar : Miraç Müberra Gül — Biruni University

Bu modül üç temel görevi yerine getirir:

  1. TTP Co-occurrence Modeli
     Neo4j'deki (:TTP)-[:CO_OCCURS_WITH]->(:TTP) ilişkilerini okuyarak
     hangi TTP'lerin birlikte görüldüğünü belirler ve bir frekans
     matrisi inşa eder.

  2. Next-Step Prediction
     Mevcut TTP seti verildiğinde, istatistiksel co-occurrence modeli
     kullanarak olası sonraki saldırı adımlarını tahmin eder.
     Örnek: {T1059, T1021} → T1486 (ransomware encrypt) yüksek olasılık.

  3. Early Warning System
     Aktif TTP kombinasyonlarını kritik saldırı paternleriyle
     karşılaştırır ve CRITICAL / HIGH / MEDIUM uyarılar üretir.

Neo4j Bağımlılıkları (neo4j_store.py şemasıyla uyumlu):
  (:TTP {technique_id})
  (:TTP)-[:CO_OCCURS_WITH {count}]->(:TTP)
  (:TTP)-[:PART_OF_KILLCHAIN]->(:KillChainPhase {name})
  (:IoC)-[:ASSOCIATED_WITH_TTP]->(:TTP)

Bağımsız kullanım (Neo4j olmadan):
  engine = PredictionEngine()          # offline mod — sadece built-in corpus
  preds  = engine.predict_next(["T1059","T1021"])
  alerts = engine.early_warning({"T1486": set(), "T1490": set()})

Neo4j ile kullanım:
  engine = PredictionEngine(neo4j_driver=driver, neo4j_db="df60eac5")
  engine.load_from_neo4j()
  preds  = engine.predict_next(["T1059","T1021","T1055"])
"""

from __future__ import annotations

import os
import math
import json
import time
import threading
from collections import defaultdict, Counter
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

# ── Neo4j (opsiyonel) ─────────────────────────────────────────────────────────
_neo4j_ok = False
try:
    from neo4j import GraphDatabase
    _neo4j_ok = True
except ImportError:
    pass  # offline modda çalışır

# ── Sabitler ──────────────────────────────────────────────────────────────────

# MITRE ATT&CK kill chain aşamaları (sıralı)
KILL_CHAIN_ORDER = [
    "reconnaissance",
    "resource-development",
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "defense-evasion",
    "credential-access",
    "discovery",
    "lateral-movement",
    "collection",
    "command-and-control",
    "exfiltration",
    "impact",
]

# TTP → Kill Chain Phase eşlemesi (temel teknikler)
TTP_PHASE_MAP: Dict[str, str] = {
    # Initial Access
    "T1566": "initial-access", "T1566.001": "initial-access", "T1566.002": "initial-access",
    "T1190": "initial-access", "T1133": "initial-access", "T1078": "initial-access",
    "T1091": "initial-access", "T1195": "initial-access",
    # Execution
    "T1059": "execution", "T1059.001": "execution", "T1059.003": "execution",
    "T1059.005": "execution", "T1059.006": "execution",
    "T1204": "execution", "T1204.001": "execution", "T1204.002": "execution",
    "T1047": "execution", "T1053": "execution", "T1569": "execution",
    # Persistence
    "T1547": "persistence", "T1547.001": "persistence",
    "T1053.005": "persistence", "T1543": "persistence",
    # Privilege Escalation
    "T1068": "privilege-escalation", "T1134": "privilege-escalation",
    "T1548": "privilege-escalation",
    # Defense Evasion
    "T1027": "defense-evasion", "T1027.001": "defense-evasion",
    "T1055": "defense-evasion", "T1140": "defense-evasion",
    "T1562": "defense-evasion", "T1562.001": "defense-evasion",
    "T1070": "defense-evasion", "T1036": "defense-evasion",
    # Credential Access
    "T1003": "credential-access", "T1003.001": "credential-access",
    "T1110": "credential-access", "T1555": "credential-access",
    # Discovery
    "T1082": "discovery", "T1083": "discovery", "T1135": "discovery",
    "T1057": "discovery", "T1012": "discovery",
    # Lateral Movement
    "T1021": "lateral-movement", "T1021.001": "lateral-movement",
    "T1021.002": "lateral-movement", "T1550": "lateral-movement",
    "T1534": "lateral-movement", "T1080": "lateral-movement",
    # Collection
    "T1005": "collection", "T1039": "collection", "T1074": "collection",
    # C2
    "T1071": "command-and-control", "T1071.001": "command-and-control",
    "T1095": "command-and-control", "T1572": "command-and-control",
    "T1105": "command-and-control", "T1219": "command-and-control",
    # Exfiltration
    "T1041": "exfiltration", "T1048": "exfiltration", "T1567": "exfiltration",
    # Impact
    "T1486": "impact", "T1490": "impact", "T1489": "impact",
    "T1485": "impact", "T1491": "impact", "T1498": "impact",
}

# Yerleşik co-occurrence corpus: gerçek dünya ransomware kampanyalarından
# (LockBit, BlackCat, Cl0p, Hive, Royal, BlackBasta, Akira, Play)
# Değerler: gözlemlenme sayısı (kampanya başına normalize edilmiş)
BUILTIN_COOC: List[Tuple[str, str, int]] = [
    # Initial Access → Execution zinciri
    ("T1566", "T1059", 87),
    ("T1566", "T1204", 71),
    ("T1190", "T1059", 64),
    ("T1190", "T1078", 55),
    ("T1133", "T1059", 48),
    ("T1078", "T1059", 52),
    # Execution → Defense Evasion
    ("T1059", "T1027", 93),
    ("T1059", "T1055", 78),
    ("T1059", "T1562", 61),
    ("T1059", "T1140", 54),
    # Execution → Persistence
    ("T1059", "T1547", 44),
    ("T1059", "T1053", 39),
    # Defense Evasion → Credential Access
    ("T1027", "T1003", 69),
    ("T1055", "T1003", 58),
    ("T1562", "T1003", 47),
    # Credential Access → Discovery
    ("T1003", "T1082", 72),
    ("T1003", "T1083", 61),
    ("T1003", "T1135", 55),
    ("T1110", "T1082", 48),
    # Discovery → Lateral Movement
    ("T1082", "T1021", 81),
    ("T1083", "T1021", 74),
    ("T1135", "T1021", 68),
    # Lateral Movement → Collection/C2
    ("T1021", "T1071", 76),
    ("T1021", "T1005", 63),
    ("T1021", "T1074", 57),
    # C2 → Exfiltration
    ("T1071", "T1041", 85),
    ("T1071", "T1048", 49),
    # Exfiltration + Impact (çok güçlü ransomware pattern)
    ("T1041", "T1486", 91),
    ("T1048", "T1486", 67),
    # Impact cluster (ransomware sonrası)
    ("T1486", "T1490", 95),   # encrypt + shadow copy delete
    ("T1486", "T1489", 73),   # encrypt + stop services
    ("T1490", "T1489", 69),
    # Sub-technique co-occurrences
    ("T1059.001", "T1027", 88),
    ("T1059.001", "T1055", 71),
    ("T1059.001", "T1562.001", 64),
    ("T1003.001", "T1082", 77),
    ("T1021.001", "T1071", 70),
    ("T1566.001", "T1059", 82),
    # Ransomware-specific shortcuts
    ("T1059", "T1486", 54),   # exec → encrypt (kısa path)
    ("T1021", "T1486", 62),   # lateral → encrypt
    ("T1027", "T1486", 48),
    # LockBit pattern
    ("T1190", "T1055", 51),
    ("T1055", "T1021", 59),
    # BlackCat pattern
    ("T1078", "T1027", 46),
    ("T1027", "T1041", 53),
    # Cl0p MOVEit pattern
    ("T1190", "T1041", 74),
    ("T1190", "T1486", 58),
]

# ── Kritik uyarı kuralları ─────────────────────────────────────────────────────
# (TTP seti, severity, kural adı, mesaj)
EARLY_WARNING_RULES: List[Tuple[Set[str], str, str, str]] = [
    # CRITICAL — tam ransomware kill chain
    (
        {"T1486", "T1490"},
        "CRITICAL",
        "RANSOM-ENCRYPT-DESTROY",
        "Ransomware şifreleme (T1486) + shadow copy silme (T1490) birlikte "
        "tespit edildi. Aktif ransomware deployment son aşamasında.",
    ),
    (
        {"T1059", "T1021", "T1486"},
        "CRITICAL",
        "RANSOM-FULL-KILLCHAIN",
        "Tam ransomware kill chain: komut yürütme (T1059) → yanal hareket "
        "(T1021) → şifreleme (T1486). Acil müdahale gerekiyor.",
    ),
    (
        {"T1486", "T1490", "T1489"},
        "CRITICAL",
        "RANSOM-TRIPLE-IMPACT",
        "Üçlü impact cluster: şifreleme + VSS silme + servis durdurma. "
        "Çoklu iş kesintisi senaryosu.",
    ),
    (
        {"T1041", "T1486"},
        "CRITICAL",
        "EXFIL-THEN-ENCRYPT",
        "Çift gasp (double extortion): önce veri sızdırma (T1041), "
        "ardından şifreleme (T1486). LockBit/BlackCat imzası.",
    ),
    # HIGH
    (
        {"T1566", "T1059"},
        "HIGH",
        "PHISH-TO-EXEC",
        "Oltalama (T1566) → komut yürütme (T1059) zinciri. "
        "Başarılı phishing sonrası aktif payload çalışıyor.",
    ),
    (
        {"T1059", "T1027"},
        "HIGH",
        "EXEC-OBFUSCATED",
        "Gizlenmiş komut yürütme (T1059 + T1027). "
        "Tespitten kaçınma girişimi aktif.",
    ),
    (
        {"T1003", "T1021"},
        "HIGH",
        "CRED-LATERAL",
        "Kimlik bilgisi çalma (T1003) + yanal hareket (T1021). "
        "Ağ içi yayılma başlamış olabilir.",
    ),
    (
        {"T1071", "T1041"},
        "HIGH",
        "C2-EXFIL",
        "C2 iletişimi (T1071) + veri sızdırma (T1041) birlikte aktif. "
        "Veri kaybı gerçekleşiyor olabilir.",
    ),
    (
        {"T1190", "T1059"},
        "HIGH",
        "EXPLOIT-TO-EXEC",
        "Public-facing uygulama istismarı (T1190) → kod yürütme (T1059). "
        "RCE üzerinden ilk erişim sağlandı.",
    ),
    (
        {"T1486"},
        "HIGH",
        "RANSOM-ENCRYPT-ONLY",
        "Dosya şifreleme (T1486) tespit edildi. "
        "Ransomware aktif — backup sistemlerini hemen kontrol et.",
    ),
    # MEDIUM
    (
        {"T1059"},
        "MEDIUM",
        "SUSPICIOUS-EXEC",
        "Script/komut yürütme (T1059) anomalisi. "
        "Living-off-the-land saldırısının erken işareti olabilir.",
    ),
    (
        {"T1021"},
        "MEDIUM",
        "LATERAL-MOVEMENT",
        "Yanal hareket (T1021) tespit edildi. "
        "Ağ içi yayılma ihtimali yüksek.",
    ),
    (
        {"T1566"},
        "MEDIUM",
        "PHISHING-DETECTED",
        "Phishing aktivitesi (T1566) gözlemlendi. "
        "Kullanıcı farkındalık önlemleri alın.",
    ),
    (
        {"T1003"},
        "MEDIUM",
        "CREDENTIAL-THEFT",
        "Kimlik bilgisi çalma girişimi (T1003). "
        "Hesap kilitleme politikalarını gözden geçir.",
    ),
]


# ── Data Classes ──────────────────────────────────────────────────────────────

@dataclass
class Prediction:
    """Tek bir TTP için tahmin sonucu."""
    ttp: str
    probability: float
    score: float
    phase: str
    phase_order: int
    supporting_ttps: List[str]        # hangi input TTP'leri bu tahmini destekledi
    explanation: str

    def __repr__(self) -> str:
        return (
            f"Prediction(ttp={self.ttp!r}, prob={self.probability:.2%}, "
            f"phase={self.phase!r})"
        )


@dataclass
class EarlyWarning:
    """Erken uyarı nesnesi."""
    severity: str                     # CRITICAL / HIGH / MEDIUM / LOW
    rule: str                         # Kural kodu (ör: RANSOM-ENCRYPT-DESTROY)
    message: str                      # Kullanıcıya gösterilecek mesaj
    matched_ttps: List[str]           # Kuralı tetikleyen TTP'ler
    all_active_ttps: List[str]        # O anki tüm aktif TTP'ler
    timestamp: float = field(default_factory=time.time)

    @property
    def severity_order(self) -> int:
        return {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}.get(
            self.severity, 4
        )


@dataclass
class CooccurrenceStats:
    """Co-occurrence modelinin özet istatistikleri."""
    total_pairs: int
    total_ttps: int
    top_pairs: List[Tuple[str, str, int]]   # (src, dst, count) en yüksek 10
    coverage_ratio: float                    # builtin vs neo4j karışımı


# ── Ana Sınıf ─────────────────────────────────────────────────────────────────

class PredictionEngine:
    """
    TTP co-occurrence tabanlı saldırı adımı tahmin motoru.

    Örnek kullanım (standalone):
        engine = PredictionEngine()
        preds  = engine.predict_next(["T1059", "T1021"], top_k=5)
        for p in preds:
            print(p.ttp, f"{p.probability:.0%}", p.phase)

    Örnek kullanım (Neo4j ile):
        from neo4j import GraphDatabase
        driver = GraphDatabase.driver(URI, auth=(USER, PASS))
        engine = PredictionEngine(neo4j_driver=driver, neo4j_db="df60eac5")
        engine.load_from_neo4j()   # canlı veriyi yükle
        preds = engine.predict_next(["T1190", "T1059", "T1055"])
    """

    def __init__(
        self,
        neo4j_driver=None,
        neo4j_db: str = "neo4j",
        min_cooc_count: int = 2,
        decay_factor: float = 0.85,
        log_fn=None,
    ):
        """
        Parametreler
        ------------
        neo4j_driver   : Aktif Neo4j driver (opsiyonel).
        neo4j_db       : Hedef database adı.
        min_cooc_count : Neo4j'den alınacak minimum co-occurrence sayısı.
        decay_factor   : Kill chain ilerledikçe uygulanan olasılık azaltma faktörü.
        log_fn         : Loglama fonksiyonu (varsayılan: print).
        """
        self._driver        = neo4j_driver
        self._db            = neo4j_db
        self._min_count     = min_cooc_count
        self._decay         = decay_factor
        self._log           = log_fn or (lambda m: print(f"[PredEngine] {m}"))
        self._lock          = threading.Lock()
        self._loaded        = False

        # Co-occurrence matrisi: {ttp_a: {ttp_b: count}}
        # Hem forward hem reverse tutulur
        self._cooc: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))

        # TTP toplam gözlem sayısı (marginal frequency)
        self._ttp_freq: Counter = Counter()

        # Yerleşik corpus'u yükle (her zaman temel olarak kullanılır)
        self._load_builtin_corpus()
        self._log(
            f"✅ Builtin corpus yüklendi — "
            f"{len(self._cooc)} TTP, "
            f"{sum(len(v) for v in self._cooc.values())} çift"
        )

    # ── Corpus Yükleme ─────────────────────────────────────────────────────────

    def _load_builtin_corpus(self) -> None:
        """Yerleşik co-occurrence listesini _cooc matrisine yükler."""
        with self._lock:
            for src, dst, count in BUILTIN_COOC:
                self._cooc[src][dst] += count
                self._cooc[dst][src] += count   # simetrik
                self._ttp_freq[src]  += count
                self._ttp_freq[dst]  += count

    def update_from_state(self, state) -> None:
        """
        Pipeline çalışması bittikten sonra toplanan TTP'leri
        co-occurrence modeline ekler. state: PipelineState nesnesi.
        """
        try:
            all_ttps = getattr(state, "all_ttps", {})
            if not all_ttps:
                return

            # TTP ID'lerini çıkar
            ttp_ids = []
            for label in all_ttps.keys():
                tid = label.split("—")[0].strip() if "—" in label else label.strip()
                if tid.startswith("T"):
                    ttp_ids.append(tid)

            # Her TTP çifti için co-occurrence ekle
            added = 0
            for i, a in enumerate(ttp_ids):
                for b in ttp_ids[i+1:]:
                    if a != b:
                        pair = tuple(sorted([a, b]))
                        self._matrix[pair[0]][pair[1]] =                             self._matrix.get(pair[0], {}).get(pair[1], 0) + 1
                        self._matrix[pair[1]][pair[0]] =                             self._matrix.get(pair[1], {}).get(pair[0], 0) + 1
                        added += 1

            if added > 0:
                self._log(f"✅ Prediction engine güncellendi: {len(ttp_ids)} TTP, {added} çift")
        except Exception as e:
            print(f"[PredEngine] update_from_state: {e}")

    def load_from_neo4j(self, merge: bool = True) -> CooccurrenceStats:
        """
        Neo4j'den TTP co-occurrence verilerini çeker ve modele ekler.

        Hem TTP-TTP CO_OCCURS_WITH hem de aynı sayfa üzerinden hesaplanan
        ASSOCIATED_WITH_TTP çiftlerini kullanır.

        merge=True  → builtin corpus üzerine ekle (ağırlıklı birleştirme)
        merge=False → sadece Neo4j verisi kullan
        """
        if self._driver is None or not _neo4j_ok:
            self._log("⚠️  Neo4j driver yok — sadece builtin corpus aktif")
            return self._stats()

        self._log("🔄 Neo4j'den co-occurrence verisi yükleniyor…")

        try:
            with self._driver.session(database=self._db) as s:

                # 1. Doğrudan TTP-TTP CO_OCCURS_WITH ilişkileri
                ttp_ttp_rows = list(s.run("""
                    MATCH (a:TTP)-[r:CO_OCCURS_WITH]->(b:TTP)
                    WHERE r.count >= $min_count
                    RETURN a.technique_id AS src,
                           b.technique_id AS dst,
                           r.count        AS cnt
                    ORDER BY r.count DESC
                """, min_count=self._min_count))

                # 2. Aynı sayfada birlikte geçen TTP'ler
                #    (Page aracılığıyla dolaylı co-occurrence)
                page_cooc_rows = list(s.run("""
                    MATCH (p:Page)-[:USES_TTP]->(a:TTP)
                    MATCH (p)-[:USES_TTP]->(b:TTP)
                    WHERE a.technique_id < b.technique_id
                    WITH a.technique_id AS src,
                         b.technique_id AS dst,
                         count(p)       AS cnt
                    WHERE cnt >= $min_count
                    RETURN src, dst, cnt
                    ORDER BY cnt DESC
                    LIMIT 500
                """, min_count=self._min_count))

            neo4j_pairs = 0
            with self._lock:
                if not merge:
                    self._cooc.clear()
                    self._ttp_freq.clear()
                    self._load_builtin_corpus()  # temel her zaman kalır

                for row in ttp_ttp_rows:
                    src, dst, cnt = row["src"], row["dst"], row["cnt"]
                    if src and dst:
                        # Neo4j verisi daha güvenilir → 2x ağırlık
                        weight = cnt * 2
                        self._cooc[src][dst] += weight
                        self._cooc[dst][src] += weight
                        self._ttp_freq[src]  += weight
                        self._ttp_freq[dst]  += weight
                        neo4j_pairs += 1

                for row in page_cooc_rows:
                    src, dst, cnt = row["src"], row["dst"], row["cnt"]
                    if src and dst:
                        self._cooc[src][dst] += cnt
                        self._cooc[dst][src] += cnt
                        self._ttp_freq[src]  += cnt
                        self._ttp_freq[dst]  += cnt
                        neo4j_pairs += 1

            self._loaded = True
            self._log(
                f"✅ Neo4j'den {neo4j_pairs} çift yüklendi "
                f"(TTP-TTP: {len(ttp_ttp_rows)}, "
                f"Page-based: {len(page_cooc_rows)})"
            )

        except Exception as e:
            self._log(f"❌ Neo4j yükleme hatası: {e} — builtin corpus devrede")

        return self._stats()

    # ── Tahmin Motoru ──────────────────────────────────────────────────────────

    def predict_next(
        self,
        current_ttps: List[str],
        top_k: int = 5,
        exclude_current: bool = True,
        min_probability: float = 0.05,
    ) -> List[Prediction]:
        """
        Mevcut TTP setinden olası sonraki adımları tahmin eder.

        Algoritma:
          1. Her input TTP için tüm co-occurrence partnerlarına bak
          2. Puanı: Σ( count(input_ttp, candidate) / freq(input_ttp) ) × kill_chain_weight
          3. Normalizasyon: softmax benzeri olasılığa çevir
          4. Kill chain ilerlemesine göre decay uygula
          5. Top-k döndür

        Parametreler
        ------------
        current_ttps      : Halihazırda gözlemlenen TTP ID listesi.
        top_k             : Döndürülecek maksimum tahmin sayısı.
        exclude_current   : Input TTP'lerini sonuçtan çıkar.
        min_probability   : Bu değerin altındaki tahminleri filtrele.

        Döndürür
        --------
        Azalan olasılık sırasıyla Prediction listesi.
        """
        if not current_ttps:
            return []

        current_set = {t.upper().strip() for t in current_ttps}
        scores: Dict[str, float]          = defaultdict(float)
        supporters: Dict[str, List[str]]  = defaultdict(list)

        # Mevcut kill chain aşamalarını belirle
        current_phases = {
            TTP_PHASE_MAP.get(t, "unknown") for t in current_set
        }
        current_phase_orders = [
            KILL_CHAIN_ORDER.index(p)
            for p in current_phases
            if p in KILL_CHAIN_ORDER
        ]
        max_current_order = max(current_phase_orders) if current_phase_orders else 0

        with self._lock:
            for ttp in current_set:
                ttp_norm = ttp.upper()
                neighbors = self._cooc.get(ttp_norm, {})
                total_weight = sum(neighbors.values()) or 1

                for candidate, count in neighbors.items():
                    if exclude_current and candidate in current_set:
                        continue

                    # Temel skor: conditional probability
                    base_score = count / total_weight

                    # Kill chain ilerlemesi bonusu
                    cand_phase = TTP_PHASE_MAP.get(candidate, "unknown")
                    cand_order = (
                        KILL_CHAIN_ORDER.index(cand_phase)
                        if cand_phase in KILL_CHAIN_ORDER
                        else max_current_order
                    )

                    # İlerleyen aşamalar için hafif bonus, geri gidenlere decay
                    if cand_order > max_current_order:
                        phase_multiplier = 1.0 + (
                            0.1 * (cand_order - max_current_order)
                        )
                    elif cand_order == max_current_order:
                        phase_multiplier = 1.0
                    else:
                        phase_multiplier = self._decay ** (
                            max_current_order - cand_order
                        )

                    weighted = base_score * phase_multiplier
                    scores[candidate]    += weighted
                    supporters[candidate].append(ttp_norm)

        if not scores:
            return []

        # Softmax normalizasyon (overflow korumalı)
        max_score  = max(scores.values())
        exp_scores = {
            k: math.exp(min(v - max_score, 700)) for k, v in scores.items()
        }
        total_exp = sum(exp_scores.values()) or 1.0
        probabilities = {k: v / total_exp for k, v in exp_scores.items()}

        # Sonuçları oluştur
        results: List[Prediction] = []
        for candidate, prob in probabilities.items():
            if prob < min_probability:
                continue
            phase     = TTP_PHASE_MAP.get(candidate, "unknown")
            phase_ord = (
                KILL_CHAIN_ORDER.index(phase)
                if phase in KILL_CHAIN_ORDER
                else -1
            )
            raw_score = scores[candidate]
            supps     = supporters[candidate]

            explanation = self._build_explanation(
                candidate, supps, prob, phase, max_current_order, phase_ord
            )

            results.append(
                Prediction(
                    ttp=candidate,
                    probability=round(prob, 4),
                    score=round(raw_score, 4),
                    phase=phase,
                    phase_order=phase_ord,
                    supporting_ttps=list(set(supps)),
                    explanation=explanation,
                )
            )

        # Olasılığa göre sırala, top_k al
        results.sort(key=lambda p: p.probability, reverse=True)
        return results[:top_k]

    def _build_explanation(
        self,
        candidate: str,
        supporters: List[str],
        probability: float,
        phase: str,
        current_max_order: int,
        cand_order: int,
    ) -> str:
        """İnsan okunabilir açıklama metni üretir."""
        supp_str = ", ".join(set(supporters[:3]))
        if len(set(supporters)) > 3:
            supp_str += f" +{len(set(supporters)) - 3} daha"

        direction = ""
        if cand_order > current_max_order:
            direction = f" (kill chain ilerleme: +{cand_order - current_max_order} aşama)"
        elif cand_order < current_max_order:
            direction = " (mevcut aşamada yatay hareket)"

        return (
            f"{candidate} olasılık %{probability * 100:.0f} — "
            f"'{phase}' aşaması{direction}. "
            f"Destekleyen TTP'ler: {supp_str}."
        )

    # ── Early Warning ──────────────────────────────────────────────────────────

    def early_warning(
        self,
        active_ttps: Dict[str, any],
        extra_ttps: Optional[List[str]] = None,
    ) -> List[EarlyWarning]:
        """
        Aktif TTP setini kritik saldırı paternleriyle karşılaştırır.

        Parametreler
        ------------
        active_ttps : {TTP_label: keywords_set} formatında sözlük
                      (neo4j_store.py'deki state.all_ttps ile uyumlu).
        extra_ttps  : Ek TTP ID listesi (düz string, label değil).

        Döndürür
        --------
        Severity sırasıyla (CRITICAL önce) EarlyWarning listesi.
        """
        # TTP ID'lerini normalize et (label'dan ID çıkar)
        active_ids: Set[str] = set()

        for label in active_ttps.keys():
            # 'T1059 — Command and Scripting Interpreter' → 'T1059'
            label_str = str(label)
            for sep in ("—", "\u2014", "-"):
                if sep in label_str:
                    tid = label_str.split(sep)[0].strip()
                    active_ids.add(tid.upper())
                    break
            else:
                # Zaten sadece ID
                active_ids.add(label_str.strip().upper())

        if extra_ttps:
            active_ids.update(t.upper().strip() for t in extra_ttps)

        if not active_ids:
            return []

        warnings: List[EarlyWarning] = []

        for rule_ttps, severity, rule_name, message in EARLY_WARNING_RULES:
            # Kural TTP'leri aktif set içinde mi?
            normalized_rule = {t.upper() for t in rule_ttps}
            if normalized_rule.issubset(active_ids):
                warnings.append(
                    EarlyWarning(
                        severity=severity,
                        rule=rule_name,
                        message=message,
                        matched_ttps=sorted(normalized_rule),
                        all_active_ttps=sorted(active_ids),
                    )
                )

        # Sırala: CRITICAL → HIGH → MEDIUM → LOW
        warnings.sort(key=lambda w: w.severity_order)

        return warnings

    # ── Kill Chain Analizi ─────────────────────────────────────────────────────

    def kill_chain_coverage(
        self, ttps: List[str]
    ) -> Dict[str, List[str]]:
        """
        Verilen TTP listesinin kill chain fazlarına dağılımını döndürür.

        Döndürür
        --------
        {phase_name: [ttp_id, ...]} sözlüğü — sadece dolu fazlar.
        """
        coverage: Dict[str, List[str]] = defaultdict(list)
        for ttp in ttps:
            phase = TTP_PHASE_MAP.get(ttp.upper(), None)
            if phase:
                coverage[phase].append(ttp.upper())
        return dict(coverage)

    def kill_chain_progress(self, ttps: List[str]) -> float:
        """
        Kill chain tamamlanma yüzdesini döndürür (0.0 – 1.0).
        Ulaşılan maksimum aşama / toplam aşama sayısı.
        """
        coverage = self.kill_chain_coverage(ttps)
        if not coverage:
            return 0.0
        max_phase = max(
            KILL_CHAIN_ORDER.index(p)
            for p in coverage
            if p in KILL_CHAIN_ORDER
        )
        return round((max_phase + 1) / len(KILL_CHAIN_ORDER), 2)

    # ── TTP Açıklamaları ───────────────────────────────────────────────────────

    def ttp_phase(self, ttp_id: str) -> str:
        """TTP için kill chain aşamasını döndürür."""
        return TTP_PHASE_MAP.get(ttp_id.upper(), "unknown")

    def strongest_links(
        self, ttp_id: str, top_n: int = 5
    ) -> List[Tuple[str, int]]:
        """
        Verilen TTP için en güçlü co-occurrence partnerlarını döndürür.

        Döndürür
        --------
        [(partner_ttp, count), ...] azalan sayı sırasıyla.
        """
        with self._lock:
            neighbors = self._cooc.get(ttp_id.upper(), {})
        return sorted(neighbors.items(), key=lambda x: x[1], reverse=True)[:top_n]

    # ── İstatistikler ──────────────────────────────────────────────────────────

    def _stats(self) -> CooccurrenceStats:
        with self._lock:
            all_pairs = [
                (a, b, c)
                for a, nb in self._cooc.items()
                for b, c in nb.items()
                if a < b  # sadece bir yön
            ]
        all_pairs.sort(key=lambda x: x[2], reverse=True)
        return CooccurrenceStats(
            total_pairs=len(all_pairs),
            total_ttps=len(self._cooc),
            top_pairs=all_pairs[:10],
            coverage_ratio=1.0 if not self._loaded else 0.5,
        )

    def stats(self) -> CooccurrenceStats:
        """Modelin mevcut istatistiklerini döndürür."""
        return self._stats()

    def cooccurrence_matrix(
        self,
        ttp_filter: Optional[List[str]] = None,
    ) -> Dict[str, Dict[str, int]]:
        """
        Co-occurrence matrisini döndürür (dashboard heatmap için).

        ttp_filter verilirse sadece o TTP'leri içerir.
        """
        with self._lock:
            if ttp_filter:
                filt = {t.upper() for t in ttp_filter}
                return {
                    a: {b: c for b, c in nb.items() if b in filt}
                    for a, nb in self._cooc.items()
                    if a in filt
                }
            return {a: dict(nb) for a, nb in self._cooc.items()}

    # ── Serialization ──────────────────────────────────────────────────────────

    def save_model(self, path: str) -> None:
        """Co-occurrence matrisini JSON'a kaydeder."""
        data = {
            "cooc": {k: dict(v) for k, v in self._cooc.items()},
            "freq": dict(self._ttp_freq),
            "saved_at": time.time(),
            "neo4j_loaded": self._loaded,
        }
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
        self._log(f"💾 Model kaydedildi → {path}")

    def load_model(self, path: str) -> None:
        """Daha önce kaydedilmiş co-occurrence matrisini yükler."""
        if not os.path.exists(path):
            self._log(f"⚠️  Model dosyası bulunamadı: {path}")
            return
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        with self._lock:
            for k, v in data.get("cooc", {}).items():
                for kk, vv in v.items():
                    self._cooc[k][kk] += vv
            self._ttp_freq.update(data.get("freq", {}))
            self._loaded = data.get("neo4j_loaded", False)
        self._log(f"📂 Model yüklendi ← {path}")


# ── Singleton Factory ─────────────────────────────────────────────────────────

_engine_instance: Optional[PredictionEngine] = None


def get_engine(
    neo4j_driver=None,
    neo4j_db: str = "neo4j",
    log_fn=None,
    reload: bool = False,
) -> PredictionEngine:
    """
    Modül başına tek PredictionEngine örneği döner.
    ioc_agent.py'deki _pred_engine ile aynı arayüzü korur.
    """
    global _engine_instance
    if _engine_instance is None or reload:
        _engine_instance = PredictionEngine(
            neo4j_driver=neo4j_driver,
            neo4j_db=neo4j_db,
            log_fn=log_fn,
        )
    return _engine_instance


# ── CLI / Test ────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import sys

    print("=" * 60)
    print("  MinervAI Prediction Engine — Test Modu")
    print("=" * 60)

    engine = PredictionEngine()

    # Test 1: Basit tahmin
    test_ttps = ["T1566", "T1059", "T1027"]
    print(f"\n[TEST 1] Input TTPs: {test_ttps}")
    preds = engine.predict_next(test_ttps, top_k=5)
    for p in preds:
        bar = "█" * int(p.probability * 30)
        print(f"  {p.ttp:15s} {bar:30s} {p.probability:.1%}  [{p.phase}]")

    # Test 2: Ransomware kill chain sonu
    test_ttps2 = ["T1059", "T1003", "T1021", "T1071", "T1041"]
    print(f"\n[TEST 2] Input TTPs: {test_ttps2}")
    preds2 = engine.predict_next(test_ttps2, top_k=3)
    for p in preds2:
        print(f"  {p.ttp:15s}  {p.probability:.1%}  → {p.explanation}")

    # Test 3: Early warnings
    test_active = {
        "T1486 — Data Encrypted for Impact": set(),
        "T1490 — Inhibit System Recovery":   set(),
    }
    print(f"\n[TEST 3] Early warnings:")
    warnings = engine.early_warning(test_active)
    for w in warnings:
        print(f"  [{w.severity:8s}] {w.rule}: {w.message[:80]}…")

    # Test 4: Kill chain coverage
    all_test_ttps = ["T1566", "T1059", "T1027", "T1003", "T1021", "T1486", "T1490"]
    print(f"\n[TEST 4] Kill chain coverage: {all_test_ttps}")
    coverage = engine.kill_chain_coverage(all_test_ttps)
    for phase, ttps in coverage.items():
        print(f"  {phase:30s}: {', '.join(ttps)}")
    progress = engine.kill_chain_progress(all_test_ttps)
    print(f"  → Progress: {progress:.0%}")

    # Test 5: Stats
    stats = engine.stats()
    print(f"\n[TEST 5] Model stats:")
    print(f"  Total TTP pairs: {stats.total_pairs}")
    print(f"  Total TTPs:      {stats.total_ttps}")
    print(f"  Top pair:        {stats.top_pairs[0] if stats.top_pairs else 'N/A'}")

    print("\n✅ Tüm testler tamamlandı.")
