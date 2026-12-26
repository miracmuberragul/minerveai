#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ttp_tool.py — MinervAI TTP Mapper stub
Bu dosya ioc_agent.py tarafından import edilir.
Gerçek TTP tool implementasyonu buraya taşınabilir.
"""
from __future__ import annotations
import re
from typing import Dict, List

TECHNIQUE_DB: Dict[str, Dict] = {
    "T1566": {"name":"Phishing","phases":["initial-access"]},
    "T1566.001": {"name":"Spearphishing Attachment","phases":["initial-access"]},
    "T1059": {"name":"Command and Scripting Interpreter","phases":["execution"]},
    "T1059.001": {"name":"PowerShell","phases":["execution"]},
    "T1059.003": {"name":"Windows Command Shell","phases":["execution"]},
    "T1486": {"name":"Data Encrypted for Impact","phases":["impact"]},
    "T1490": {"name":"Inhibit System Recovery","phases":["impact"]},
    "T1489": {"name":"Service Stop","phases":["impact"]},
    "T1485": {"name":"Data Destruction","phases":["impact"]},
    "T1027": {"name":"Obfuscated Files or Information","phases":["defense-evasion"]},
    "T1055": {"name":"Process Injection","phases":["defense-evasion","privilege-escalation"]},
    "T1562": {"name":"Impair Defenses","phases":["defense-evasion"]},
    "T1003": {"name":"OS Credential Dumping","phases":["credential-access"]},
    "T1003.001": {"name":"LSASS Memory","phases":["credential-access"]},
    "T1021": {"name":"Remote Services","phases":["lateral-movement"]},
    "T1021.001": {"name":"Remote Desktop Protocol","phases":["lateral-movement"]},
    "T1041": {"name":"Exfiltration Over C2 Channel","phases":["exfiltration"]},
    "T1071": {"name":"Application Layer Protocol","phases":["command-and-control"]},
    "T1071.001": {"name":"Web Protocols","phases":["command-and-control"]},
    "T1190": {"name":"Exploit Public-Facing Application","phases":["initial-access"]},
    "T1133": {"name":"External Remote Services","phases":["initial-access","persistence"]},
    "T1078": {"name":"Valid Accounts","phases":["initial-access","persistence"]},
    "T1082": {"name":"System Information Discovery","phases":["discovery"]},
    "T1083": {"name":"File and Directory Discovery","phases":["discovery"]},
    "T1135": {"name":"Network Share Discovery","phases":["discovery"]},
    "T1047": {"name":"Windows Management Instrumentation","phases":["execution"]},
    "T1140": {"name":"Deobfuscate/Decode Files","phases":["defense-evasion"]},
}

# Kill chain fazları sıra numarası (sıralama için)
KILL_CHAIN_ORDER: Dict[str, int] = {
    "reconnaissance":       0,
    "resource-development": 1,
    "initial-access":       2,
    "execution":            3,
    "persistence":          4,
    "privilege-escalation": 5,
    "defense-evasion":      6,
    "credential-access":    7,
    "discovery":            8,
    "lateral-movement":     9,
    "collection":           10,
    "command-and-control":  11,
    "exfiltration":         12,
    "impact":               13,
}

KEYWORD_MAP: Dict[str, str] = {
    "phishing": "T1566", "spearphish": "T1566.001",
    "powershell": "T1059.001", "cmd.exe": "T1059.003", "wscript": "T1059",
    "encrypt": "T1486", "ransom": "T1486", ".encrypted": "T1486",
    "vssadmin": "T1490", "shadow": "T1490", "bcdedit": "T1490",
    "mimikatz": "T1003.001", "lsass": "T1003.001", "credential": "T1003",
    "rdp": "T1021.001", "lateral": "T1021", "psexec": "T1021",
    "c2": "T1071", "cobalt": "T1071", "beacon": "T1071",
    "exfil": "T1041", "data theft": "T1041",
    "obfuscat": "T1027", "base64": "T1027",
    "inject": "T1055", "hollowing": "T1055",
    "exploit": "T1190", "cve-": "T1190",
    "wmi": "T1047",
}

class TTPMapper:
    def __init__(self):
        self.techniques = TECHNIQUE_DB

    def map_campaign(self, iocs: dict, context: str = "",
                     is_ransomware: bool = False) -> dict:
        """
        IoC seti + context metninden campaign-level TTP tespiti.
        Döndürür: {"ttps": [{"technique_id","name","score","phases"}]}
        """
        # Tüm IoC değerlerini ve context'i birleştir
        combined = context + " "
        for ioc_list in iocs.values():
            if isinstance(ioc_list, (list, set)):
                combined += " ".join(str(x) for x in ioc_list) + " "
            else:
                combined += str(ioc_list) + " "

        found = self.map_text(combined)
        ttps = []
        for label, evidence in found.items():
            # "T1059 — Command..." formatını parse et
            parts = label.split("—") if "—" in label else label.split(" ", 1)
            tid  = parts[0].strip()
            name = parts[1].strip() if len(parts) > 1 else ""
            if tid in TECHNIQUE_DB:
                phases = TECHNIQUE_DB[tid].get("phases", [])
            else:
                phases = []
            # Ransomware context'i varsa impact TTP'lerine bonus
            score = 0.7
            if is_ransomware and any(
                p in ["impact","defense-evasion"] for p in phases
            ):
                score = 0.9
            ttps.append({
                "technique_id": tid,
                "name":         name or TECHNIQUE_DB.get(tid, {}).get("name",""),
                "score":        score,
                "phases":       phases,
                "evidence":     list(evidence)[:3],
            })
        return {"ttps": ttps}

    def map_text(self, text: str) -> Dict[str, set]:
        text_lower = text.lower()
        found: Dict[str, set] = {}
        # Direct TTP ID pattern
        for m in re.finditer(r'\b(T\d{4}(?:\.\d{3})?)\b', text, re.IGNORECASE):
            tid = m.group(1).upper()
            if tid in TECHNIQUE_DB:
                label = f"{tid} — {TECHNIQUE_DB[tid]['name']}"
                if label not in found:
                    found[label] = set()
                found[label].add(m.group(1))
        # Keyword matching
        for kw, tid in KEYWORD_MAP.items():
            if kw in text_lower and tid in TECHNIQUE_DB:
                label = f"{tid} — {TECHNIQUE_DB[tid]['name']}"
                if label not in found:
                    found[label] = set()
                found[label].add(kw)
        return found

def get_ttp_tool(mapper: TTPMapper = None):
    """LangChain Tool uyumlu TTP extraction fonksiyonu döner."""
    if mapper is None:
        mapper = TTPMapper()
    try:
        from langchain.tools import Tool
    except ImportError:
        from langchain_core.tools import Tool

    def _run(text: str) -> str:
        ttps = mapper.map_text(text)
        if not ttps:
            return "No TTPs detected."
        lines = []
        for label, kws in list(ttps.items())[:15]:
            lines.append(f"{label} (evidence: {', '.join(list(kws)[:3])})")
        return "\n".join(lines)

    return Tool(
        name="extract_ttps",
        func=_run,
        description="Extract MITRE ATT&CK TTPs from threat intelligence text.",
    )
