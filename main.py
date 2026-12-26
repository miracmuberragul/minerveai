#!/usr/bin/env python3
import os, sys, time
from pathlib import Path

ROOT = Path(__file__).parent.resolve()
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "agent"))
sys.path.insert(0, str(ROOT / "engines"))


def _load_env():
    env_path = ROOT / ".env"
    if not env_path.exists():
        env_path = ROOT / ".env.example"
        if not env_path.exists():
            return
    try:
        from dotenv import load_dotenv
        load_dotenv(dotenv_path=str(env_path), override=True)
        print(f"[.env] Yüklendi: {env_path}")
    except ImportError:
        # dotenv yoksa manuel oku
        with open(env_path) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, _, v = line.partition("=")
                    k = k.strip(); v = v.strip().strip('\'"\'')
                    if k and v and k not in os.environ:
                        os.environ[k] = v
        print(f"[.env] Manuel yüklendi: {env_path}")

_load_env()

# Kontrol
_gkey = os.environ.get("GOOGLE_API_KEY","")
_nuri = os.environ.get("NEO4J_URI","")
print(f"[Config] GOOGLE_API_KEY: {'✅ var' if _gkey else '❌ YOK (.env dosyasini kontrol et)'}")
print(f"[Config] NEO4J_URI:      {_nuri or '❌ YOK — default kullanılacak'}")

if __name__ == "__main__":
    print("""
╔══════════════════════════════════════════════════╗
║          MinervAI CTI Platform v2.1              ║
║   Biruni University · Miraç Müberra Gül          ║
╠══════════════════════════════════════════════════╣
║  Platform  →  http://localhost:8050              ║
╚══════════════════════════════════════════════════╝
""")
    from backend.api import run_dashboard
    run_dashboard(host="0.0.0.0", port=8050)
    try:
        while True: time.sleep(1)
    except KeyboardInterrupt:
        print("\n[MinervAI] Durduruldu.")
