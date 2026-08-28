"""
drebin_scorer.py  —  CogniDroid DREBIN-215 model scorer.

Reads a sc0pe_android_report.json (CogniDroid format) and produces
a malware probability score using the DREBIN-215 XGBoost model.

Adapts CogniDroid's report schema → DREBIN 215-feature binary vector.
"""

import json
import logging
import os
import sys
from pathlib import Path

import numpy as np
import xgboost as xgb

logger = logging.getLogger(__name__)

# ── Paths ─────────────────────────────────────────────────────────────────────
_BASE_DIR = Path(__file__).parent
_MODEL_PATH    = _BASE_DIR / "Models" / "xgb_risk_model.json"
_FEATURES_PATH = _BASE_DIR / "Models" / "drebin_feature_names.json"

# ── Load model + feature names once ──────────────────────────────────────────
_booster: xgb.Booster | None = None
_feature_names: list[str] = []


def _load():
    global _booster, _feature_names
    if _booster is not None:
        return

    if not _MODEL_PATH.exists():
        raise FileNotFoundError(f"DREBIN model not found: {_MODEL_PATH}")
    if not _FEATURES_PATH.exists():
        raise FileNotFoundError(f"DREBIN feature names not found: {_FEATURES_PATH}")

    _booster = xgb.Booster()
    _booster.load_model(str(_MODEL_PATH))

    with open(_FEATURES_PATH) as f:
        meta = json.load(f)
    _feature_names = meta["feature_names"]
    logger.info("DREBIN model loaded — %d features, best_iter=%s",
                len(_feature_names), meta.get("best_iteration"))


# ── Convert CogniDroid report → signal sets ──────────────────────────────────

def _build_signals(report: dict) -> dict:
    """
    Extract all detectable signals from CogniDroid's sc0pe_android_report.json
    and normalise into lookup sets for fast DREBIN feature matching.
    """

    # ── 1. Permissions ────────────────────────────────────────────────────────
    # CogniDroid format: [{"android.permission.SEND_SMS": "Dangerous"}, ...]
    perm_short: set[str] = set()   # SHORT: SEND_SMS
    perm_full:  set[str] = set()   # FULL : android.permission.send_sms

    for entry in report.get("permissions", []):
        if isinstance(entry, dict):
            for full_name in entry.keys():
                short = full_name.split(".")[-1].upper()
                perm_short.add(short)
                perm_full.add(full_name.lower())
        elif isinstance(entry, str):
            short = entry.split(".")[-1].upper()
            perm_short.add(short)
            perm_full.add(entry.lower())

    # ── 2. API methods / classes ───────────────────────────────────────────
    # Prefer the full DEX-extracted signal set (drebin_api_signals) added by
    # apkAnalyzer.py. Fall back to source_findings patterns for old reports.
    api_strings: set[str] = set()

    drebin_signals = report.get("drebin_api_signals", {})
    if drebin_signals:
        # Full class list: android.telephony.SmsManager, android.os.Binder ...
        for cls in drebin_signals.get("classes", []):
            api_strings.add(cls)
            # Also add short name: android.os.Binder → Binder
            api_strings.add(cls.split(".")[-1])
            # Add Lpath/style for Ljava.lang.Class features
            lpath = "L" + cls.replace(".", "/")
            api_strings.add(lpath)
        # Method names: transact, bindService, getDeviceId ...
        for meth in drebin_signals.get("methods", []):
            api_strings.add(meth)
    else:
        # Legacy: only source_findings patterns
        for finding in report.get("source_findings", []):
            if isinstance(finding, dict):
                for pat in finding.get("patterns", []):
                    api_strings.add(str(pat))

    # ── 3. Intent actions ─────────────────────────────────────────────────────
    # CogniDroid stores receiver/service names — check for intent action strings
    intents: set[str] = set()

    for key in ("receivers", "services", "activities"):
        for item in report.get(key, []):
            s = str(item).lower()
            intents.add(s)
            # Extract short action name if it's an intent
            if "intent.action" in s:
                intents.add(s.split(".")[-1])

    # ── 4. Shell / path strings ───────────────────────────────────────────────
    shell: set[str] = set()

    # Pull from source_findings patterns that look like paths or shell commands
    shell_keywords = {"/system/bin", "/system/app", "chmod", "chown",
                      "mount", "remount", "createSubprocess", "su "}
    for finding in report.get("source_findings", []):
        for pat in finding.get("patterns", []):
            p = str(pat).lower()
            for kw in shell_keywords:
                if kw in p:
                    shell.add(kw)
                    shell.add(p)

    return {
        "perm_short": perm_short,
        "perm_full":  perm_full,
        "api_strings": api_strings,
        "intents":    intents,
        "shell":      shell,
    }


# ── Feature hit logic (identical to proven extractor) ─────────────────────────

def _feature_hit(fname: str, signals: dict) -> bool:
    ps   = signals["perm_short"]
    pa   = signals["perm_full"]
    apis = signals["api_strings"]
    ints = signals["intents"]
    sh   = signals["shell"]

    # Intent actions
    if "intent.action" in fname.lower():
        return fname.lower() in ints or any(fname.lower() in s for s in ints)

    # Shell paths / commands
    if fname.startswith("/") or fname in {
        "chmod", "chown", "mount", "remount", "createSubprocess", "ProcessBuilder"
    }:
        return fname.lower() in sh or any(fname.lower() in s for s in sh) or fname in apis

    # Short ALL-CAPS permission names (SEND_SMS, CAMERA …)
    if fname == fname.upper() and fname.replace("_", "").isalpha():
        return fname in ps

    # Full android.permission.* style
    if ".permission." in fname:
        short = fname.split(".")[-1].upper()
        return short in ps or fname.lower() in pa

    # API / class name matching
    fname_lower = (fname.lower()
                   .replace("ljava", "java")
                   .replace("landroid", "android"))

    for api in apis:
        api_lower = api.lower()
        if (fname_lower == api_lower
                or fname_lower in api_lower
                or api_lower in fname_lower
                or fname.split(".")[-1].lower() in api_lower):
            return True

    # Overlap with permission short names
    if fname.upper() in ps:
        return True

    return False


# ── Main scoring function ──────────────────────────────────────────────────────

def score_report(report: dict) -> dict:
    """
    Given a CogniDroid sc0pe_android_report dict, return:
        {
            "drebin_probability": float,   # 0.0 – 1.0
            "drebin_score": int,           # 0 – 100
            "features_active": int,        # how many of 215 fired
            "features_total": int,         # 215
            "model": "DREBIN-215-XGBoost"
        }
    """
    _load()

    signals = _build_signals(report)
    vector  = np.zeros(len(_feature_names), dtype=np.float32)

    for i, fname in enumerate(_feature_names):
        try:
            vector[i] = 1.0 if _feature_hit(fname, signals) else 0.0
        except Exception:
            vector[i] = 0.0

    active = int(vector.sum())

    import pandas as pd
    df      = pd.DataFrame(vector.reshape(1, -1), columns=_feature_names)
    dmatrix = xgb.DMatrix(df)
    prob    = float(_booster.predict(dmatrix)[0])

    logger.info("DREBIN score: %.4f  (%d/%d features active)",
                prob, active, len(_feature_names))

    return {
        "drebin_probability": round(prob, 4),
        "drebin_score":       min(100, int(prob * 100)),
        "features_active":    active,
        "features_total":     len(_feature_names),
        "model":              "DREBIN-215-XGBoost",
    }


# ── CLI usage: python drebin_scorer.py <report.json> ──────────────────────────

if __name__ == "__main__":
    import sys
    logging.basicConfig(level=logging.INFO,
                        format="%(levelname)s  %(message)s")

    report_path = sys.argv[1] if len(sys.argv) > 1 else "sc0pe_android_report.json"
    if not os.path.exists(report_path):
        print(f"[ERROR] Report not found: {report_path}")
        sys.exit(1)

    with open(report_path) as f:
        rpt = json.load(f)

    result = score_report(rpt)
    print("\n" + "=" * 55)
    print(f"  DREBIN-215 XGBoost Malware Probability : {result['drebin_probability']*100:.2f}%")
    print(f"  Score (0-100)                          : {result['drebin_score']}")
    print(f"  Features Active                        : {result['features_active']} / {result['features_total']}")
    print("=" * 55 + "\n")
