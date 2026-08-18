"""
Qu1cksc0pe Heuristic Risk Scorer v2
Context-aware scoring with framework detection + combination analysis.

Key improvements over v1:
 - Framework detection: React Native, Flutter, Xamarin, Cordova apps naturally
   trigger reflection/dynamic-loading/network — we subtract those false signals.
 - Combination bonuses: Individual indicators are weak; combinations are damning.
   (e.g., Accessibility + Overlay + SMS = banking trojan pattern)
 - Permission severity tiers: Not all permissions are equally dangerous.
 - Category depth: A single match ≠ 70 matches. Volume matters.

Usage: python3 risk_score.py [path_to_report.json]
"""

import json
import os
import sys
import numpy as np
import pandas as pd
import xgboost as xgb

# ──────────────────────────────────────────────
# FRAMEWORK DETECTION
# ──────────────────────────────────────────────
# Legitimate frameworks trigger many "suspicious" categories.
# We detect them and reduce the score accordingly.

FRAMEWORK_SIGNATURES = {
    "React Native": {
        "source_files": ["com/facebook/react", "com/reactnative"],
        "native_libs": ["libreactnative.so", "libhermes.so", "libjsi.so"],
        "strings": ["react-native", "hermes"],
        # These categories are EXPECTED in React Native apps
        "expected_categories": [
            "Java Reflection", "Dynamic Class/Dex Loading", "Network/Internet",
            "File Operations", "SSL Pining/Certificate Handling",
        ],
        "score_reduction": 0.40,  # reduce 40% from base score
    },
    "Flutter": {
        "source_files": ["io/flutter"],
        "native_libs": ["libflutter.so"],
        "strings": ["flutter"],
        "expected_categories": ["Network/Internet", "File Operations"],
        "score_reduction": 0.25,
    },
    "Xamarin": {
        "source_files": ["mono/android", "xamarin"],
        "native_libs": ["libxamarin-app.so", "libmonosgen-2.0.so"],
        "strings": ["xamarin"],
        "expected_categories": [
            "Java Reflection", "Dynamic Class/Dex Loading", "File Operations",
        ],
        "score_reduction": 0.30,
    },
    "Cordova/Ionic": {
        "source_files": ["org/apache/cordova"],
        "native_libs": [],
        "strings": ["cordova"],
        "expected_categories": ["Network/Internet", "File Operations"],
        "score_reduction": 0.20,
    },
}


def _detect_frameworks(report):
    """Returns list of detected framework names."""
    detected = []
    findings = report.get("source_findings", [])
    file_names = [f.get("file_name", "").lower().replace("\\", "/") for f in findings]
    file_names_joined = " ".join(file_names)

    # Check native libs
    native_libs_raw = report.get("native_libraries", {})
    all_libs = []
    if isinstance(native_libs_raw, dict):
        for arch, libs in native_libs_raw.items():
            if isinstance(libs, list):
                for lib in libs:
                    if isinstance(lib, dict):
                        all_libs.append(lib.get("name", "").lower())
                    elif isinstance(lib, str):
                        all_libs.append(lib.lower())
    all_libs_joined = " ".join(all_libs)

    for fw_name, fw in FRAMEWORK_SIGNATURES.items():
        score = 0
        # Source file matches
        for pattern in fw["source_files"]:
            if pattern.lower() in file_names_joined:
                score += 2
        # Native lib matches
        for lib in fw["native_libs"]:
            if lib.lower() in all_libs_joined:
                score += 3
        if score >= 2:  # At least one strong signal
            detected.append(fw_name)
    return detected


# ──────────────────────────────────────────────
# HELPER FUNCTIONS
# ──────────────────────────────────────────────

def _has_category(report, category_name):
    cats = report.get("source_summary", {}).get("category_counts", {})
    return category_name in cats and cats[category_name] > 0


def _category_count(report, category_name):
    cats = report.get("source_summary", {}).get("category_counts", {})
    return cats.get(category_name, 0)


def _has_permission(report, perm_name):
    for p in report.get("permissions", []):
        key = list(p.keys())[0] if isinstance(p, dict) else str(p)
        if perm_name in key:
            return True
    return False


def _count_permissions(report):
    return len(report.get("permissions", []))


# ──────────────────────────────────────────────
# SCORING RULES (Individual Indicators)
# ──────────────────────────────────────────────
# Each rule has a base weight.
# Rules in "framework_sensitive" categories get reduced
# when a legitimate framework is detected.

SCORING_RULES = [
    # ──── CRITICAL (only malware does this) ────
    {
        "name": "Accessibility Service Abuse",
        "weight": 20,
        "desc": "BIND_ACCESSIBILITY_SERVICE — heavily abused by banking trojans to read screen content.",
        "check": lambda r: _has_permission(r, "BIND_ACCESSIBILITY_SERVICE"),
        "framework_sensitive": False,
    },
    {
        "name": "System Alert Window (Overlay)",
        "weight": 15,
        "desc": "SYSTEM_ALERT_WINDOW — overlay phishing to capture credentials over legitimate apps.",
        "check": lambda r: _has_permission(r, "SYSTEM_ALERT_WINDOW"),
        "framework_sensitive": False,
    },
    {
        "name": "SMS Send/Receive",
        "weight": 15,
        "desc": "App can send/receive SMS — used for premium fraud, 2FA interception, or C2 communication.",
        "check": lambda r: any(_has_permission(r, p) for p in [
            "SEND_SMS", "RECEIVE_SMS", "READ_SMS", "WRITE_SMS"
        ]),
        "framework_sensitive": False,
    },
    {
        "name": "Information Gathering / Stealing",
        "weight": 12,
        "desc": "Code patterns for gathering device/user information — indicator of data theft.",
        "check": lambda r: _has_category(r, "Information Gathering/Stealing"),
        "framework_sensitive": False,  # Even React Native apps shouldn't do heavy data collection
    },

    # ──── HIGH (suspicious, but some legit apps do it) ────
    {
        "name": "Dynamic Code / DEX Loading",
        "weight": 12,
        "desc": "Dynamically loads DEX files at runtime — common payload-hiding technique.",
        "check": lambda r: _has_category(r, "Dynamic Class/Dex Loading"),
        "framework_sensitive": True,  # React Native, Xamarin do this legitimately
    },
    {
        "name": "Java Reflection (Heavy Use)",
        "weight": 8,
        "desc": "Heavy use of Reflection to invoke hidden methods and evade detection.",
        "check": lambda r: _category_count(r, "Java Reflection") > 10,
        "framework_sensitive": True,  # Frameworks use a lot of reflection
    },
    {
        "name": "Anti-VM / Anti-Debug",
        "weight": 10,
        "desc": "Emulator/debugger detection — strong indicator of sandbox evasion.",
        "check": lambda r: _has_category(r, "Anti-VM/Anti-Debug"),
        "framework_sensitive": True,  # RN device-info module has emulator checks
    },

    # ──── MEDIUM ────
    {
        "name": "Cryptography",
        "weight": 6,
        "desc": "Crypto APIs detected — could be legit security or encrypting C2/stolen data.",
        "check": lambda r: _has_category(r, "Cryptography"),
        "framework_sensitive": True,
    },
    {
        "name": "Network + Heavy File I/O",
        "weight": 5,
        "desc": "Active networking combined with extensive file operations — possible exfiltration.",
        "check": lambda r: (
            _has_category(r, "Network/Internet") and
            _category_count(r, "File Operations") > 20
        ),
        "framework_sensitive": True,
    },
    {
        "name": "Persistence / Boot Survival",
        "weight": 8,
        "desc": "Boot receivers or background services — ensures survival across restarts.",
        "check": lambda r: _has_category(r, "Persistence/Managing"),
        "framework_sensitive": True,
    },
    {
        "name": "SSL Pinning / Cert Handling",
        "weight": 4,
        "desc": "Custom SSL/certificate handling — may bypass network inspection.",
        "check": lambda r: _has_category(r, "SSL Pining/Certificate Handling"),
        "framework_sensitive": True,
    },
    {
        "name": "Excessive Permissions",
        "weight": 5,
        "desc": "App requests an unusually large number of permissions — typical of over-privileged malware.",
        "check": lambda r: _count_permissions(r) > 15,
        "framework_sensitive": False,
    },
    {
        "name": "Multiple DEX Files",
        "weight": 5,
        "desc": "Multiple classes.dex — may hide malicious code in secondary DEX.",
        "check": lambda r: len(
            r.get("resource_scan", {}).get("interesting_files", {}).get(".dex", [])
        ) > 1,
        "framework_sensitive": False,
    },
    {
        "name": "Camera + Microphone",
        "weight": 6,
        "desc": "App accesses both camera and microphone — surveillance capability.",
        "check": lambda r: (
            _has_category(r, "Camera") and
            _has_category(r, "Microphone Interaction")
        ),
        "framework_sensitive": False,
    },
]

# ──────────────────────────────────────────────
# COMBINATION BONUSES
# ──────────────────────────────────────────────
# Certain combinations of indicators, when found together,
# are far more damning than any single one.

COMBO_RULES = [
    {
        "name": "Banking Trojan Pattern",
        "bonus": 25,
        "desc": "Accessibility + Overlay + Network — classic banking trojan combination.",
        "check": lambda r: (
            _has_permission(r, "BIND_ACCESSIBILITY_SERVICE") and
            _has_permission(r, "SYSTEM_ALERT_WINDOW") and
            _has_category(r, "Network/Internet")
        ),
    },
    {
        "name": "Spyware Pattern",
        "bonus": 20,
        "desc": "Info Gathering + SMS + Network — spyware exfiltrating data via SMS or network.",
        "check": lambda r: (
            _has_category(r, "Information Gathering/Stealing") and
            any(_has_permission(r, p) for p in ["SEND_SMS", "READ_SMS"]) and
            _has_category(r, "Network/Internet")
        ),
    },
    {
        "name": "Payload Dropper Pattern",
        "bonus": 15,
        "desc": "Dynamic DEX + Anti-VM + Crypto — app hides and drops encrypted payloads.",
        "check": lambda r: (
            _has_category(r, "Dynamic Class/Dex Loading") and
            _has_category(r, "Anti-VM/Anti-Debug") and
            _has_category(r, "Cryptography")
        ),
        "framework_sensitive": True,
    },
    {
        "name": "Data Exfiltration Pattern",
        "bonus": 12,
        "desc": "Info Gathering + File Operations + Network — harvesting and exfiltrating user data.",
        "check": lambda r: (
            _has_category(r, "Information Gathering/Stealing") and
            _category_count(r, "File Operations") > 30 and
            _has_category(r, "Network/Internet")
        ),
        "framework_sensitive": True,
    },
]


# ──────────────────────────────────────────────
# CORE SCORING ENGINE
# ──────────────────────────────────────────────

import subprocess

def call_ollama(prompt, model="llama3.1:latest"):
    """Call Ollama and return the response text."""
    try:
        result = subprocess.run(
            ["ollama", "run", model],
            input=prompt,
            capture_output=True,
            text=True,
            encoding='utf-8',
            errors='ignore',
            timeout=180
        )
        return result.stdout.strip()
    except Exception as e:
        return f"[Ollama Error] {e}"


def calculate_risk_score(report):
    """
    Returns (score_percent, triggered_rules, triggered_combos, frameworks, details).
    """
    frameworks = _detect_frameworks(report)

    # Determine framework reduction factor
    max_reduction = 0.0
    for fw_name in frameworks:
        sig = FRAMEWORK_SIGNATURES.get(fw_name, {})
        max_reduction = max(max_reduction, sig.get("score_reduction", 0.0))

    # ── Individual rules ──
    triggered = []
    raw_score = 0
    max_weight = sum(r["weight"] for r in SCORING_RULES)

    for rule in SCORING_RULES:
        try:
            if rule["check"](report):
                effective_weight = rule["weight"]
                if rule.get("framework_sensitive") and frameworks:
                    effective_weight = int(effective_weight * (1.0 - max_reduction))
                triggered.append({**rule, "effective_weight": effective_weight})
                raw_score += effective_weight
        except Exception:
            pass

    # ── Combination bonuses ──
    triggered_combos = []
    combo_score = 0
    for combo in COMBO_RULES:
        try:
            if combo["check"](report):
                effective_bonus = combo["bonus"]
                if combo.get("framework_sensitive") and frameworks:
                    effective_bonus = int(effective_bonus * (1.0 - max_reduction))
                triggered_combos.append({**combo, "effective_bonus": effective_bonus})
                combo_score += effective_bonus
        except Exception:
            pass

    # ── Final score ──
    total = raw_score + combo_score
    # Normalize: base rules can give ~131 max + combos ~72 max ≈ 200
    # Scale to 0-100
    score = min(100, int((total / (max_weight + 30)) * 100))

    details = {
        "raw_individual_score": raw_score,
        "combo_bonus_score": combo_score,
        "total_raw": total,
        "framework_reduction": f"{max_reduction*100:.0f}%" if frameworks else "0%",
        "detected_frameworks": frameworks,
    }

    return score, triggered, triggered_combos, frameworks, details


def risk_label(score):
    if score >= 80:
        return "🔴 CRITICAL — Almost certainly malware"
    elif score >= 55:
        return "🟠 HIGH RISK — Strongly suspicious, likely malicious"
    elif score >= 30:
        return "🟡 MEDIUM — Suspicious behaviors detected, investigate"
    elif score >= 15:
        return "🔵 LOW — Minor concerns, probably legitimate"
    else:
        return "🟢 CLEAN — No significant risk indicators"


# ──────────────────────────────────────────────
# MAIN
# ──────────────────────────────────────────────

def main():
    report_path = sys.argv[1] if len(sys.argv) > 1 else \
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "sc0pe_android_report.json")

    if not os.path.exists(report_path):
        print(f"[ERROR] Report not found: {report_path}")
        print("  Run: python3 qu1cksc0pe.py --file <apk> --analyze --report")
        sys.exit(1)

    with open(report_path, "r", encoding="utf-8") as f:
        report = json.load(f)

    score, triggered, combos, frameworks, details = calculate_risk_score(report)
    label = risk_label(score)

    # ── Print Results ──
    print("\n" + "=" * 60)
    print(f"  HEURISTIC RISK SCORE: {score}/100")
    print(f"  VERDICT: {label}")
    print("=" * 60)

    if frameworks:
        print(f"\n  📦 Detected Framework(s): {', '.join(frameworks)}")
        print(f"     Score adjusted by -{details['framework_reduction']} for framework-expected behaviors")

    if triggered:
        print(f"\n[*] {len(triggered)} risk indicators triggered:\n")
        for rule in triggered:
            ew = rule['effective_weight']
            orig = rule['weight']
            adjusted = f" (was {orig}pts, adjusted for framework)" if ew != orig else ""
            print(f"  [{ew:>2}pts] {rule['name']}{adjusted}")
            print(f"         {rule['desc']}\n")

    if combos:
        print(f"[!] {len(combos)} DANGEROUS COMBINATIONS detected:\n")
        for combo in combos:
            eb = combo['effective_bonus']
            print(f"  [+{eb:>2}pts] ⚠️  {combo['name']}")
            print(f"          {combo['desc']}\n")

    if not triggered and not combos:
        print("\n[*] No risk indicators triggered. App appears clean.\n")

    # ── Save ──
    out = {
        "package_name": report.get("package_name"),
        "app_name": report.get("app_name"),
        "heuristic_score": score,
        "risk_label": label,
        "detected_frameworks": frameworks,
        "scoring_details": details,
        "triggered_rules": [
            {"name": r["name"], "weight": r["effective_weight"], "desc": r["desc"]}
            for r in triggered
        ],
        "triggered_combinations": [
            {"name": c["name"], "bonus": c["effective_bonus"], "desc": c["desc"]}
            for c in combos
        ],
    }
    out_path = os.path.join(os.path.dirname(os.path.abspath(report_path)), "sc0pe_risk_report.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=4, ensure_ascii=False)

    print(f"[*] Risk report saved to: sc0pe_risk_report.json\n")

    # ──────────────────────────────────────────────
    # XGBOOST ML PREDICTION — DREBIN (ANDROGUARD)
    # Input: report["drebin_raw_features"] populated
    # by apkAnalyzer.py via AnalyzeAPK() DEX walk.
    # ──────────────────────────────────────────────
    try:
        model_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "Models")
        xgb_model_path = os.path.join(model_dir, "xgb_risk_model.json")
        features_path  = os.path.join(model_dir, "drebin_feature_names.json")

        if not os.path.exists(xgb_model_path) or not os.path.exists(features_path):
            print("[!] ML model files not found — skipping ML prediction.")
        elif "drebin_raw_features" not in report or not report["drebin_raw_features"]:
            print("[!] drebin_raw_features missing from report.")
            print("    Re-run: qu1cksc0pe.py --file <apk> --analyze --report")
        else:
            raw = report["drebin_raw_features"]

            with open(features_path, "r") as f:
                feature_names = json.load(f)["feature_names"]

            # ── Build lookup sets from Androguard's raw output ────────────
            # Permissions: exact full string + short name (e.g. SEND_SMS)
            perm_set = set()
            for p in raw.get("permissions", []):
                perm_set.add(p)
                perm_set.add(p.split(".")[-1].upper())

            # APIs: full class->method strings from DEX
            api_set = set(raw.get("apis", []))

            # Intent actions
            intent_set = set()
            for i in raw.get("intents", []):
                intent_set.add(i)
                intent_set.add(i.split(".")[-1])

            # System paths and DEX strings
            string_set = set(raw.get("strings", []))

            # ── Map each of the 215 Drebin features to Androguard output ────
            vector = np.zeros(len(feature_names))
            matched_features = []

            for i, feature in enumerate(feature_names):
                hit = False

                # ── 1. Intent actions ──────────────────────────────────────
                if feature.startswith("android.intent.action.") or feature.startswith("intent.action."):
                    short = feature.split(".")[-1]
                    if feature in intent_set or short in intent_set:
                        hit = True
                    if not hit:
                        hit = any(feature in s for s in string_set)

                # ── 2. System paths ────────────────────────────────────────
                elif feature.startswith("/"):
                    hit = any(feature in s for s in string_set)

                # ── 3. Plain permissions (ALL_CAPS, no dots) ──────────────
                elif feature.replace("_", "").isupper() and "." not in feature:
                    hit = feature in perm_set

                # ── 4. L-prefixed Dalvik descriptor ───────────────────────
                # e.g. "Ljava.lang.Class.getMethod" or "Ljavax.crypto.Cipher"
                elif feature.startswith("L") and "." in feature:
                    stripped = feature[1:]               # "java.lang.Class.getMethod"
                    parts = stripped.split(".")
                    last = parts[-1]
                    if last and last[0].islower():
                        # Has a method part: Ljava.lang.Class.getMethod
                        method    = last
                        dalvik_cls = "L" + "/".join(parts[:-1])   # "Ljava/lang/Class"
                        hit = any(dalvik_cls in a and method in a for a in api_set)
                        if not hit:
                            hit = any(dalvik_cls in a for a in api_set)
                    else:
                        # Class-only: Ljavax.crypto.Cipher, Ljavax.crypto.spec.SecretKeySpec
                        dalvik_cls = "L" + "/".join(parts)         # "Ljavax/crypto/Cipher"
                        hit = any(dalvik_cls in a for a in api_set)

                # ── 5. Java dotted names (no L prefix) ────────────────────
                # e.g. "Runtime.exec", "TelephonyManager.getDeviceId",
                #      "android.os.Binder", "android.telephony.SmsManager"
                elif "." in feature:
                    parts = feature.split(".")
                    last = parts[-1]
                    if last and last[0].islower():
                        # class.method format: Runtime.exec, TelephonyManager.getDeviceId
                        cls_part = ".".join(parts[:-1])
                        # Direct substring match (works for short class names)
                        hit = any(cls_part in a and last in a for a in api_set)
                        if not hit:
                            # Try Dalvik form: Ljava/lang/Runtime;->exec
                            dalvik_cls = "L" + cls_part.replace(".", "/")
                            hit = any(dalvik_cls in a and last in a for a in api_set)
                    else:
                        # Fully qualified class: android.os.Binder, android.content.pm.Signature
                        dalvik_cls = "L" + feature.replace(".", "/")
                        hit = any(dalvik_cls in a for a in api_set)

                # ── 6. Simple names: DexClassLoader, ClassLoader, chmod ────
                else:
                    hit = any(feature in a for a in api_set)
                    if not hit:
                        # Fallback: check DEX string pool (for chmod, mount, remount etc.)
                        hit = any(feature in s for s in string_set)

                if hit:
                    vector[i] = 1
                    matched_features.append(feature)

            # ── Run XGBoost ───────────────────────────────────────────────
            bst = xgb.Booster()
            bst.load_model(xgb_model_path)
            df      = pd.DataFrame(vector.reshape(1, -1), columns=feature_names)
            ml_prob = float(bst.predict(xgb.DMatrix(df))[0])

            ml_verdict = "🔴 MALWARE" if ml_prob >= 0.5 else "🟢 BENIGN"
            bar = "█" * int(ml_prob * 30) + "░" * (30 - int(ml_prob * 30))

            print(f"\n╭──────────────────────── ML Inference (Drebin/Androguard) ─────────────────────────╮")
            print(f"│  Matched {len(matched_features):>3} / 215 Drebin features                                             │")
            print(f"│  [{bar}] {ml_prob*100:5.1f}%                            │")
            print(f"│  Verdict : {ml_verdict:<71} │")
            print(f"╰───────────────────────────────────────────────────────────────────────────────────╯\n")

            if matched_features:
                print("  [Matched Drebin features]:")
                for mf in sorted(matched_features):
                    print(f"    + {mf}")
                print()

    except Exception as e:
        print(f"[!] ML Prediction failed: {e}")


if __name__ == "__main__":
    main()
