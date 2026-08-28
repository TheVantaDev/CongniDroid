"""
CogniDroid Threat Scoring Engine v3
Multi-signal scoring: static heuristics + DREBIN-215 ML + VirusTotal intelligence.

Architecture (with DREBIN model):
  final_score = heuristic x 0.40  +  drebin_ml x 0.30  +  vt x 0.20  +  combo x 0.10

Architecture (fallback, no DREBIN model):
  final_score = heuristic x 0.50  +  vt x 0.40  +  combo x 0.10

Usage: python3 risk_score.py [path_to_report.json]
"""

import json
import os
import sys

# DREBIN-215 XGBoost model — optional, graceful fallback if unavailable
try:
    import drebin_scorer as _drebin
    _DREBIN_AVAILABLE = True
except Exception:
    _DREBIN_AVAILABLE = False


# ──────────────────────────────────────────────
# FRAMEWORK DETECTION
# ──────────────────────────────────────────────

FRAMEWORK_SIGNATURES = {
    "React Native": {
        "source_files": ["com/facebook/react", "com/reactnative"],
        "native_libs": ["libreactnative.so", "libhermes.so", "libjsi.so"],
        "score_reduction": 0.40,
    },
    "Flutter": {
        "source_files": ["io/flutter"],
        "native_libs": ["libflutter.so"],
        "score_reduction": 0.25,
    },
    "Xamarin": {
        "source_files": ["mono/android", "xamarin"],
        "native_libs": ["libxamarin-app.so", "libmonosgen-2.0.so"],
        "score_reduction": 0.30,
    },
    "Cordova/Ionic": {
        "source_files": ["org/apache/cordova"],
        "native_libs": [],
        "score_reduction": 0.20,
    },
}


def _detect_frameworks(report):
    detected = []
    findings = report.get("source_findings", [])
    file_names = " ".join(
        f.get("file_name", "").lower().replace("\\", "/") for f in findings
    )
    native_libs_raw = report.get("native_libraries", {})
    all_libs = ""
    if isinstance(native_libs_raw, dict):
        for _arch, libs in native_libs_raw.items():
            if isinstance(libs, list):
                for lib in libs:
                    if isinstance(lib, dict):
                        all_libs += " " + lib.get("name", "").lower()
                    elif isinstance(lib, str):
                        all_libs += " " + lib.lower()
    for fw_name, fw in FRAMEWORK_SIGNATURES.items():
        score = 0
        for pattern in fw["source_files"]:
            if pattern.lower() in file_names:
                score += 2
        for lib in fw["native_libs"]:
            if lib.lower() in all_libs:
                score += 3
        if score >= 2:
            detected.append(fw_name)
    return detected


# ──────────────────────────────────────────────
# HELPERS
# ──────────────────────────────────────────────

def _has_category(report, name):
    cats = report.get("source_summary", {}).get("category_counts", {})
    return name in cats and cats[name] > 0


def _category_count(report, name):
    return report.get("source_summary", {}).get("category_counts", {}).get(name, 0)


def _has_permission(report, perm):
    for p in report.get("permissions", []):
        key = list(p.keys())[0] if isinstance(p, dict) else str(p)
        if perm in key:
            return True
    return False


def _count_permissions(report):
    return len(report.get("permissions", []))


# ──────────────────────────────────────────────
# VIRUSTOTAL SIGNAL EXTRACTION
# ──────────────────────────────────────────────

VT_CATEGORY_BONUSES = {
    "ransomware": 25, "trojan": 18, "spyware": 18, "banker": 20,
    "banking": 20, "backdoor": 15, "rootkit": 20, "worm": 12,
    "adware": 8, "riskware": 5, "pua": 4, "pup": 4,
    "dropper": 15, "downloader": 12, "keylogger": 18, "stealer": 18,
    "rat": 20, "botnet": 18, "cryptominer": 10, "clicker": 6,
    "infostealer": 18, "hiddad": 12, "hiddenads": 10,
}


def _extract_vt_signals(report):
    """Parse VirusTotal data from report JSON."""
    vt = report.get("virustotal_file", {})
    if not vt or vt.get("status") == "unavailable":
        return None
    detections = vt.get("detections", [])
    # Support multiple VT key naming conventions
    total_engines = (
        vt.get("total_engines", 0)
        or vt.get("engines", 0)
        or vt.get("engine_count", 0)
    )
    malicious = 0
    all_results_text = []
    if isinstance(detections, list):
        for det in detections:
            if isinstance(det, dict):
                cat = det.get("category", "").lower()
                result = det.get("result", "").lower()
                if cat in ("malicious", "suspicious") or result:
                    malicious += 1
                if result:
                    all_results_text.append(result)
    # Also read pre-computed detection_count if detections list was empty
    if malicious == 0 and vt.get("detection_count") is not None:
        malicious = int(vt.get("detection_count", 0))
    if not total_engines:
        total_engines = len(detections) if detections else 74
    threat_categories = []
    for entry in vt.get("threat_categories", []):
        if isinstance(entry, dict):
            threat_categories.append(entry.get("value", "").lower())
        elif isinstance(entry, str):
            threat_categories.append(entry.lower())
    threat_families = []
    for entry in vt.get("threat_names", []):
        if isinstance(entry, dict):
            threat_families.append(entry.get("value", "").lower())
        elif isinstance(entry, str):
            threat_families.append(entry.lower())
    combined_text = " ".join(all_results_text + threat_categories + threat_families)
    return {
        "total": total_engines,
        "malicious": malicious,
        "detection_ratio": malicious / total_engines if total_engines > 0 else 0.0,
        "threat_categories": list(set(threat_categories)),
        "threat_families": list(set(threat_families)),
        "combined_text": combined_text,
        "vt_scanned": total_engines > 0,
    }


def _calculate_vt_score(vt_signals):
    """Translate VirusTotal signals into a 0-100 score."""
    if not vt_signals:
        return 0, None, None
    ratio = vt_signals["detection_ratio"]
    base_vt = ratio * 100
    combined = vt_signals["combined_text"]
    best_category = None
    best_bonus = 0
    for keyword, bonus in sorted(VT_CATEGORY_BONUSES.items(), key=lambda x: -x[1]):
        if keyword in combined:
            if bonus > best_bonus:
                best_bonus = bonus
                best_category = keyword
    vt_score = min(100, int(base_vt + best_bonus * ratio))
    best_family = None
    if vt_signals["threat_families"]:
        best_family = vt_signals["threat_families"][0].capitalize()
    elif vt_signals["threat_categories"]:
        best_family = vt_signals["threat_categories"][0].capitalize()
    return vt_score, best_category, best_family


# ──────────────────────────────────────────────
# SCORING RULES v3
# ──────────────────────────────────────────────

SCORING_RULES = [
    {
        "name": "Accessibility Service Abuse", "weight": 20,
        "desc": "BIND_ACCESSIBILITY_SERVICE - banking trojans abuse this for screen reading.",
        "check": lambda r: _has_permission(r, "BIND_ACCESSIBILITY_SERVICE"),
        "framework_sensitive": False,
    },
    {
        "name": "System Alert Window (Overlay)", "weight": 15,
        "desc": "SYSTEM_ALERT_WINDOW - overlay phishing to capture credentials.",
        "check": lambda r: _has_permission(r, "SYSTEM_ALERT_WINDOW"),
        "framework_sensitive": False,
    },
    {
        "name": "SMS Send/Receive", "weight": 15,
        "desc": "Can send/receive SMS - premium fraud, 2FA interception, C2.",
        "check": lambda r: any(_has_permission(r, p) for p in [
            "SEND_SMS", "RECEIVE_SMS", "READ_SMS", "WRITE_SMS"
        ]),
        "framework_sensitive": False,
    },
    {
        "name": "Silent APK Install", "weight": 18,
        "desc": "REQUEST_INSTALL_PACKAGES - can silently install APKs. Classic dropper.",
        "check": lambda r: _has_permission(r, "REQUEST_INSTALL_PACKAGES"),
        "framework_sensitive": False,
    },
    {
        "name": "Call Interception", "weight": 14,
        "desc": "PROCESS_OUTGOING_CALLS - intercepts calls. Used by stalkerware.",
        "check": lambda r: _has_permission(r, "PROCESS_OUTGOING_CALLS"),
        "framework_sensitive": False,
    },
    {
        "name": "Information Gathering / Stealing", "weight": 12,
        "desc": "Code patterns for gathering device/user info - data theft indicator.",
        "check": lambda r: _has_category(r, "Information Gathering/Stealing"),
        "framework_sensitive": False,
    },
    {
        "name": "Dynamic Code / DEX Loading", "weight": 12,
        "desc": "Dynamically loads DEX files at runtime - payload-hiding technique.",
        "check": lambda r: _has_category(r, "Dynamic Class/Dex Loading"),
        "framework_sensitive": True,
    },
    {
        "name": "Java Reflection (Heavy Use)", "weight": 8,
        "desc": "Heavy Reflection use to invoke hidden methods and evade detection.",
        "check": lambda r: _category_count(r, "Java Reflection") > 10,
        "framework_sensitive": True,
    },
    {
        "name": "Anti-VM / Anti-Debug", "weight": 10,
        "desc": "Emulator/debugger detection - sandbox evasion indicator.",
        "check": lambda r: _has_category(r, "Anti-VM/Anti-Debug"),
        "framework_sensitive": True,
    },
    {
        "name": "Boot Persistence", "weight": 10,
        "desc": "RECEIVE_BOOT_COMPLETED - survives reboots. Persistent malware.",
        "check": lambda r: _has_permission(r, "RECEIVE_BOOT_COMPLETED"),
        "framework_sensitive": False,
    },
    {
        "name": "Root Detection Evasion", "weight": 8,
        "desc": "Checks for su/root - evades detection or escalates privileges.",
        "check": lambda r: _has_category(r, "Root Detection"),
        "framework_sensitive": False,
    },
    {
        "name": "Command Execution", "weight": 12,
        "desc": "Executes shell commands at runtime - high severity.",
        "check": lambda r: _has_category(r, "Command Execution"),
        "framework_sensitive": False,
    },
    {
        "name": "Cryptography", "weight": 6,
        "desc": "Crypto APIs - could be legit or encrypting C2/stolen data.",
        "check": lambda r: _has_category(r, "Cryptography"),
        "framework_sensitive": True,
    },
    {
        "name": "Network + Heavy File I/O", "weight": 5,
        "desc": "Networking + extensive file ops - possible exfiltration.",
        "check": lambda r: (
            _has_category(r, "Network/Internet") and
            _category_count(r, "File Operations") > 20
        ),
        "framework_sensitive": True,
    },
    {
        "name": "Persistence / Background Service", "weight": 8,
        "desc": "Background services - survives across restarts.",
        "check": lambda r: _has_category(r, "Persistence/Managing"),
        "framework_sensitive": True,
    },
    {
        "name": "SSL Pinning / Cert Handling", "weight": 4,
        "desc": "Custom SSL/cert handling - may bypass network inspection.",
        "check": lambda r: _has_category(r, "SSL Pining/Certificate Handling"),
        "framework_sensitive": True,
    },
    {
        "name": "Excessive Permissions", "weight": 5,
        "desc": "Requests too many permissions - over-privileged malware.",
        "check": lambda r: _count_permissions(r) > 15,
        "framework_sensitive": False,
    },
    {
        "name": "Multiple DEX Files", "weight": 5,
        "desc": "Multiple classes.dex - may hide code in secondary DEX.",
        "check": lambda r: len(
            r.get("resource_scan", {}).get("interesting_files", {}).get(".dex", [])
        ) > 1,
        "framework_sensitive": False,
    },
    {
        "name": "Camera + Microphone", "weight": 6,
        "desc": "Accesses both camera and microphone - surveillance capability.",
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

COMBO_RULES = [
    {
        "name": "Banking Trojan Pattern", "bonus": 25,
        "desc": "Accessibility + Overlay + Network - classic banking trojan.",
        "check": lambda r: (
            _has_permission(r, "BIND_ACCESSIBILITY_SERVICE") and
            _has_permission(r, "SYSTEM_ALERT_WINDOW") and
            _has_category(r, "Network/Internet")
        ),
    },
    {
        "name": "Spyware Pattern", "bonus": 20,
        "desc": "Info Gathering + SMS + Network - spyware exfiltrating data.",
        "check": lambda r: (
            _has_category(r, "Information Gathering/Stealing") and
            any(_has_permission(r, p) for p in ["SEND_SMS", "READ_SMS"]) and
            _has_category(r, "Network/Internet")
        ),
    },
    {
        "name": "Payload Dropper Pattern", "bonus": 18,
        "desc": "Dynamic DEX + Anti-VM + Crypto - drops encrypted payloads.",
        "check": lambda r: (
            _has_category(r, "Dynamic Class/Dex Loading") and
            _has_category(r, "Anti-VM/Anti-Debug") and
            _has_category(r, "Cryptography")
        ),
        "framework_sensitive": True,
    },
    {
        "name": "Data Exfiltration Pattern", "bonus": 15,
        "desc": "Info Gathering + File Ops + Network - harvesting user data.",
        "check": lambda r: (
            _has_category(r, "Information Gathering/Stealing") and
            _category_count(r, "File Operations") > 30 and
            _has_category(r, "Network/Internet")
        ),
        "framework_sensitive": True,
    },
    {
        "name": "Stalkerware Pattern", "bonus": 22,
        "desc": "Call intercept + Info gathering + Boot persist - stalkerware.",
        "check": lambda r: (
            _has_permission(r, "PROCESS_OUTGOING_CALLS") and
            _has_category(r, "Information Gathering/Stealing") and
            _has_permission(r, "RECEIVE_BOOT_COMPLETED")
        ),
    },
    {
        "name": "Dropper + Installer Pattern", "bonus": 20,
        "desc": "Silent APK install + Dynamic DEX - dropper installing payloads.",
        "check": lambda r: (
            _has_permission(r, "REQUEST_INSTALL_PACKAGES") and
            _has_category(r, "Dynamic Class/Dex Loading")
        ),
    },
]


# ──────────────────────────────────────────────
# CORE ENGINE v3
# ──────────────────────────────────────────────

def calculate_risk_score(report):
    """
    Returns (final_score, heuristic_score, vt_score, triggered_rules,
             triggered_combos, frameworks, details, vt_signals)
    """
    frameworks = _detect_frameworks(report)
    max_reduction = max(
        (FRAMEWORK_SIGNATURES.get(f, {}).get("score_reduction", 0.0) for f in frameworks),
        default=0.0,
    )

    # Static heuristic
    triggered = []
    raw_score = 0
    max_weight = sum(r["weight"] for r in SCORING_RULES)
    for rule in SCORING_RULES:
        try:
            if rule["check"](report):
                ew = rule["weight"]
                if rule.get("framework_sensitive") and frameworks:
                    ew = int(ew * (1.0 - max_reduction))
                triggered.append({**rule, "effective_weight": ew})
                raw_score += ew
        except Exception:
            pass

    # Combo bonuses
    triggered_combos = []
    combo_score = 0
    for combo in COMBO_RULES:
        try:
            if combo["check"](report):
                eb = combo["bonus"]
                if combo.get("framework_sensitive") and frameworks:
                    eb = int(eb * (1.0 - max_reduction))
                triggered_combos.append({**combo, "effective_bonus": eb})
                combo_score += eb
        except Exception:
            pass

    total_raw = raw_score + combo_score
    heuristic_score = min(100, int((total_raw / (max_weight + 40)) * 100))

    # VirusTotal signal
    vt_signals = _extract_vt_signals(report)
    vt_score, vt_threat_type, vt_threat_family = _calculate_vt_score(vt_signals)

    # Blend into final_score with THRESHOLD STRATEGY:
    #   VT triggered (detections > 0)  → FLOOR = 65, formula pushes higher
    #   VT clean or no VT data         → CEILING = 45, formula pushes lower
    VT_FLOOR = 65
    VT_CEILING = 45

    combo_amplifier = min(100, combo_score * 2)
    if vt_signals and vt_signals["malicious"] > 0:
        # VT confirms malicious — formula calculates above the floor
        raw_blend = int(
            heuristic_score * 0.50
            + vt_score * 0.40
            + combo_amplifier * 0.10
        )
        final_score = max(VT_FLOOR, raw_blend)  # never below 65
    elif vt_signals and vt_signals.get("vt_scanned") and vt_signals["malicious"] == 0:
        # VT actively scanned and found CLEAN — cap below ceiling
        engines = vt_signals["total"]
        if engines >= 60:
            clearance = 0.50
        elif engines >= 30:
            clearance = 0.35
        else:
            clearance = 0.20
        raw_blend = int(
            heuristic_score * (1.0 - clearance)
            + combo_amplifier * 0.10
        )
        final_score = min(VT_CEILING, raw_blend)  # never above 45
    else:
        # No VT data at all — cap below ceiling (benefit of doubt)
        raw_blend = int(
            heuristic_score * 0.85
            + combo_amplifier * 0.15
        )
        final_score = min(VT_CEILING, raw_blend)  # never above 45
    final_score = min(100, max(0, final_score))

    # VT contribution label
    if vt_signals and vt_signals["malicious"] > 0:
        vt_contribution = "HIGH" if vt_score >= 60 else ("MEDIUM" if vt_score >= 30 else "LOW")
    elif vt_signals and vt_signals.get("vt_scanned") and vt_signals["malicious"] == 0:
        vt_contribution = "CLEAN"
    else:
        vt_contribution = "NONE"

    vt_ratio_str = "N/A"
    if vt_signals:
        vt_ratio_str = str(vt_signals["malicious"]) + "/" + str(vt_signals["total"])

    details = {
        "raw_individual_score": raw_score,
        "combo_bonus_score": combo_score,
        "total_raw": total_raw,
        "framework_reduction": (str(int(max_reduction * 100)) + "%") if frameworks else "0%",
        "detected_frameworks": frameworks,
        "heuristic_score": heuristic_score,
        "vt_score": vt_score,
        "vt_contribution": vt_contribution,
        "vt_threat_type": vt_threat_type or "",
        "vt_threat_family": vt_threat_family or "",
        "vt_detection_ratio": vt_ratio_str,
    }

    return (
        final_score, heuristic_score, vt_score,
        triggered, triggered_combos,
        frameworks, details, vt_signals,
    )


def risk_label(score):
    if score >= 80:
        return "CRITICAL"
    elif score >= 55:
        return "HIGH RISK"
    elif score >= 30:
        return "MEDIUM"
    elif score >= 15:
        return "LOW"
    else:
        return "CLEAN"


# ──────────────────────────────────────────────
# MAIN
# ──────────────────────────────────────────────

def main():
    if len(sys.argv) > 1:
        report_path = sys.argv[1]
    else:
        report_path = os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "sc0pe_android_report.json"
        )

    if not os.path.exists(report_path):
        print("[ERROR] Report not found: " + report_path)
        sys.exit(1)

    with open(report_path, "r", encoding="utf-8") as f:
        report = json.load(f)

    result = calculate_risk_score(report)
    final_score, heuristic_score, vt_score = result[0], result[1], result[2]
    triggered, combos, frameworks, details = result[3], result[4], result[5], result[6]
    label = risk_label(final_score)

    print("\n" + "=" * 60)
    print("  FINAL SCORE:      " + str(final_score) + "/100")
    print("  HEURISTIC SCORE:  " + str(heuristic_score) + "/100")
    print("  VIRUSTOTAL SCORE: " + str(vt_score) + "/100  (" + details["vt_contribution"] + ")")
    print("  VERDICT:          " + label)
    print("=" * 60)

    if details["vt_threat_type"] or details["vt_threat_family"]:
        print("\n  VT Type:   " + details["vt_threat_type"].upper())
        print("  VT Family: " + details["vt_threat_family"])
        print("  VT Detect: " + details["vt_detection_ratio"])

    if triggered:
        print("\n[*] " + str(len(triggered)) + " heuristic indicators:")
        for rule in triggered:
            print("  [" + str(rule["effective_weight"]).rjust(2) + "pts] " + rule["name"])

    if combos:
        print("\n[!] " + str(len(combos)) + " dangerous combinations:")
        for combo in combos:
            print("  [+" + str(combo["effective_bonus"]).rjust(2) + "pts] " + combo["name"])

    # ── DREBIN-215 ML Score ───────────────────────────────────────────────────
    drebin_result = {}
    drebin_score  = 0
    if _DREBIN_AVAILABLE:
        try:
            drebin_result = _drebin.score_report(report)
            drebin_score  = drebin_result.get("drebin_score", 0)
            print(f"\n[*] DREBIN-215 ML Score: {drebin_result['drebin_probability']*100:.1f}%  "
                  f"({drebin_result['features_active']}/{drebin_result['features_total']} features active)")
        except Exception as e:
            print(f"[!] DREBIN scorer error: {e}")

    # Save
    base_name = os.path.basename(report_path)
    if base_name.startswith("sc0pe_android_report"):
        risk_name = base_name.replace("sc0pe_android_report", "sc0pe_risk_report")
    else:
        risk_name = "sc0pe_risk_report.json"

    out = {
        "package_name": report.get("package_name"),
        "app_name": report.get("app_name"),
        "final_score": final_score,
        "heuristic_score": heuristic_score,
        "vt_score": vt_score,
        "drebin_score": drebin_score,
        "drebin_probability": drebin_result.get("drebin_probability", None),
        "drebin_features_active": drebin_result.get("features_active", None),
        "risk_label": label,
        "vt_contribution": details["vt_contribution"],
        "vt_threat_type": details["vt_threat_type"],
        "vt_threat_family": details["vt_threat_family"],
        "vt_detection_ratio": details["vt_detection_ratio"],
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

    out_path = os.path.join(os.path.dirname(os.path.abspath(report_path)), risk_name)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=4, ensure_ascii=False)
    print("\n[*] Risk report saved: " + risk_name + "\n")



if __name__ == "__main__":
    main()