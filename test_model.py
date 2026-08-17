import os
import json
import subprocess
import xgboost as xgb
import pandas as pd
import numpy as np

# Setup paths
APK_FILE = r"C:\Users\samar\Downloads\malware_v5.5.apk"
Q1_DIR = r"C:\Users\samar\Downloads\q1"
REPORT_FILE = os.path.join(Q1_DIR, "sc0pe_android_report.json")
MODEL_DIR = os.path.join(Q1_DIR, "Models")

print(f"[*] Analyzing {APK_FILE} with Qu1cksc0pe...")

# Run Qu1cksc0pe
python_exe = os.path.expandvars(r"%LOCALAPPDATA%\Microsoft\WindowsApps\python3.exe")
cmd = [python_exe, "qu1cksc0pe.py", "--file", APK_FILE, "--analyze", "--report"]

subprocess.run(cmd, cwd=Q1_DIR, capture_output=True, text=True, encoding='utf-8', errors='ignore')

print("[*] Reading JSON Report...")
with open(REPORT_FILE, 'r', encoding='utf-8') as f:
    report = json.load(f)

# Extract features
found_features = set()

# Permissions
if "permissions" in report:
    for perm_dict in report["permissions"]:
        for perm in perm_dict.keys():
            perm_name = perm.split('.')[-1]
            found_features.add(perm_name)
            found_features.add(perm)

# Source Code
if "source_findings" in report:
    for file_info in report["source_findings"]:
        if "patterns" in file_info:
            for pattern in file_info["patterns"]:
                found_features.add(pattern)
                
# Activities/Services/Receivers
for key in ["activities", "services", "receivers", "providers"]:
    if key in report:
        for item in report[key]:
            found_features.add(item)
            found_features.add(item.split('.')[-1])

# Load Drebin feature names
with open(os.path.join(MODEL_DIR, "drebin_feature_names.json"), 'r') as f:
    drebin_data = json.load(f)
    FEATURE_NAMES = drebin_data["feature_names"]

vector = np.zeros(len(FEATURE_NAMES))
matched_names = set()

for i, feature in enumerate(FEATURE_NAMES):
    feature_basename = feature.split('.')[-1]
    
    # Direct match
    if feature in found_features or feature_basename in found_features:
        vector[i] = 1
        matched_names.add(feature)
        continue
        
    # Fuzzy match (e.g. for intents and class paths)
    for f in found_features:
        if feature in f or f in feature:
            vector[i] = 1
            matched_names.add(feature)
            break

matched_names = list(matched_names)

print(f"[*] Matched {len(matched_names)} dangerous features from Drebin dataset!")

# Load XGBoost and predict
print("[*] Running through XGBoost Model...")
bst = xgb.Booster()
bst.load_model(os.path.join(MODEL_DIR, "xgb_risk_model.json"))

df = pd.DataFrame(vector.reshape(1, -1), columns=FEATURE_NAMES)
dmatrix = xgb.DMatrix(df)
probability = float(bst.predict(dmatrix)[0])

print("\n" + "="*50)
print(f"FINAL MALWARE PROBABILITY SCORE: {probability * 100:.2f}%")
print("="*50 + "\n")
