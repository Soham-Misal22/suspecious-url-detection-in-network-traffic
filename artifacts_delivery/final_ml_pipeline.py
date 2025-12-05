"""
Final ai_whole_pipeline.py
- Keeps parent+source mapping (option B)
- Robust CICFlowMeter invocation (wildcard classpath)
- Saves cicflow stdout/stderr logs (logs/)
- Moves pcaps to processed/ only after success
- Flask endpoints for extension compatibility
- INTEGRATED: Sends Safe/Unsafe URLs to FlowGuard AI Website
"""

import os
import time
import glob
import shutil
import subprocess
import threading
from datetime import datetime
import socket
import json
import requests  # Added for API calls

import pandas as pd
import numpy as np
import joblib

from flask import Flask, jsonify, request
from flask_cors import CORS

# ================== CONFIG (EDIT these to match your machine) ==================
FLOW_CAPTURE_DIR = r"C:\Users\Lenovo\cp\flow_captures"      # where tshark saves .pcap
PROCESSED_DIR = os.path.join(FLOW_CAPTURE_DIR, "processed")
CSV_OUTPUT_DIR = r"C:\Users\Lenovo\cp\cicflow_output"       # where CICFlowMeter will put CSVs
LOG_DIR = r"C:\Users\Lenovo\cp\logs"                        # where we save Java logs
PARENT_DIR = r"C:\Users\Lenovo\cp\parent"                   # folder to save parent<->source mapping files
ALERTS_CSV = r"C:\Users\Lenovo\cp\alerts.csv"               # attack parents/IPs
SAFE_CSV = r"C:\Users\Lenovo\cp\safe.csv"                   # safe parents/IPs
TRAINING_DATA_DIR = r"C:\Users\Lenovo\cp\training_data"     # root for training data
STAGING_DIR = os.path.join(TRAINING_DATA_DIR, "staging")    # temporary holding for new CSVs

# model path (you gave this)
MODEL_PATH = r"C:\Users\Lenovo\cp\CICIDS2017\web_safety_model.joblib"

# CICFlowMeter: prefer pointing to the folder with jars; wildcard classpath will be used
CICFLOW_LIB_DIR = r"C:\Users\Lenovo\Downloads\CICFlowMeter-master\CICFlowMeter-master\build\libs"  # <-- ensure this exists and contains jar(s)
CICFLOW_JAR = r"C:\Users\Lenovo\Downloads\CICFlowMeter-master\CICFlowMeter-master\build\libs\CICFlowMeter-4.0.jar"    # Optional: full path to a single jar (if you prefer). If set, we will try -jar fallback.
JAVA_BIN = r"java"    # or full path to java.exe
JAVA_NATIVE_LIB_PATH = r"C:\Users\Lenovo\Downloads\CICFlowMeter-master\CICFlowMeter-master\jnetpcap\win\jnetpcap-1.4.r1425"
POLL_INTERVAL = 6     # seconds between checking for new pcaps
CICFLOW_TIMEOUT = 180 # seconds timeout for Java call
KEEP_ISOLATED_DIR = False   # set True while debugging to keep temporary pcap folders
SAVE_CICFLOW_LOGS = True    # save last stdout/stderr

# WEBSITE CONFIG
# REPLACE THIS WITH YOUR DEPLOYED WEBSITE URL
WEBSITE_BASE_URL = "https://webguard-ofao.onrender.com" 
WEBSITE_UNSAFE_API = f"{WEBSITE_BASE_URL}/api/ingest/unsafe-url"
WEBSITE_SAFE_API = f"{WEBSITE_BASE_URL}/api/ingest/safe-url"
# ==============================================================================

# create necessary folders
os.makedirs(FLOW_CAPTURE_DIR, exist_ok=True)
os.makedirs(PROCESSED_DIR, exist_ok=True)
os.makedirs(CSV_OUTPUT_DIR, exist_ok=True)
os.makedirs(LOG_DIR, exist_ok=True)
os.makedirs(LOG_DIR, exist_ok=True)
os.makedirs(PARENT_DIR, exist_ok=True)
os.makedirs(TRAINING_DATA_DIR, exist_ok=True)
os.makedirs(STAGING_DIR, exist_ok=True)

# --- in-memory stores ---
blocked_parents = set()   # parent domains / fallback IPs marked attack
safe_parents = set()      # parent domains / fallback IPs marked safe
blocked_ips = set()       # raw unsafe IPs
safe_ips = set()          # raw safe IPs
last_model_update_time = None # Timestamp of last model reload

alerts_log_lock = threading.Lock()
safe_log_lock = threading.Lock()
parent_lock = threading.Lock()

# === Load ML model ===
if not os.path.exists(MODEL_PATH):
    raise FileNotFoundError(f"Model file not found at: {MODEL_PATH}")

print("[MODEL] Loading model from:", MODEL_PATH)
try:
    model = joblib.load(MODEL_PATH)
    last_model_update_time = datetime.fromtimestamp(os.path.getmtime(MODEL_PATH)).isoformat()
except Exception as e:
    print(f"[MODEL] Error loading initial model: {e}")
    model = None
    last_model_update_time = "Error"

FEATURE_NAMES = None
if hasattr(model, "feature_names_in_"):
    try:
        FEATURE_NAMES = list(model.feature_names_in_)
        print("[MODEL] Feature names count:", len(FEATURE_NAMES))
    except Exception:
        FEATURE_NAMES = None
else:
    print("[MODEL] model.feature_names_in_ not found; will use numeric columns.")

# ===== Parent mapping storage helpers =====
# Each parent mapping stored as JSON file: PARENT_DIR/<parent>.json  with {"parent":"example.com","sources":["1.2.3.4", ...]}
def parent_file_for(parent):
    safe_name = parent.replace("/", "").replace("\\", "").replace(":", "_")
    return os.path.join(PARENT_DIR, f"{safe_name}.json")

def add_parent_mapping(parent, source_ip_or_host):
    if not parent:
        return
    
    # Resolve hostname to IPs if possible to ensure we catch traffic to those IPs
    new_sources = {str(source_ip_or_host)}
    try:
        # socket.gethostbyname_ex returns (hostname, aliaslist, ipaddrlist)
        # This handles cases where a domain resolves to multiple IPs
        _, _, ips = socket.gethostbyname_ex(source_ip_or_host)
        for ip in ips:
            new_sources.add(str(ip))
    except Exception:
        pass

    fn = parent_file_for(parent)
    with parent_lock:
        data = {"parent": parent, "sources": []}
        if os.path.exists(fn):
            try:
                with open(fn, "r", encoding="utf-8") as f:
                    data = json.load(f)
            except Exception:
                data = {"parent": parent, "sources": []}
        
        existing_sources = set(data["sources"])
        updated = False
        for s in new_sources:
            if s not in existing_sources:
                data["sources"].append(s)
                updated = True
        
        if updated:
            with open(fn, "w", encoding="utf-8") as f:
                json.dump(data, f)
    print(f"[PARENT] Saved mapping: {parent} -> {list(new_sources)}")

def load_all_parent_mappings():
    mappings = {}
    with parent_lock:
        for jf in glob.glob(os.path.join(PARENT_DIR, "*.json")):
            try:
                with open(jf, "r", encoding="utf-8") as f:
                    data = json.load(f)
                parent = data.get("parent")
                sources = data.get("sources", [])
                if parent:
                    mappings[parent] = sources
            except Exception:
                pass
    return mappings

def find_parent_for_source(source):
    """Return parent domain if any mapping contains this source (exact match)."""
    mappings = load_all_parent_mappings()
    for parent, sources in mappings.items():
        for s in sources:
            if str(s).strip() == str(source).strip():
                return parent
    return None

# ===== CICFlowMeter invocation helper =====
LAST_CICFLOW_STDERR = os.path.join(LOG_DIR, "last_cicflow_stderr.log")
LAST_CICFLOW_STDOUT = os.path.join(LOG_DIR, "last_cicflow_stdout.log")

def cicflowjar_exists():
    if CICFLOW_JAR and os.path.exists(CICFLOW_JAR):
        return True
    # else check lib dir
    if CICFLOW_LIB_DIR and os.path.isdir(CICFLOW_LIB_DIR):
        jars = [p for p in glob.glob(os.path.join(CICFLOW_LIB_DIR, "*.jar"))]
        return len(jars) > 0
    return False

def run_cicflowmeter(input_dir, output_dir, timeout=CICFLOW_TIMEOUT):
    """
    Try to run CICFlowMeter. Prefer wildcard -cp "libdir/*".
    Fallback: if CICFLOW_JAR is set and has Main-Class, attempt -jar call.
    """
    if not cicflowjar_exists():
        print("[CICFlowMeter] ERROR: no jar(s) found in CICFLOW_LIB_DIR and CICFLOW_JAR not set.")
        return False, "no-jar"

    # build command with wildcard classpath
    if CICFLOW_LIB_DIR and os.path.isdir(CICFLOW_LIB_DIR):
        cp = os.path.join(CICFLOW_LIB_DIR, "*")
        cmd = [
            JAVA_BIN,
            f"-Djava.library.path={JAVA_NATIVE_LIB_PATH}",
            "-cp",
            cp,
            "cic.cs.unb.ca.ifm.Cmd",
            input_dir,
            output_dir
        ]
    elif CICFLOW_JAR:
        # try jar directly
        cmd = [
            JAVA_BIN,
            f"-Djava.library.path={JAVA_NATIVE_LIB_PATH}",
            "-jar",
            CICFLOW_JAR,
            input_dir,
            output_dir
        ]
    else:
        print("[CICFlowMeter] No valid classpath/jar configured.")
        return False, "no-cmd"

    print("[CICFlowMeter] Running:", " ".join(cmd))
    try:
        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout)
        stdout = res.stdout or ""
        stderr = res.stderr or ""
        if SAVE_CICFLOW_LOGS:
            try:
                with open(LAST_CICFLOW_STDOUT, "w", encoding="utf-8") as f:
                    f.write(stdout)
                with open(LAST_CICFLOW_STDERR, "w", encoding="utf-8") as f:
                    f.write(stderr)
            except Exception:
                pass
        if res.returncode != 0:
            print("[CICFlowMeter] ERROR: return code", res.returncode)
            if stderr:
                print("[CICFlowMeter] stderr (first 2000 chars):")
                print(stderr[:2000])
            return False, stderr
        print("[CICFlowMeter] Completed successfully.")
        return True, stdout
    except subprocess.TimeoutExpired as te:
        print("[CICFlowMeter] Timeout expired:", te)
        return False, "timeout"
    except FileNotFoundError as e:
        print("[CICFlowMeter] Java executable not found:", e)
        return False, "no-java"
    except Exception as e:
        print("[CICFlowMeter] Exception:", e)
        return False, str(e)

# ===== URL/IP normalization helpers =====
def ip_to_hostname(ip):
    # User requested NO reverse DNS (ugly names like ec2-...)
    # We only want Parent Domain (from mapping) or Raw IP.
    return None
    # try:
    #     hostname, _, _ = socket.gethostbyaddr(str(ip))
    #     return hostname
    # except Exception:
    #     return None

def find_url_column(df):
    for c in df.columns:
        lc = c.lower()
        if "host" in lc or "http" in lc or "uri" in lc or "url" in lc or "domain" in lc:
            return c
    return None

def normalize_url_from_row(df_row, url_col, dst_ip_col):
    # prefer explicit url/host
    if url_col:
        val = df_row.get(url_col)
        if pd.notna(val) and str(val).strip() != "":
            return str(val).strip()
    # fallback to dst ip
    if dst_ip_col and dst_ip_col in df_row:
        ipval = df_row.get(dst_ip_col)
        if pd.notna(ipval) and str(ipval).strip() != "":
            host = ip_to_hostname(str(ipval).strip())
            if host:
                return host
            else:
                return str(ipval).strip()
    return "unknown"

# ===== WEBSITE INTEGRATION FUNCTIONS =====
def get_retry_session():
    session = requests.Session()
    retry = requests.adapters.HTTPAdapter(total=3, backoff_factor=1, status_forcelist=[500, 502, 503, 504])
    session.mount("http://", retry)
    session.mount("https://", retry)
    return session

def send_to_website(url, risk_score=0.95, category="Phishing"):
    """Helper to send unsafe URL to the website"""
    try:
        # Ensure URL has protocol
        if not url.startswith("http"):
            url = f"http://{url}"
            
        payload = {
            "url": url,
            "riskScore": float(risk_score),
            "riskLevel": "High",
            "category": category,
            "source": "model",
            "detectedAt": datetime.utcnow().isoformat() + "Z"
        }
        # Send asynchronously or with short timeout so it doesn't slow down the pipeline
        session = get_retry_session()
        session.post(WEBSITE_UNSAFE_API, json=payload, timeout=5)
        print(f"[WEBSITE] Sent UNSAFE alert for {url}")
    except Exception as e:
        print(f"[WEBSITE] Failed to send unsafe alert: {e}")

def send_safe_to_website(url, category="Benign"):
    """Helper to send safe URL to the website"""
    try:
        # Ensure URL has protocol
        if not url.startswith("http"):
            url = f"http://{url}"

        payload = {
            "url": url,
            "category": category,
            "source": "model",
            "detectedAt": datetime.utcnow().isoformat() + "Z"
        }
        session = get_retry_session()
        session.post(WEBSITE_SAFE_API, json=payload, timeout=5)
        print(f"[WEBSITE] Sent SAFE URL for {url}")
    except Exception as e:
        print(f"[WEBSITE] Failed to send safe URL: {e}")

# ===== Append logs =====
def append_alert(parent_or_source, pcap_name, csvname, flow_idx):
    row = {
        "timestamp": datetime.now().isoformat(),
        "parent_or_source": parent_or_source,
        "pcap": os.path.basename(pcap_name),
        "csv": os.path.basename(csvname),
        "flow_index": flow_idx,
        "prediction": "Attack"
    }
    with alerts_log_lock:
        header = not os.path.exists(ALERTS_CSV)
        pd.DataFrame([row]).to_csv(ALERTS_CSV, mode="a", index=False, header=header)
    # update in-memory
    if is_probably_domain(parent_or_source):
        blocked_parents.add(parent_or_source)
    else:
        blocked_ips.add(parent_or_source)
    print(f"[ALERT] Logged Attack: {parent_or_source} (flow {flow_idx})")
    
    # SEND TO WEBSITE
    threading.Thread(target=send_to_website, args=(parent_or_source,)).start()

def append_safe(parent_or_source, pcap_name, csvname, flow_idx):
    row = {
        "timestamp": datetime.now().isoformat(),
        "parent_or_source": parent_or_source,
        "pcap": os.path.basename(pcap_name),
        "csv": os.path.basename(csvname),
        "flow_index": flow_idx,
        "prediction": "Benign"
    }
    with safe_log_lock:
        header = not os.path.exists(SAFE_CSV)
        pd.DataFrame([row]).to_csv(SAFE_CSV, mode="a", index=False, header=header)
    if is_probably_domain(parent_or_source):
        safe_parents.add(parent_or_source)
    else:
        safe_ips.add(parent_or_source)
        
    # SEND TO WEBSITE
    threading.Thread(target=send_safe_to_website, args=(parent_or_source,)).start()

def is_probably_domain(s):
    s = str(s).strip()
    # trivial heuristic: if contains letters and dot, treat as domain
    return bool(s and any(c.isalpha() for c in s) and "." in s)

# ===== Process CSV to detect attacks and map to parents =====
def process_csv(csv_path, source_pcap):
    print("[PROCESS] Reading CSV:", csv_path)
    try:
        df = pd.read_csv(csv_path, low_memory=False)
    except Exception as e:
        print("[PROCESS] ERROR reading CSV:", csv_path, e)
        return False

    url_col = find_url_column(df)
    dst_ip_col_candidates = [c for c in df.columns if ("dst" in c.lower() or "destination" in c.lower()) and "ip" in c.lower()]
    dst_ip_col = dst_ip_col_candidates[0] if dst_ip_col_candidates else None

    # Build X
    if FEATURE_NAMES:
        for f in FEATURE_NAMES:
            if f not in df.columns:
                df[f] = 0.0
        X = df[FEATURE_NAMES].copy()
    else:
        X = df.select_dtypes(include=[np.number]).copy()
        if X.shape[1] == 0:
            print("[PROCESS] No numeric features found; skipping", csv_path)
            return False

    X = X.apply(pd.to_numeric, errors="coerce").fillna(0)
    X.replace([np.inf, -np.inf], 0, inplace=True)
    try:
        X = X.astype(np.float32)
    except Exception:
        pass

    print("[MODEL] Predicting flows from:", os.path.basename(csv_path))
    try:
        preds = model.predict(X)
    except Exception as e:
        print("[MODEL] Prediction error:", e)
        return False

    # load parent mappings once for speed
    mappings = load_all_parent_mappings()

    for idx, pred in enumerate(preds):
        try:
            url_or_ip = normalize_url_from_row(df.iloc[idx], url_col, dst_ip_col)
        except Exception:
            url_or_ip = "unknown"

        # If the flow yields an IP, see if a parent maps to it
        parent = None
        # check direct match in mappings
        for p, sources in mappings.items():
            if str(url_or_ip) in [str(s) for s in sources]:
                parent = p
                break
        # if url_or_ip looks like a domain, check if there's a parent equal or substring
        if not parent and is_probably_domain(url_or_ip):
            # try matching exact or subdomain
            for p, sources in mappings.items():
                if p and (p == url_or_ip or url_or_ip.endswith("." + p)):
                    parent = p
                    break

        # final chosen label: prefer parent if available; else use url_or_ip
        label = parent if parent else url_or_ip

        if int(pred) == 1:
            append_alert(label, source_pcap, csv_path, idx)
        else:
            append_safe(label, source_pcap, csv_path, idx)

    print(f"[PROCESS] Finished processing: {os.path.basename(csv_path)}  (flows: {len(preds)})")
    return True

# ===== Helper clean CSV_OUTPUT_DIR (only remove old CSVs before run) =====
def clean_csv_output_dir():
    try:
        for f in glob.glob(os.path.join(CSV_OUTPUT_DIR, "*.csv")):
            try:
                os.remove(f)
            except Exception:
                pass
        for f in glob.glob(os.path.join(CSV_OUTPUT_DIR, "*.processed")):
            try:
                os.remove(f)
            except Exception:
                pass
    except Exception as e:
        print("[CLEAN] Error cleaning CSV_OUTPUT_DIR:", e)

# ===== Watcher loop (full behavior) =====
def watcher_loop():
    seen = set()
    print("[WATCHER] Monitoring folder:", FLOW_CAPTURE_DIR)
    while True:
        try:
            pcaps = sorted(glob.glob(os.path.join(FLOW_CAPTURE_DIR, "*.pcap")))
            for pcap in pcaps:
                base = os.path.basename(pcap)
                if base in seen:
                    continue
                print("[WATCHER] New pcap detected:", base)

                # Create isolated folder for this pcap
                pcap_stem = base.replace(".pcap", "")
                isolated_dir = os.path.join(FLOW_CAPTURE_DIR, f"{pcap_stem}_dir")
                try:
                    os.makedirs(isolated_dir, exist_ok=True)
                except Exception as e:
                    print("[WATCHER] Could not create isolated dir:", isolated_dir, e)
                    isolated_dir = os.path.join(FLOW_CAPTURE_DIR, f"tmp_{pcap_stem}_{int(time.time())}")
                    os.makedirs(isolated_dir, exist_ok=True)

                isolated_pcap_path = os.path.join(isolated_dir, base)
                try:
                    shutil.copy2(pcap, isolated_pcap_path)
                except Exception as e:
                    print("[WATCHER] Could not copy pcap:", e)
                    continue

                # Clean CSV output dir so only new CSVs appear
                clean_csv_output_dir()

                # Run CICFlowMeter on isolated folder
                ok, info = run_cicflowmeter(isolated_dir, CSV_OUTPUT_DIR)
                if not ok:
                    print("[WATCHER] CICFlowMeter failed for", base, "; info:", str(info))
                    # keep isolated_dir if debugging
                    if not KEEP_ISOLATED_DIR:
                        try:
                            shutil.rmtree(isolated_dir)
                        except Exception:
                            pass
                    continue

                # process produced CSVs (only those created now)
                csvs = sorted(glob.glob(os.path.join(CSV_OUTPUT_DIR, "*.csv")))
                if not csvs:
                    print("[WATCHER] No CSVs produced for", base)
                all_processed_ok = True
                for csvfile in csvs:
                    processed_marker = csvfile + ".processed"
                    if os.path.exists(processed_marker):
                        continue
                    print("[WATCHER] Processing CSV file:", os.path.basename(csvfile))
                    try:
                        ok_proc = process_csv(csvfile, pcap)
                        if ok_proc:
                            try:
                                open(processed_marker, "w").close()
                                # Copy to staging for retraining
                                staging_path = os.path.join(STAGING_DIR, os.path.basename(csvfile))
                                shutil.copy2(csvfile, staging_path)
                                print(f"[WATCHER] Staged {os.path.basename(csvfile)} for retraining.")
                            except Exception as e:
                                print(f"[WATCHER] Error staging CSV: {e}")
                        else:
                            all_processed_ok = False
                    except Exception as e:
                        print("[WATCHER] Error processing CSV:", csvfile, e)
                        all_processed_ok = False

                # If everything processed successfully, move original pcap to processed folder
                try:
                    if all_processed_ok:
                        dest = os.path.join(PROCESSED_DIR, base)
                        shutil.move(pcap, dest)
                        print("[WATCHER] Moved pcap to processed:", dest)
                    else:
                        print("[WATCHER] Processing failed for some CSVs; leaving pcap for retry.")
                except Exception as e:
                    print("[WATCHER] Could not move pcap to processed folder:", e)

                # remove isolated folder unless debugging
                if not KEEP_ISOLATED_DIR:
                    try:
                        shutil.rmtree(isolated_dir)
                    except Exception:
                        pass

                seen.add(base)
            time.sleep(POLL_INTERVAL)
        except KeyboardInterrupt:
            print("[WATCHER] KeyboardInterrupt - exiting watcher.")
            break
        except Exception as e:
            print("[WATCHER] Exception in watcher loop:", e)
            time.sleep(POLL_INTERVAL)

# ===== Background Threads (Reloader & Scheduler) =====
class ModelReloader(threading.Thread):
    def __init__(self, interval=60):
        super().__init__(daemon=True)
        self.interval = interval
        self.last_mtime = 0
        if os.path.exists(MODEL_PATH):
            self.last_mtime = os.path.getmtime(MODEL_PATH)

    def run(self):
        global model, last_model_update_time, FEATURE_NAMES
        print(f"[RELOADER] Monitoring {MODEL_PATH} every {self.interval}s")
        while True:
            time.sleep(self.interval)
            try:
                if not os.path.exists(MODEL_PATH):
                    continue
                current_mtime = os.path.getmtime(MODEL_PATH)
                if current_mtime > self.last_mtime:
                    print(f"[RELOADER] Detected model change. Reloading...")
                    try:
                        new_model = joblib.load(MODEL_PATH)
                        model = new_model
                        self.last_mtime = current_mtime
                        last_model_update_time = datetime.fromtimestamp(current_mtime).isoformat()
                        
                        if hasattr(model, "feature_names_in_"):
                            FEATURE_NAMES = list(model.feature_names_in_)
                        
                        print(f"[RELOADER] Model reloaded successfully at {last_model_update_time}")
                    except Exception as e:
                        print(f"[RELOADER] Failed to reload model: {e}")
            except Exception as e:
                print(f"[RELOADER] Error: {e}")

class Scheduler(threading.Thread):
    def __init__(self, interval=120): # 2 minutes
        super().__init__(daemon=True)
        self.interval = interval

    def run(self):
        print(f"[SCHEDULER] Retraining task scheduled every {self.interval}s")
        while True:
            time.sleep(self.interval)
            
            # Check if we have staged data
            staged_files = glob.glob(os.path.join(STAGING_DIR, "*.csv"))
            if not staged_files:
                print("[SCHEDULER] No new data in staging. Skipping retraining.")
                continue

            print(f"[SCHEDULER] Found {len(staged_files)} new CSVs. Preparing for retraining...")
            
            # Create timestamped folder
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            batch_dir = os.path.join(TRAINING_DATA_DIR, ts)
            os.makedirs(batch_dir, exist_ok=True)
            
            # Merge CSVs
            try:
                dfs = []
                for f in staged_files:
                    try:
                        df = pd.read_csv(f, low_memory=False)
                        dfs.append(df)
                    except Exception:
                        pass
                
                if dfs:
                    merged_df = pd.concat(dfs, ignore_index=True)
                    merged_path = os.path.join(batch_dir, "merged_training.csv")
                    merged_df.to_csv(merged_path, index=False)
                    print(f"[SCHEDULER] Saved merged training data to {merged_path}")
                    
                    # Clear staging
                    for f in staged_files:
                        try:
                            os.remove(f)
                        except Exception:
                            pass
                    
                    # Trigger retraining
                    print("[SCHEDULER] Triggering retraining script...")
                    script_path = os.path.join(os.path.dirname(__file__), "retrain_model.py")
                    if os.path.exists(script_path):
                        subprocess.Popen(["python", script_path])
                    else:
                        print(f"[SCHEDULER] Error: {script_path} not found.")
                else:
                    print("[SCHEDULER] No valid data found in staged files.")
            except Exception as e:
                print(f"[SCHEDULER] Error during data prep: {e}")

# ===== Flask API =====
app = Flask("ai_alerts_parent_mode")
CORS(app)

@app.route("/alerts", methods=["GET"])
def get_alerts():
    """Return blocked parent domains (or IP fallback)."""
    with alerts_log_lock:
        parents = sorted(list(blocked_parents))
        ips = sorted(list(blocked_ips))
        return jsonify({"blocked_parents": parents, "blocked_ips": ips})

@app.route("/safe_flows", methods=["GET"])
def get_safe_flows():
    with safe_log_lock:
        parents = sorted(list(safe_parents))
        ips = sorted(list(safe_ips))
        return jsonify({"safe_parents": parents, "safe_ips": ips})

@app.route("/safe_urls", methods=["GET"])
def safe_urls_alias():
    return get_safe_flows()

@app.route("/unsafe_ips", methods=["GET"])
def get_unsafe_ips():
    with alerts_log_lock:
        return jsonify({"unsafe_ips": sorted(list(blocked_ips))})

@app.route("/safe_ips", methods=["GET"])
def get_safe_ips():
    with safe_log_lock:
        return jsonify({"safe_ips": sorted(list(safe_ips))})

@app.route("/parent_mappings", methods=["GET"])
def parent_mappings():
    mappings = load_all_parent_mappings()
    return jsonify(mappings)

@app.route("/parent", methods=["POST"])
def parent_post():
    """
    Extension should POST JSON:
    { "parent": "example.com", "source": "1.2.3.4" }
    or send {"parent":"example.com","sources":["1.2.3.4","5.6.7.8"]}
    """
    data = request.get_json() or {}
    print(f"[DEBUG] Received /parent POST: {data}")
    parent = data.get("parent")
    source = data.get("source")
    sources = data.get("sources")
    if not parent:
        return jsonify({"error": "no parent provided"}), 400
    if sources and isinstance(sources, list):
        for s in sources:
            add_parent_mapping(parent, s)
    else:
        add_parent_mapping(parent, source)
    return jsonify({"message": "parent mapping saved", "parent": parent}), 200

@app.route("/last_cicflow_log", methods=["GET"])
def last_cicflow_log():
    out = ""
    err = ""
    try:
        if os.path.exists(LAST_CICFLOW_STDOUT):
            with open(LAST_CICFLOW_STDOUT, "r", encoding="utf-8") as f:
                out = f.read()
        if os.path.exists(LAST_CICFLOW_STDERR):
            with open(LAST_CICFLOW_STDERR, "r", encoding="utf-8") as f:
                err = f.read()
    except Exception:
        pass
    return jsonify({"stdout": out[:8000], "stderr": err[:8000]})

@app.route("/clear", methods=["POST"])
def clear_all():
    with alerts_log_lock:
        blocked_parents.clear()
        blocked_ips.clear()
    with safe_log_lock:
        safe_parents.clear()
        safe_ips.clear()
    for path in [ALERTS_CSV, SAFE_CSV]:
        try:
            if os.path.exists(path):
                os.remove(path)
        except Exception:
            pass
    return jsonify({"message": "Cleared lists."})

@app.route("/status", methods=["GET"])
def status():
    return jsonify({
        "watch_folder": FLOW_CAPTURE_DIR,
        "csv_folder": CSV_OUTPUT_DIR,
        "blocked_parents_count": len(blocked_parents),
        "safe_parents_count": len(safe_parents),
        "model_last_updated": last_model_update_time
    })

def start_flask():
    app.run(host="127.0.0.1", port=5001, debug=False, use_reloader=False)

# ===== Main =====
if __name__ == "__main__":
    print("\n[MAIN] Starting AI pipeline (parent-mode).")
    print("CONFIG:")
    print(" FLOW_CAPTURE_DIR:", FLOW_CAPTURE_DIR)
    print(" CSV_OUTPUT_DIR:", CSV_OUTPUT_DIR)
    print(" PARENT_DIR:", PARENT_DIR)
    print(" ALERTS_CSV:", ALERTS_CSV)
    print(" SAFE_CSV:", SAFE_CSV)
    print(" MODEL_PATH:", MODEL_PATH)
    print(" CICFLOW_LIB_DIR:", CICFLOW_LIB_DIR)
    print(" CICFLOW_JAR:", CICFLOW_JAR)
    print(" JAVA_NATIVE_LIB_PATH:", JAVA_NATIVE_LIB_PATH)
    print(" KEEP_ISOLATED_DIR:", KEEP_ISOLATED_DIR)
    print()

    flask_thread = threading.Thread(target=start_flask, daemon=True)
    flask_thread.start()
    print("[MAIN] Flask API started on http://127.0.0.1:5001")

    # Start autonomous threads
    reloader = ModelReloader(interval=60)
    reloader.start()
    
    scheduler = Scheduler(interval=120) # 2 mins
    scheduler.start()

    watcher_loop()
