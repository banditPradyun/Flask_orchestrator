import os
import re
import uuid
import json
import time
import queue
import shutil
import zipfile
import subprocess
import threading
import logging
import traceback
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from collections import defaultdict

import requests
from flask import Flask, request, jsonify, Response, stream_with_context, send_from_directory
from framework_normalizer import normalize_framework_output, normalize_secret_scan_output
from report_generator import generate_framework_report
from report_generator import generate_report_html, generate_consolidated_report, save_report

# ─── Configuration ───────────────────────────────────────────────────────────

APK_DIR = "/home/payatu/apks"
JADX_GUI_PATH = "jadx-gui"
JADX_CLI_PATH = "jadx"
MAX_APK_SIZE = 500 * 1024 * 1024  # 500MB — bundles can be large
DATA_DIR = "/home/payatu/n8n_persistant_data"
EFFORT_DIR = os.path.join(DATA_DIR, "_effort_estimations")

N8N_BASE = os.environ.get("N8N_BASE", "https://n8n.payatu.sh")
N8N_MODE = os.environ.get("N8N_MODE", "webhook")
N8N_API_KEY = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiI4OWJkOGZjMi0yZWYwLTRiYmMtYTc5Zi04MzIzOGJiYjkyZmMiLCJpc3MiOiJuOG4iLCJhdWQiOiJwdWJsaWMtYXBpIiwianRpIjoiM2VhMDI1NzctMWVkMC00NzU1LWJkMGMtNWE3MjliM2U1NDQxIiwiaWF0IjoxNzgwNTYwNDMwfQ.8q-PJkRSrEtNZXCgj9wwOJ8jZkCNfmydY35LnGi4RMU"
N8N_API_BASE = f"{N8N_BASE}/api/v1"
N8N_HEADERS = lambda: {
    "X-N8N-API-KEY": N8N_API_KEY,
    "Accept": "application/json",
    "Accept-Encoding": "gzip, deflate",  # n8n returns brotli by default; requests can't decode it
}

CALLBACK_BASE = os.environ.get("CALLBACK_BASE", "http://100.79.125.114:9999")

ALLOWED_EXTENSIONS = {".apk", ".xapk", ".apks", ".zip"}

WORKFLOWS = {
    "secret_scan":        {"path": "secret-scan",        "label": "Secret Scanning",      "async": True},
    "framework_based":    {"path": "framework-based",     "label": "Framework Detection",  "async": True},
    "mobsf_scan":         {"path": "mobsf-trigger",       "label": "MobSF Analysis",       "async": True},
    "component_analysis": {"path": "component-analysis",  "label": "Component Analysis",   "async": True},
    "activity":           {"path": "activity-agent",      "label": "Activity Agent",       "parent": "component_analysis"},
    "service":            {"path": "service-agent",       "label": "Service Agent",        "parent": "component_analysis"},
    "receiver":           {"path": "receiver-agent",      "label": "Receiver Agent",       "parent": "component_analysis"},
    "provider":           {"path": "provider-agent",      "label": "Provider Agent",       "parent": "component_analysis"},
    "rasp_ssl":           {"path": "rasp-trigger",        "label": "RASP + SSL Pinning",   "async": True},
    "deeplink_scan":      {"path": "deeplink-analysis",   "label": "Deeplink Analysis",    "async": True},
}

# ─── App Setup ───────────────────────────────────────────────────────────────

app = Flask(__name__, static_folder="static", template_folder="templates")
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(name)s] %(message)s")
logger = logging.getLogger("mobile-tower")

scans = {}
scan_events = {}
effort_jobs = {}
acquire_jobs = {}  # track async package acquisitions

state_lock = threading.RLock()
http_session = requests.Session()
executor = ThreadPoolExecutor(max_workers=10)


# ═══════════════════════════════════════════════════════════════════════════════
# BUNDLE DETECTION & EXTRACTION (shared by both upload and package flows)
# ═══════════════════════════════════════════════════════════════════════════════

def detect_bundle_type(filepath):
    """Detect: 'apk', 'xapk', or 'split_apk'."""
    ext = os.path.splitext(filepath)[1].lower()

    if ext == '.xapk':
        return 'xapk'

    if ext in ('.apks', '.zip'):
        # .apks is SAI format; .zip could be either
        try:
            if zipfile.is_zipfile(filepath):
                with zipfile.ZipFile(filepath, 'r') as zf:
                    names = zf.namelist()
                    apk_entries = [n for n in names if n.endswith('.apk')]
                    if 'manifest.json' in names and apk_entries:
                        return 'xapk'  # XAPK disguised as .zip
                    if apk_entries:
                        return 'split_apk'
        except Exception:
            pass
        return 'split_apk'

    if ext == '.apk':
        # Could be a ZIP containing multiple APKs (rare but possible)
        try:
            if zipfile.is_zipfile(filepath):
                with zipfile.ZipFile(filepath, 'r') as zf:
                    apk_entries = [n for n in zf.namelist() if n.endswith('.apk')]
                    if len(apk_entries) > 1:
                        return 'split_apk'
                    if 'manifest.json' in zf.namelist() and apk_entries:
                        return 'xapk'
        except Exception:
            pass
        return 'apk'

    return 'apk'


def extract_and_resolve_apk(filepath, work_dir):
    """
    Given any supported file, extract bundle and find the base APK.
    Returns dict with apk_path, bundle_type, split_apks, extract_dir.
    """
    bundle_type = detect_bundle_type(filepath)
    logger.info(f"[BUNDLE] Detected: {bundle_type} for {os.path.basename(filepath)}")

    if bundle_type == 'apk':
        return {
            "apk_path": filepath,
            "bundle_type": "apk",
            "split_apks": [],
            "extract_dir": None,
            "original_path": filepath,
        }

    # Extract the ZIP/XAPK/APKS
    extract_dir = os.path.join(work_dir, "bundle_extracted")
    os.makedirs(extract_dir, exist_ok=True)

    try:
        with zipfile.ZipFile(filepath, 'r') as zf:
            zf.extractall(extract_dir)
        logger.info(f"[BUNDLE] Extracted to {extract_dir}")
    except zipfile.BadZipFile:
        raise Exception(f"Invalid ZIP/XAPK/APKS file: {os.path.basename(filepath)}")

    # Find all APK files
    all_apks = []
    for root, dirs, files in os.walk(extract_dir):
        for f in files:
            if f.lower().endswith('.apk'):
                all_apks.append(os.path.join(root, f))

    if not all_apks:
        raise Exception("No APK files found inside the bundle")

    logger.info(f"[BUNDLE] Found {len(all_apks)} APK(s): {[os.path.basename(a) for a in all_apks]}")

    # Try XAPK manifest.json for base APK identification
    base_apk = None
    manifest_path = os.path.join(extract_dir, "manifest.json")
    if os.path.exists(manifest_path):
        try:
            with open(manifest_path) as f:
                manifest = json.load(f)
            for sc in manifest.get("split_apks", []) + manifest.get("apks", []):
                if sc.get("id") == "base":
                    candidate = os.path.join(extract_dir, sc.get("file", ""))
                    if os.path.exists(candidate):
                        base_apk = candidate
                        break
            pkg_name = manifest.get("package_name", "")
            if pkg_name:
                logger.info(f"[BUNDLE] XAPK manifest package: {pkg_name}")
        except Exception as e:
            logger.warning(f"[BUNDLE] Failed to parse manifest.json: {e}")

    # Fallback heuristics
    if not base_apk:
        base_apk = _find_base_apk(all_apks)

    if not base_apk:
        raise Exception("Could not identify base APK in bundle")

    logger.info(f"[BUNDLE] Base APK: {os.path.basename(base_apk)}")
    split_apks = [a for a in all_apks if a != base_apk]

    return {
        "apk_path": base_apk,
        "bundle_type": bundle_type,
        "split_apks": split_apks,
        "extract_dir": extract_dir,
        "original_path": filepath,
    }


def _find_base_apk(apk_list):
    """Find the base APK using heuristics."""
    # 1. Exact name match
    for apk in apk_list:
        if os.path.basename(apk).lower() == 'base.apk':
            return apk

    # 2. Filter out config splits, pick largest remaining
    config_patterns = [
        'config.', 'split_config', 'split_',
        'arm64', 'armeabi', 'x86',
        'xxhdpi', 'xxxhdpi', 'hdpi', 'mdpi', 'xhdpi', 'ldpi',
    ]
    non_config = []
    for apk in apk_list:
        basename = os.path.basename(apk).lower()
        is_config = any(pat in basename for pat in config_patterns)
        if not is_config:
            non_config.append(apk)

    if len(non_config) == 1:
        return non_config[0]

    # 3. Largest file
    candidates = non_config if non_config else apk_list
    return max(candidates, key=lambda p: os.path.getsize(p))


def jadx_decompile(apk_path, decompiled_path, split_apks=None):
    """Run JADX decompilation. If base APK alone fails, retry with splits."""
    manifest_check = os.path.join(decompiled_path, "resources", "AndroidManifest.xml")

    if os.path.exists(manifest_check):
        logger.info(f"[JADX] Already decompiled: {decompiled_path}")
        return True

    logger.info(f"[JADX] Decompiling {os.path.basename(apk_path)}...")
    result = subprocess.run(
        [JADX_CLI_PATH, "-d", decompiled_path, apk_path],
        capture_output=True, timeout=600
    )

    if not os.path.exists(manifest_check) and split_apks:
        logger.info(f"[JADX] Base had no manifest, retrying with {len(split_apks)} splits...")
        jadx_args = [JADX_CLI_PATH, "-d", decompiled_path, apk_path] + split_apks
        result = subprocess.run(jadx_args, capture_output=True, timeout=600)

    if not os.path.exists(manifest_check):
        logger.warning(f"[JADX] No manifest produced for {apk_path}")
        return False

    return True


# ─── Scan Store ──────────────────────────────────────────────────────────────

def new_scan(scan_id, apk_name, apk_path, decompiled_path,
             package_name=None, source="upload", bundle_type="apk"):
    now = datetime.utcnow().isoformat() + "Z"
    with state_lock:
        scans[scan_id] = {
            "scan_id": scan_id,
            "apk_name": apk_name,
            "apk_path": apk_path,
            "decompiled_path": decompiled_path,
            "package_name": package_name or "",
            "source": source,
            "bundle_type": bundle_type,
            "created_at": now,
            "updated_at": now,
            "status": "running",
            "workflows": {},
            "results": {},
            "effort_job_id": None,
        }
        scan_events[scan_id] = {"events": [], "cond": threading.Condition()}

        for wf_id, wf_info in WORKFLOWS.items():
            scans[scan_id]["workflows"][wf_id] = {
                "label": wf_info["label"],
                "status": "queued",
                "started_at": None,
                "completed_at": None,
                "message": "",
                "progress": 0,
                "parent": wf_info.get("parent"),
            }

    _persist_scan(scan_id)
    return scans[scan_id]


def push_event(scan_id, event):
    """Thread-safe broadcast to all SSE consumers for a scan."""
    ev_store = scan_events.get(scan_id)
    if ev_store is not None:
        with ev_store["cond"]:
            ev_store["events"].append(event)
            ev_store["cond"].notify_all()


def update_workflow(scan_id, workflow_id, status, message="", progress=None, result=None):
    with state_lock:
        if scan_id not in scans:
            logger.warning(f"[CALLBACK] Unknown scan_id: {scan_id}")
            return False

        scan = scans[scan_id]
        wf = scan["workflows"].get(workflow_id)
        if not wf:
            logger.warning(f"[CALLBACK] Unknown workflow_id: {workflow_id} for scan {scan_id}")
            return False

        # Prevent late callbacks from regressing a terminal state back to running/queued
        current_status = wf["status"]
        if current_status in ("completed", "error") and status in ("running", "queued"):
            logger.warning(f"[CALLBACK] Ignoring status regression for {workflow_id}: {current_status} -> {status}")
            return True

        now = datetime.utcnow().isoformat() + "Z"
        wf["status"] = status
        wf["message"] = message
        scan["updated_at"] = now

        if progress is not None:
            wf["progress"] = min(100, max(0, progress))
        if status == "running" and not wf["started_at"]:
            wf["started_at"] = now
        if status in ("completed", "error"):
            wf["completed_at"] = now
            if progress is None:
                wf["progress"] = 100 if status == "completed" else wf["progress"]
            # Auto-skip child workflows still queued (component not present in the app)
            for child_wf in scan["workflows"].values():
                if child_wf.get("parent") == workflow_id and child_wf["status"] == "queued":
                    child_wf["status"] = "completed"
                    child_wf["message"] = "Skipped — component not present in app"
                    child_wf["progress"] = 100
                    child_wf["completed_at"] = now
        if result is not None:
            scan["results"][workflow_id] = {"data": result, "received_at": now}

        parent_id = wf.get("parent")
        if parent_id:
            _update_parent_workflow(scan_id, parent_id)

        all_statuses = [w["status"] for w in scan["workflows"].values() if not w.get("parent")]
        if all(s in ("completed", "error") for s in all_statuses):
            scan["status"] = "completed"

        event = {
            "type": "workflow_update", "scan_id": scan_id, "workflow_id": workflow_id,
            "status": status, "message": message, "progress": wf["progress"],
            "timestamp": now, "scan_status": scan["status"],
        }

    push_event(scan_id, event)
    _persist_scan(scan_id)
    if status == "completed":
        threading.Thread(
            target=_auto_generate_reports, args=(scan_id, workflow_id), daemon=True
        ).start()
    return True


def _update_parent_workflow(scan_id, parent_id):
    scan = scans.get(scan_id)
    if not scan:
        return
    children = [(wf_id, wf) for wf_id, wf in scan["workflows"].items() if wf.get("parent") == parent_id]
    if not children:
        return
    statuses = [wf["status"] for _, wf in children]

    if all(s == "completed" for s in statuses):
        ps, pp, pm = "completed", 100, f"All {len(children)} sub-workflows completed"
    elif any(s == "error" for s in statuses):
        ps = "error"
        pp = sum(wf["progress"] for _, wf in children) / len(children)
        pm = f"{sum(1 for s in statuses if s == 'error')}/{len(children)} sub-workflow(s) failed"
    elif any(s == "running" for s in statuses):
        ps = "running"
        pp = sum(wf["progress"] for _, wf in children) / len(children)
        pm = f"{sum(1 for s in statuses if s == 'running')}/{len(children)} sub-workflows running"
    else:
        ps, pp, pm = "queued", 0, "Waiting for sub-workflows"

    parent = scan["workflows"].get(parent_id)
    if parent:
        parent["status"] = ps
        parent["progress"] = int(pp)
        parent["message"] = pm
        if ps in ("completed", "error") and not parent["completed_at"]:
            parent["completed_at"] = datetime.utcnow().isoformat() + "Z"


def _persist_scan(scan_id):
    scan_dir = Path(DATA_DIR) / scan_id
    scan_dir.mkdir(parents=True, exist_ok=True)
    meta = {k: v for k, v in scans[scan_id].items() if k != "results"}
    with open(scan_dir / "meta.json", "w") as f:
        json.dump(meta, f, indent=2)
    for wf_id, result in scans[scan_id].get("results", {}).items():
        with open(scan_dir / f"result_{wf_id}.json", "w") as f:
            json.dump(result, f, indent=2)


# ─── Automatic Report Generation ─────────────────────────────────────────────

def _load_findings_list(path):
    """Load a findings/result JSON file and return a flat list of finding dicts.

    Handles the callback wrapper ({"data": ..., "received_at": ...}) written to
    result_{wid}.json, plain lists, and single dicts. Only dicts that look like a
    finding (have a severity or title) are kept. Never raises.
    """
    if not path.exists():
        return []
    try:
        with open(path) as f:
            fd = json.load(f)
    except Exception:
        return []
    if isinstance(fd, dict) and "data" in fd and "received_at" in fd:
        fd = fd["data"]
    fl = fd if isinstance(fd, list) else (fd.get("data", [fd]) if isinstance(fd, dict) else [fd])
    if isinstance(fl, dict):
        fl = [fl]
    return [f for f in fl if isinstance(f, dict) and (f.get("severity") or f.get("title"))]


def _build_secret_report(scan_id, scan, scan_dir):
    """Generate the secret-scan HTML report from result_secret_scan.json (or its
    findings fallback). Uses the structured generator when the data carries the
    structured sections, otherwise normalizes to generic findings."""
    raw_output = None
    for candidate in ("result_secret_scan.json", "findings_secret_scan.json"):
        p = scan_dir / candidate
        if p.exists():
            with open(p) as f:
                raw_output = json.load(f)
            break
    if raw_output is None:
        return False

    raw_output = _unwrap_to_dict(raw_output)
    if isinstance(raw_output, dict) and "data" in raw_output and "received_at" in raw_output:
        inner = raw_output["data"]
        if isinstance(inner, dict):
            raw_output = inner.get("raw_report", inner)

    report_path = scan_dir / "secret_scan_report.html"
    if isinstance(raw_output, dict) and any(
        k in raw_output for k in ("secrets", "exposed_endpoints", "top_risks", "pii_exposure")
    ):
        from report_generator import generate_secret_scan_report
        html = generate_secret_scan_report(
            scan_id=scan_id, apk_name=scan.get("apk_name", ""), data=raw_output
        )
        save_report(html, report_path)
        return True

    normalized = normalize_secret_scan_output(raw_output)
    if not normalized.get("findings"):
        return False
    html = generate_report_html(
        scan_id=scan_id, apk_name=scan.get("apk_name", ""),
        findings=normalized["findings"], report_type="Secret & Firebase Security Analysis"
    )
    save_report(html, report_path)
    return True


def _build_framework_report(scan_id, scan, scan_dir):
    """Generate the framework-detection HTML report, deriving the framework type from
    the stored result. Returns False when no findings are produced (e.g. native)."""
    raw = None
    for candidate in ("result_framework_based.json", "findings_framework_based.json"):
        p = scan_dir / candidate
        if p.exists():
            with open(p) as f:
                raw = json.load(f)
            break
    if raw is None:
        return False

    data = _unwrap_to_dict(raw)
    if isinstance(data, dict) and "data" in data and "received_at" in data and isinstance(data["data"], (dict, list)):
        data = _unwrap_to_dict(data["data"])

    framework = data.get("framework") or data.get("framework_raw")
    normalized = normalize_framework_output(data, framework)
    if not normalized.get("findings"):
        return False
    html = generate_framework_report(normalized, "framework_based")
    save_report(html, scan_dir / "framework_based_report.html")
    return True


def _build_workflow_report(scan_id, workflow_id):
    """Generate the HTML report for one completed workflow.

    Returns True when an HTML report file was written, False when there is no usable
    data, the workflow is unsupported, or anything goes wrong (logged, never raised).
    """
    try:
        scan = scans.get(scan_id)
        if not scan:
            return False
        scan_dir = Path(DATA_DIR) / scan_id
        apk_name = scan.get("apk_name", "")
        pkg = scan.get("package_name", "")

        if workflow_id == "secret_scan":
            return _build_secret_report(scan_id, scan, scan_dir)

        if workflow_id == "framework_based":
            return _build_framework_report(scan_id, scan, scan_dir)

        if workflow_id == "rasp_ssl":
            rf = scan_dir / "result_rasp_ssl.json"
            if not rf.exists():
                return False
            with open(rf) as f:
                rasp_data = json.load(f)
            from report_generator import generate_rasp_ssl_report
            html = generate_rasp_ssl_report(scan_id=scan_id, apk_name=apk_name, rasp_data=rasp_data)
            save_report(html, scan_dir / "rasp_ssl_report.html")
            return True

        if workflow_id == "component_analysis":
            all_findings = []
            for ct in ("activity", "service", "receiver", "provider"):
                all_findings.extend(_load_findings_list(scan_dir / f"findings_{ct}.json"))
            if not all_findings:
                return False
            html = generate_report_html(
                scan_id=scan_id, apk_name=apk_name, findings=all_findings,
                report_type="Component Analysis", metadata={"package_name": pkg}
            )
            save_report(html, scan_dir / "component_analysis_report.html")
            return True

        # Generic workflows: prefer the callback findings, fall back to the synchronous
        # result file (mobsf_scan, deeplink_scan, …).
        findings = _load_findings_list(scan_dir / f"findings_{workflow_id}.json")
        if not findings:
            findings = _load_findings_list(scan_dir / f"result_{workflow_id}.json")
        if not findings:
            return False
        label = WORKFLOWS.get(workflow_id, {}).get("label", workflow_id)
        html = generate_report_html(
            scan_id=scan_id, apk_name=apk_name, findings=findings,
            report_type=f"{label} Report", metadata={"package_name": pkg}
        )
        save_report(html, scan_dir / f"{workflow_id}_report.html")
        return True
    except Exception as e:
        logger.error(f"[AUTO-REPORT] {scan_id}/{workflow_id}: {e}")
        logger.error(traceback.format_exc())
        return False


def _build_consolidated_report(scan_id):
    """Generate the merged consolidated report across all workflows. Returns True when
    written, False when there are no findings anywhere or on error."""
    scan = scans.get(scan_id)
    if not scan:
        return False
    scan_dir = Path(DATA_DIR) / scan_id
    all_findings = {}
    for wid in WORKFLOWS.keys():
        findings = _load_findings_list(scan_dir / f"findings_{wid}.json")
        if not findings:
            findings = _load_findings_list(scan_dir / f"result_{wid}.json")
        if findings:
            all_findings[wid] = findings
    if not all_findings:
        return False
    try:
        html = generate_consolidated_report(
            scan_id=scan_id, apk_name=scan["apk_name"], all_findings=all_findings,
            metadata={"package_name": scan.get("package_name", "")}
        )
        save_report(html, scan_dir / "consolidated_report.html")
        return True
    except Exception as e:
        logger.error(f"[AUTO-REPORT] consolidated {scan_id}: {e}")
        return False


def _auto_generate_reports(scan_id, workflow_id):
    """Background driver: build the just-completed workflow's report, roll up the
    component parent when its children are done, and build the consolidated report once
    the whole scan has finished."""
    try:
        if _build_workflow_report(scan_id, workflow_id):
            logger.info(f"[AUTO-REPORT] generated report  scan={scan_id}  wf={workflow_id}")
        scan = scans.get(scan_id, {})
        parent = scan.get("workflows", {}).get(workflow_id, {}).get("parent")
        if parent and scan.get("workflows", {}).get(parent, {}).get("status") == "completed":
            if _build_workflow_report(scan_id, parent):
                logger.info(f"[AUTO-REPORT] generated report  scan={scan_id}  wf={parent}")
        if scan.get("status") == "completed":
            if _build_consolidated_report(scan_id):
                logger.info(f"[AUTO-REPORT] generated consolidated report  scan={scan_id}")
    except Exception as e:
        logger.error(f"[AUTO-REPORT] driver {scan_id}/{workflow_id}: {e}")


def _load_scans():
    data_path = Path(DATA_DIR)
    if not data_path.exists():
        return
    for scan_dir in sorted(data_path.iterdir()):
        if not scan_dir.is_dir() or scan_dir.name.startswith("_"):
            continue
        meta_file = scan_dir / "meta.json"
        if not meta_file.exists():
            continue
        try:
            with open(meta_file) as f:
                meta = json.load(f)
            scan_id = meta["scan_id"]
            meta["results"] = {}
            for result_file in scan_dir.glob("result_*.json"):
                wf_id = result_file.stem.replace("result_", "")
                with open(result_file) as f:
                    meta["results"][wf_id] = json.load(f)
            scans[scan_id] = meta
            scan_events[scan_id] = {"events": [], "cond": threading.Condition()}
        except Exception as e:
            logger.warning(f"Failed to load scan {scan_dir.name}: {e}")


# ─── Effort Persistence ─────────────────────────────────────────────────────

def _persist_effort(job_id):
    job = effort_jobs.get(job_id)
    if not job:
        return
    os.makedirs(EFFORT_DIR, exist_ok=True)
    with open(os.path.join(EFFORT_DIR, f"{job_id}.json"), "w") as f:
        json.dump(job, f, indent=2)


def _load_effort_jobs():
    edir = Path(EFFORT_DIR)
    if not edir.exists():
        return
    for jf in sorted(edir.glob("*.json")):
        try:
            with open(jf) as f:
                job = json.load(f)
            effort_jobs[job["job_id"]] = job
        except Exception as e:
            logger.warning(f"Failed to load effort job {jf.name}: {e}")


# ─── Validation ──────────────────────────────────────────────────────────────

def is_safe_filename(filename):
    if not filename:
        return False
    filename = os.path.basename(filename)
    return bool(re.match(r'^[a-zA-Z0-9_\-(). ]+\.(apk|xapk|apks|zip)$', filename, re.I))


def validate_zip_magic(filepath):
    with open(filepath, 'rb') as f:
        return f.read(2) == b'PK'


# ─── Package Download ───────────────────────────────────────────────────────

def acquire_from_package(package_name, acquire_id=None):
    """Download APK via gplaydl, extract bundle, JADX decompile."""
    def _set_step(step):
        if acquire_id and acquire_id in acquire_jobs:
            acquire_jobs[acquire_id]["step"] = step

    pkg_dir_name = package_name.replace('.', '_')
    base_dir = os.path.join(APK_DIR, pkg_dir_name)
    os.makedirs(base_dir, exist_ok=True)

    # ── Step 1: Check if already downloaded ──
    _set_step("downloading")
    existing_file = _find_existing_download(base_dir)
    if existing_file:
        logger.info(f"[ACQUIRE] Found existing download: {existing_file}")
        downloaded_file = existing_file
    else:
        # Kill any stale gplaydl processes for this package to avoid conflicts
        try:
            subprocess.run(
                f'pkill -f "gplaydl.*{package_name}"',
                shell=True, capture_output=True, timeout=5
            )
        except Exception:
            pass

        logger.info(f"[ACQUIRE] Downloading {package_name}...")
        try:
            dl_result = subprocess.run(
                ["gplaydl", "download", package_name, "-o", base_dir, "--no-splits", "--no-extras"],
                capture_output=True, text=True, timeout=900  # 15 min for large APKs
            )
        except subprocess.TimeoutExpired:
            raise Exception(f"Download timed out after 15 minutes for {package_name}. The APK may be very large — try downloading manually.")

        if dl_result.returncode != 0:
            err_preview = (dl_result.stderr or dl_result.stdout)[-500:]
            raise Exception(f"gplaydl failed for {package_name}. Output: {err_preview}")

        downloaded_file = _find_existing_download(base_dir)

        if not downloaded_file:
            out_preview = (dl_result.stdout + dl_result.stderr)[-500:]
            raise Exception(f"gplaydl produced no APK file for {package_name}. Output: {out_preview}")

    file_path = os.path.join(base_dir, downloaded_file)
    if not os.path.exists(file_path):
        raise Exception(f"Downloaded file not found at {file_path}")

    file_size_mb = os.path.getsize(file_path) / (1024 * 1024)
    logger.info(f"[ACQUIRE] File: {downloaded_file} ({file_size_mb:.1f} MB)")

    # ── Step 2: Extract and resolve bundle ──
    _set_step("extracting")
    logger.info(f"[ACQUIRE] Extracting/resolving {downloaded_file}...")
    bundle_info = extract_and_resolve_apk(file_path, base_dir)
    apk_path = bundle_info["apk_path"]
    bundle_type = bundle_info["bundle_type"]

    # ── Step 3: JADX decompile ──
    _set_step("decompiling")
    apk_basename = os.path.splitext(os.path.basename(apk_path))[0]
    decompiled_path = os.path.join(base_dir, apk_basename + "_decompiled")
    logger.info(f"[ACQUIRE] JADX decompiling {os.path.basename(apk_path)}...")
    jadx_decompile(apk_path, decompiled_path, bundle_info.get("split_apks"))

    display_name = downloaded_file
    if not display_name.endswith('.apk'):
        display_name = apk_basename + ".apk"

    return {
        "apk_path": apk_path,
        "decompiled_path": decompiled_path,
        "apk_name": display_name,
        "package_name": package_name,
        "bundle_type": bundle_type,
        "is_xapk": bundle_type != "apk",
        "split_apks": bundle_info.get("split_apks", []),
        "base_dir": base_dir,
    }


def _find_existing_download(base_dir):
    """Check if an APK/XAPK/APKS was already downloaded to base_dir."""
    for ext in ('.xapk', '.apks', '.apk'):
        for f in os.listdir(base_dir):
            if f.lower().endswith(ext) and not f.startswith('.'):
                fpath = os.path.join(base_dir, f)
                # Skip tiny files (likely incomplete downloads)
                if os.path.getsize(fpath) > 100000:  # > 100KB
                    return f
    return ''


def _unwrap_to_dict(data):
    """
    Unwrap n8n output to a single dict.
    Handles: dict, [dict], [[dict]], [dict, dict, ...], deeply nested lists.
    If it's a list of multiple dicts, merge them into one.
    """
    # Unwrap nested lists
    while isinstance(data, list):
        if len(data) == 0:
            return {}
        if len(data) == 1:
            data = data[0]
            continue
        # Multiple items in list — check if they're all dicts (merge) or mixed
        if all(isinstance(item, dict) for item in data):
            # Merge all dicts: later keys override earlier
            merged = {}
            for item in data:
                merged.update(item)
            return merged
        # Mixed types — take first dict found
        for item in data:
            if isinstance(item, dict):
                return item
        # All non-dict — take first element and keep unwrapping
        data = data[0]

    if isinstance(data, dict):
        return data

    # Last resort: wrap primitive in a dict
    return {"raw": data}



def open_jadx_gui(apk_path):
    try:
        subprocess.run(["pkill", "-f", "jadx-gui"], capture_output=True, timeout=10)
        env = os.environ.copy()
        env["DISPLAY"] = ":1"
        env["XAUTHORITY"] = "/home/payatu/.Xauthority"
        subprocess.Popen([JADX_GUI_PATH, apk_path], env=env)
    except Exception as e:
        logger.warning(f"Failed to open jadx-gui: {e}")


# ─── Webhook Dispatcher ─────────────────────────────────────────────────────

def fire_webhook(scan_id, wf_id, url, payload):
    is_async = WORKFLOWS.get(wf_id, {}).get("async", False)
    update_workflow(scan_id, wf_id, "running", "Triggered n8n workflow")
    logger.info(f"[WEBHOOK] >>> FIRE  scan={scan_id}  wf={wf_id}  url={url}  async={is_async}")
    try:
        if is_async:
            # Async workflow: n8n should respond immediately (202), then POST final result to /api/callback.
            # Short read timeout to avoid Cloudflare 524 on long-running workflows.
            resp = http_session.post(url, json=payload, timeout=(30, 60))
        else:
            # Sync workflow: n8n holds connection until workflow completes, result is in response body.
            # Intermediate progress comes via /api/callback; final result comes from this response.
            resp = http_session.post(url, json=payload, timeout=(30, None))
        if resp.status_code in (200, 202) and is_async:
            logger.info(f"[WEBHOOK] <<< ACCEPTED  scan={scan_id}  wf={wf_id}  status={resp.status_code}  (awaiting callback)")
            # Leave status as "running" — /api/callback will complete it when n8n finishes
            return
        if resp.status_code == 200:
            try:
                result_data = resp.json()
            except ValueError:
                result_data = {"raw": resp.text[:5000]}
            keys = list(result_data.keys()) if isinstance(result_data, dict) else f"list[{len(result_data)}]"
            logger.info(
                f"[WEBHOOK] <<< OK    scan={scan_id}  wf={wf_id}  "
                f"keys={keys}  size={len(resp.content)}B"
            )
            update_workflow(scan_id, wf_id, "completed", "Scan finished", progress=100, result=result_data)
        else:
            logger.warning(
                f"[WEBHOOK] <<< ERR   scan={scan_id}  wf={wf_id}  "
                f"status={resp.status_code}  body={resp.text[:300]!r}"
            )
            update_workflow(scan_id, wf_id, "error", f"HTTP {resp.status_code}: {resp.text[:200]}")
    except requests.RequestException as e:
        logger.error(f"[WEBHOOK] <<< FAIL  scan={scan_id}  wf={wf_id}  error={e}")
        update_workflow(scan_id, wf_id, "error", f"Failed to reach n8n: {str(e)[:200]}")


def trigger_all_workflows(scan_id, payload):
    for wf_id, wf_info in WORKFLOWS.items():
        if wf_info.get("parent"):
            continue
        url = f"{N8N_BASE}/{N8N_MODE}/{wf_info['path']}"
        executor.submit(fire_webhook, scan_id, wf_id, url, payload)


# ─── Component Findings Aggregator ──────────────────────────────────────────

def aggregate_component_findings(scan_id):
    scan_dir = Path(DATA_DIR) / scan_id
    if not scan_dir.exists():
        return None

    component_types = ["activity", "service", "receiver", "provider"]
    aggregated = {
        "scan_id": scan_id, "total_findings": 0, "by_component_type": {},
        "by_severity": defaultdict(int), "by_category": defaultdict(int),
        "all_findings": [], "summary": {},
    }

    for comp_type in component_types:
        findings_file = scan_dir / f"findings_{comp_type}.json"
        if not findings_file.exists():
            aggregated["by_component_type"][comp_type] = {"count": 0, "findings": [], "status": "not_available"}
            continue
        try:
            with open(findings_file) as f:
                data = json.load(f)
            findings = data if isinstance(data, list) else (
                data.get("data", [data]) if isinstance(data, dict) else [data]
            )
            if isinstance(findings, dict):
                findings = [findings]
            for finding in findings:
                if isinstance(finding, dict):
                    finding["component_type"] = comp_type
                    aggregated["by_severity"][finding.get("severity", "UNKNOWN").upper()] += 1
                    aggregated["by_category"][finding.get("category", "uncategorized")] += 1
            aggregated["by_component_type"][comp_type] = {
                "count": len(findings), "findings": findings, "status": "completed",
            }
            aggregated["all_findings"].extend(findings)
            aggregated["total_findings"] += len(findings)
        except Exception as e:
            aggregated["by_component_type"][comp_type] = {"count": 0, "findings": [], "status": "error", "error": str(e)}

    aggregated["summary"] = {
        "total_findings": aggregated["total_findings"],
        "critical": aggregated["by_severity"].get("CRITICAL", 0),
        "high": aggregated["by_severity"].get("HIGH", 0),
        "medium": aggregated["by_severity"].get("MEDIUM", 0),
        "low": aggregated["by_severity"].get("LOW", 0),
        "by_component": {ct: d["count"] for ct, d in aggregated["by_component_type"].items()},
        "top_categories": sorted(aggregated["by_category"].items(), key=lambda x: x[1], reverse=True)[:5],
    }
    return aggregated


# ═══════════════════════════════════════════════════════════════════════════════
# API Routes
# ═══════════════════════════════════════════════════════════════════════════════

@app.route("/")
def index():
    return send_from_directory("static", "index.html")


@app.route("/admin")
def admin():
    return send_from_directory("static", "admin.html")


# ─── Upload (supports .apk, .xapk, .apks, .zip) ────────────────────────────

@app.route("/upload", methods=["POST"])
def upload():
    if "file" not in request.files:
        return jsonify({"error": "No file provided"}), 400

    f = request.files["file"]
    filename = f.filename or ""

    if not is_safe_filename(filename):
        return jsonify({"error": "Invalid filename. Allowed: .apk, .xapk, .apks, .zip"}), 400

    filename = os.path.basename(filename)
    _, ext = os.path.splitext(filename)
    if ext.lower() not in ALLOWED_EXTENSIONS:
        return jsonify({"error": f"Unsupported: {ext}. Allowed: {', '.join(ALLOWED_EXTENSIONS)}"}), 400

    content_length = request.content_length
    if content_length and content_length > MAX_APK_SIZE:
        return jsonify({"error": f"File too large (max {MAX_APK_SIZE // (1024*1024)}MB)"}), 413

    # Save to per-upload working directory
    safe_name = re.sub(r'[^a-zA-Z0-9_.\-]', '_', filename)
    work_dir = os.path.join(APK_DIR, os.path.splitext(safe_name)[0])
    os.makedirs(work_dir, exist_ok=True)
    upload_path = os.path.join(work_dir, safe_name)
    f.save(upload_path)

    if os.path.getsize(upload_path) > MAX_APK_SIZE:
        shutil.rmtree(work_dir, ignore_errors=True)
        return jsonify({"error": "File too large"}), 413

    if not validate_zip_magic(upload_path):
        shutil.rmtree(work_dir, ignore_errors=True)
        return jsonify({"error": "Not a valid APK/XAPK/APKS (bad magic bytes)"}), 400

    # Extract and resolve
    try:
        bundle_info = extract_and_resolve_apk(upload_path, work_dir)
    except Exception as e:
        return jsonify({"error": f"Bundle extraction failed: {str(e)[:300]}"}), 400

    apk_path = bundle_info["apk_path"]
    bundle_type = bundle_info["bundle_type"]

    # JADX decompile
    apk_basename = os.path.splitext(os.path.basename(apk_path))[0]
    decompiled_path = os.path.join(work_dir, apk_basename + "_decompiled")

    try:
        success = jadx_decompile(apk_path, decompiled_path, bundle_info.get("split_apks"))
        if not success:
            manifest_check = os.path.join(decompiled_path, "resources", "AndroidManifest.xml")
            if not os.path.exists(manifest_check):
                return jsonify({"error": "jadx decompilation failed — no manifest produced"}), 500
    except subprocess.TimeoutExpired:
        return jsonify({"error": "Decompilation timed out (10min)"}), 504

    open_jadx_gui(apk_path)

    scan_id = str(uuid.uuid4())[:8] + "-" + apk_basename[:20]
    new_scan(scan_id, filename, apk_path, decompiled_path,
             source="upload", bundle_type=bundle_type)

    return jsonify({
        "status": "ok", "scan_id": scan_id,
        "apk_path": apk_path, "decompiled_path": decompiled_path,
        "source": "upload", "bundle_type": bundle_type,
        "is_xapk": bundle_type != "apk",
        "split_apk_count": len(bundle_info.get("split_apks", [])),
    })


# ─── Package Name Acquisition ───────────────────────────────────────────────
from urllib.parse import urlparse, parse_qs

def extract_package_name(value: str) -> str:
    """Accepts a package name OR a Play Store URL, returns the package name."""
    value = value.strip()
    if value.startswith(("http://", "https://")):
        parsed = urlparse(value)
        # Only trust play.google.com to avoid arbitrary URL abuse
        if "play.google.com" not in parsed.netloc:
            raise ValueError("Only play.google.com URLs are supported")
        pkg = parse_qs(parsed.query).get("id", [""])[0].strip()
        if not pkg:
            raise ValueError("No 'id' query param in Play Store URL")
        return pkg
    return value

@app.route("/acquire", methods=["POST"])
def acquire_package():
    data = request.get_json(silent=True) or {}
    raw_input = (data.get("package_name") or data.get("url") or "").strip()
    if not raw_input:
        return jsonify({"error": "package_name or url is required"}), 400

    try:
        package_name = extract_package_name(raw_input)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

    if not re.match(r'^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+$', package_name):
        return jsonify({"error": "Invalid package name format"}), 400

    # Check for duplicate running acquisition
    for aj in acquire_jobs.values():
        if aj["package_name"] == package_name and aj["status"] == "running":
            return jsonify({"error": "Acquisition already running for this package",
                            "acquire_id": aj["acquire_id"]}), 409

    acquire_id = str(uuid.uuid4())[:8]
    now = datetime.utcnow().isoformat() + "Z"

    acquire_jobs[acquire_id] = {
        "acquire_id": acquire_id,
        "package_name": package_name,
        "status": "running",
        "step": "downloading",
        "started_at": now,
        "completed_at": None,
        "scan_id": None,
        "result": None,
        "error": None,
    }

    def _do_acquire(aid, pkg):
        job = acquire_jobs[aid]
        try:
            # Step 1: Download
            job["step"] = "downloading"
            logger.info(f"[ACQUIRE] Downloading {pkg}...")
            result = acquire_from_package(pkg, acquire_id=aid)

            # Step 2: Create scan
            job["step"] = "creating_scan"
            decompiled_dir = os.path.basename(result["decompiled_path"])[:20]
            scan_id = str(uuid.uuid4())[:8] + "-" + decompiled_dir
            new_scan(
                scan_id, result["apk_name"], result["apk_path"], result["decompiled_path"],
                package_name=pkg, source="package", bundle_type=result["bundle_type"],
            )

            open_jadx_gui(result["apk_path"])

            job["status"] = "completed"
            job["completed_at"] = datetime.utcnow().isoformat() + "Z"
            job["scan_id"] = scan_id
            job["step"] = "done"
            job["result"] = {
                "scan_id": scan_id,
                "apk_path": result["apk_path"],
                "decompiled_path": result["decompiled_path"],
                "apk_name": result["apk_name"],
                "package_name": pkg,
                "bundle_type": result["bundle_type"],
                "is_xapk": result["is_xapk"],
                "split_apk_count": len(result.get("split_apks", [])),
            }
            logger.info(f"[ACQUIRE] {pkg} → completed, scan_id={scan_id}")

        except Exception as e:
            job["status"] = "error"
            job["error"] = str(e)[:500]
            job["completed_at"] = datetime.utcnow().isoformat() + "Z"
            job["step"] = "failed"
            logger.error(f"[ACQUIRE] {pkg} → failed: {e}")
            logger.error(traceback.format_exc())

    executor.submit(_do_acquire, acquire_id, package_name)

    return jsonify({
        "status": "accepted",
        "acquire_id": acquire_id,
        "package_name": package_name,
    })


@app.route("/api/acquire/<acquire_id>/status")
def acquire_status(acquire_id):
    """Poll for acquisition status."""
    if not re.match(r'^[a-zA-Z0-9_.\-]+$', acquire_id):
        return jsonify({"error": "Invalid acquire_id"}), 400
    job = acquire_jobs.get(acquire_id)
    if not job:
        return jsonify({"error": "Acquisition not found"}), 404
    return jsonify(job)


# ─── Effort Estimation ──────────────────────────────────────────────────────

@app.route("/api/scans/<scan_id>/effort-estimate", methods=["POST"])
def effort_estimate_for_scan(scan_id):
    if not re.match(r'^[a-zA-Z0-9_.\-]+$', scan_id):
        return jsonify({"error": "Invalid scan_id"}), 400
    scan = scans.get(scan_id)
    if not scan:
        return jsonify({"error": "Scan not found"}), 404
    if scan.get("effort_job_id"):
        existing = effort_jobs.get(scan["effort_job_id"])
        if existing and existing.get("status") == "running":
            return jsonify({"error": "Effort estimation already running", "job_id": scan["effort_job_id"]}), 409

    job_id = str(uuid.uuid4())[:8]
    now = datetime.utcnow().isoformat() + "Z"
    effort_jobs[job_id] = {
        "job_id": job_id, "scan_id": scan_id,
        "package_name": scan.get("package_name", ""), "apk_name": scan.get("apk_name", ""),
        "status": "running", "started_at": now, "completed_at": None, "result": None, "error": None,
    }
    scan["effort_job_id"] = job_id
    _persist_effort(job_id)
    _persist_scan(scan_id)

    def fire_effort(jid, s):
        url = f"{N8N_BASE}/{N8N_MODE}/effort-estimation"
        payload = {
            "package_name": s.get("package_name", os.path.basename(s["apk_path"]).replace(".apk", "")),
            "job_id": jid, "skip_download": True,
            "apk_path": s["apk_path"], "decompiled_path": s["decompiled_path"],
        }
        try:
            resp = http_session.post(url, json=payload, timeout=30)
            if resp.status_code != 200:
                effort_jobs[jid]["status"] = "error"
                effort_jobs[jid]["error"] = f"n8n HTTP {resp.status_code}"
                effort_jobs[jid]["completed_at"] = datetime.utcnow().isoformat() + "Z"
                _persist_effort(jid)
        except Exception as e:
            effort_jobs[jid]["status"] = "error"
            effort_jobs[jid]["error"] = str(e)[:300]
            effort_jobs[jid]["completed_at"] = datetime.utcnow().isoformat() + "Z"
            _persist_effort(jid)

    executor.submit(fire_effort, job_id, scan)
    return jsonify({"status": "ok", "job_id": job_id, "scan_id": scan_id})


@app.route("/api/effort-estimation", methods=["POST"])
def effort_estimation():
    data = request.get_json(silent=True) or {}
    package_name = data.get("package_name", "").strip()
    if not package_name:
        return jsonify({"error": "package_name is required"}), 400
    if not re.match(r'^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+$', package_name):
        return jsonify({"error": "Invalid package name format"}), 400

    job_id = str(uuid.uuid4())[:8]
    now = datetime.utcnow().isoformat() + "Z"
    url = f"{N8N_BASE}/{N8N_MODE}/effort-estimation"

    try:
        resp = http_session.post(url, json={"package_name": package_name, "job_id": job_id}, timeout=600)
        if resp.status_code == 200:
            try:
                result = resp.json()
            except ValueError:
                result = {"raw": resp.text[:5000]}
            effort_jobs[job_id] = {
                "job_id": job_id, "package_name": package_name, "status": "completed",
                "started_at": now, "completed_at": datetime.utcnow().isoformat() + "Z",
                "result": result, "error": None,
            }
            _persist_effort(job_id)
            result["job_id"] = job_id
            return jsonify(result)
        else:
            effort_jobs[job_id] = {
                "job_id": job_id, "package_name": package_name, "status": "error",
                "started_at": now, "completed_at": datetime.utcnow().isoformat() + "Z",
                "result": None, "error": f"HTTP {resp.status_code}",
            }
            _persist_effort(job_id)
            return jsonify({"error": f"HTTP {resp.status_code}"}), 502
    except requests.Timeout:
        effort_jobs[job_id] = {
            "job_id": job_id, "package_name": package_name, "status": "error",
            "started_at": now, "completed_at": datetime.utcnow().isoformat() + "Z",
            "result": None, "error": "Timeout",
        }
        _persist_effort(job_id)
        return jsonify({"error": "Timeout"}), 504
    except requests.RequestException as e:
        effort_jobs[job_id] = {
            "job_id": job_id, "package_name": package_name, "status": "error",
            "started_at": now, "completed_at": datetime.utcnow().isoformat() + "Z",
            "result": None, "error": str(e)[:300],
        }
        _persist_effort(job_id)
        return jsonify({"error": str(e)[:300]}), 502


@app.route("/api/effort-estimation/async", methods=["POST"])
def effort_estimation_async():
    data = request.get_json(silent=True) or {}
    package_name = data.get("package_name", "").strip()
    if not package_name:
        return jsonify({"error": "package_name is required"}), 400
    if not re.match(r'^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+$', package_name):
        return jsonify({"error": "Invalid package name format"}), 400

    job_id = str(uuid.uuid4())[:8]
    now = datetime.utcnow().isoformat() + "Z"
    effort_jobs[job_id] = {
        "job_id": job_id, "package_name": package_name, "status": "running",
        "started_at": now, "completed_at": None, "result": None, "error": None,
    }
    _persist_effort(job_id)

    def fire_n8n(jid, pkg):
        url = f"{N8N_BASE}/{N8N_MODE}/effort-estimation"
        try:
            resp = http_session.post(url, json={"package_name": pkg, "job_id": jid}, timeout=30)
            if resp.status_code != 200:
                effort_jobs[jid]["status"] = "error"
                effort_jobs[jid]["error"] = f"HTTP {resp.status_code}"
                effort_jobs[jid]["completed_at"] = datetime.utcnow().isoformat() + "Z"
                _persist_effort(jid)
        except Exception as e:
            effort_jobs[jid]["status"] = "error"
            effort_jobs[jid]["error"] = str(e)[:300]
            effort_jobs[jid]["completed_at"] = datetime.utcnow().isoformat() + "Z"
            _persist_effort(jid)

    executor.submit(fire_n8n, job_id, package_name)
    return jsonify({"job_id": job_id, "status": "running"})


@app.route("/api/effort-estimation/status/<job_id>")
def effort_estimation_status(job_id):
    job = effort_jobs.get(job_id)
    if not job:
        return jsonify({"error": "Job not found"}), 404
    return jsonify(job)


@app.route("/api/effort-estimation/callback/<job_id>", methods=["POST"])
def effort_estimation_callback(job_id):
    if not re.match(r'^[a-zA-Z0-9_.\-]+$', job_id):
        return jsonify({"error": "Invalid job_id"}), 400
    result = request.get_json(silent=True)
    if not result:
        return jsonify({"error": "No JSON body"}), 400

    now = datetime.utcnow().isoformat() + "Z"
    job = effort_jobs.get(job_id)
    if job:
        job["status"] = "completed"
        job["completed_at"] = now
        job["result"] = result
        job["error"] = None
    else:
        pkg = result.get("package_name", "")
        if job_id == "unknown":
            for jid, j in effort_jobs.items():
                if j.get("package_name") == pkg and j.get("status") == "running":
                    j.update({"status": "completed", "completed_at": now, "result": result, "error": None})
                    job_id = jid
                    job = j
                    break
        if not job:
            effort_jobs[job_id] = {
                "job_id": job_id, "package_name": pkg,
                "status": "completed", "started_at": now, "completed_at": now,
                "result": result, "error": None,
            }

    _persist_effort(job_id)
    return jsonify({"status": "ok", "job_id": job_id})


@app.route("/api/effort-estimations")
def list_effort_estimations():
    jobs = sorted(effort_jobs.values(), key=lambda j: j.get("started_at", ""), reverse=True)
    return jsonify([{
        "job_id": j["job_id"], "scan_id": j.get("scan_id"),
        "package_name": j["package_name"], "apk_name": j.get("apk_name", ""),
        "status": j["status"], "started_at": j.get("started_at"),
        "completed_at": j.get("completed_at"), "error": j.get("error"),
        "framework": (j.get("result") or {}).get("framework"),
        "endpoint_count": (j.get("result") or {}).get("endpoint_count", 0),
        "api_endpoint_count": (j.get("result") or {}).get("api_endpoint_count", 0),
    } for j in jobs])


@app.route("/api/effort-estimations/<job_id>")
def get_effort_estimation(job_id):
    if not re.match(r'^[a-zA-Z0-9_.\-]+$', job_id):
        return jsonify({"error": "Invalid job_id"}), 400
    job = effort_jobs.get(job_id)
    if not job:
        return jsonify({"error": "Job not found"}), 404
    return jsonify(job)


@app.route("/api/effort-estimations/<job_id>", methods=["DELETE"])
def delete_effort_estimation(job_id):
    if not re.match(r'^[a-zA-Z0-9_.\-]+$', job_id):
        return jsonify({"error": "Invalid job_id"}), 400
    job = effort_jobs.pop(job_id, None)
    if not job:
        return jsonify({"error": "Job not found"}), 404
    path = Path(EFFORT_DIR) / f"{job_id}.json"
    if path.exists():
        path.unlink()
    return jsonify({"status": "deleted"})


# ─── Reports ────────────────────────────────────────────────────────────────

@app.route('/api/scans/<scan_id>/generate-secret-report', methods=['POST'])
def generate_secret_report_endpoint(scan_id):
    # Reports are now generated automatically on workflow completion; this endpoint
    # remains for manual/API-driven regeneration and reuses the shared builder.
    if scan_id not in scans:
        return jsonify({"error": "Scan not found"}), 404
    if _build_workflow_report(scan_id, 'secret_scan'):
        return jsonify({'success': True, 'report_url': f'/api/scans/{scan_id}/report/secret_scan'})
    return jsonify({'success': False, 'error': 'Secret scan results not available'}), 404


@app.route('/api/scans/<scan_id>/generate-framework-report', methods=['POST'])
def generate_framework_report_endpoint(scan_id):
    if scan_id not in scans:
        return jsonify({"error": "Scan not found"}), 404
    if _build_workflow_report(scan_id, 'framework_based'):
        return jsonify({'success': True, 'report_url': f'/api/scans/{scan_id}/report/framework_based'})
    return jsonify({'success': False, 'error': 'No framework findings available'}), 404


@app.route("/health")
def health():
    return jsonify({
        "status": "ok",
        "active_scans": sum(1 for s in scans.values() if s["status"] == "running"),
        "total_scans": len(scans), "effort_estimations": len(effort_jobs),
    })


# ─── Per-Workflow Trigger ────────────────────────────────────────────────────

@app.route("/api/trigger/<scan_id>/<workflow_id>", methods=["POST"])
def trigger_workflow(scan_id, workflow_id):
    if not re.match(r'^[a-zA-Z0-9_.\-]+$', scan_id):
        return jsonify({"error": "Invalid scan_id"}), 400
    scan = scans.get(scan_id)
    if not scan:
        return jsonify({"error": "Scan not found"}), 404

    payload = {
        "scan_id": scan_id, "apk_path": scan["apk_path"],
        "apk_name": scan["apk_name"], "decompiled_path": scan["decompiled_path"],
        "callback_url": f"{CALLBACK_BASE}/api/callback",
    }

    if workflow_id == "all":
        triggered = []
        for wf_id, wf_info in WORKFLOWS.items():
            if wf_info.get("parent"):
                continue
            wf_state = scan["workflows"].get(wf_id, {})
            if wf_state.get("status") in ("running", "completed"):
                continue
            url = f"{N8N_BASE}/{N8N_MODE}/{wf_info['path']}"
            executor.submit(fire_webhook, scan_id, wf_id, url, payload)
            triggered.append(wf_id)
        scan["status"] = "running"
        _persist_scan(scan_id)
        return jsonify({"status": "ok", "triggered": triggered})

    wf_info = WORKFLOWS.get(workflow_id)
    if not wf_info:
        return jsonify({"error": f"Unknown workflow: {workflow_id}"}), 400
    if wf_info.get("parent"):
        return jsonify({"error": "Cannot trigger sub-workflow directly"}), 400

    wf_state = scan["workflows"].get(workflow_id, {})
    if wf_state.get("status") == "running":
        return jsonify({"error": "Workflow already running"}), 409

    if wf_state.get("status") in ("completed", "error"):
        wf_state.update({"status": "queued", "started_at": None, "completed_at": None, "message": "", "progress": 0})
        if workflow_id == "component_analysis":
            for sub_id, sub_wf in scan["workflows"].items():
                if sub_wf.get("parent") == workflow_id:
                    sub_wf.update({"status": "queued", "started_at": None, "completed_at": None, "message": "", "progress": 0})

    scan["status"] = "running"
    url = f"{N8N_BASE}/{N8N_MODE}/{wf_info['path']}"
    executor.submit(fire_webhook, scan_id, workflow_id, url, payload)
    _persist_scan(scan_id)
    return jsonify({"status": "ok", "triggered": [workflow_id]})


# ─── Complete / Cancel ───────────────────────────────────────────────────────

@app.route("/api/scans/<scan_id>/complete", methods=["POST"])
def complete_scan(scan_id):
    if not re.match(r'^[a-zA-Z0-9_.\-]+$', scan_id):
        return jsonify({"error": "Invalid scan_id"}), 400
    scan = scans.get(scan_id)
    if not scan:
        return jsonify({"error": "Scan not found"}), 404
    now = datetime.utcnow().isoformat() + "Z"
    forced = []
    with state_lock:
        for wf_id, wf in scan["workflows"].items():
            if wf["status"] not in ("completed", "error"):
                wf.update({"status": "completed", "completed_at": now, "progress": 100, "message": "Force-completed"})
                forced.append(wf_id)
        scan["status"] = "completed"
        scan["updated_at"] = now
    push_event(scan_id, {"type": "scan_complete", "scan_id": scan_id, "status": "completed"})
    _persist_scan(scan_id)
    return jsonify({"status": "ok", "forced": forced})


@app.route("/api/scans/<scan_id>/cancel", methods=["POST"])
def cancel_scan(scan_id):
    if not re.match(r'^[a-zA-Z0-9_.\-]+$', scan_id):
        return jsonify({"error": "Invalid scan_id"}), 400
    scan = scans.get(scan_id)
    if not scan:
        return jsonify({"error": "Scan not found"}), 404
    now = datetime.utcnow().isoformat() + "Z"
    cancelled = []
    with state_lock:
        for wf_id, wf in scan["workflows"].items():
            if wf["status"] in ("queued", "running"):
                wf.update({"status": "error", "completed_at": now, "message": "Cancelled"})
                cancelled.append(wf_id)
        scan["status"] = "cancelled"
        scan["updated_at"] = now
    push_event(scan_id, {"type": "scan_complete", "scan_id": scan_id, "status": "cancelled"})
    _persist_scan(scan_id)
    return jsonify({"status": "ok", "cancelled": cancelled})


# ─── Delete Scan ─────────────────────────────────────────────────────────────

@app.route("/api/scans/<scan_id>", methods=["DELETE"])
def delete_scan(scan_id):
    if not re.match(r'^[a-zA-Z0-9_.\-]+$', scan_id):
        return jsonify({"error": "Invalid scan_id"}), 400
    scan = scans.get(scan_id)
    if not scan:
        return jsonify({"error": "Scan not found"}), 404

    apk_root   = Path(APK_DIR).resolve()
    data_root  = Path(DATA_DIR).resolve()
    deleted    = []

    # ── n8n data dir (/n8n_persistant_data/<scan_id>/) ──
    scan_data_dir = data_root / scan_id
    if scan_data_dir.exists() and scan_data_dir.resolve().is_relative_to(data_root):
        shutil.rmtree(scan_data_dir, ignore_errors=True)
        deleted.append(str(scan_data_dir))

    # ── APK + decompiled dirs ──
    # For package-sourced scans the APK sits inside a per-package dir;
    # delete the whole package dir.  For uploads, delete the file and
    # the decompiled folder individually.
    apk_path       = Path(scan.get("apk_path", ""))
    decompiled_path = Path(scan.get("decompiled_path", ""))

    if scan.get("source") == "package" and apk_path.parent.resolve().is_relative_to(apk_root):
        pkg_dir = apk_path.parent.resolve()
        if pkg_dir.exists():
            shutil.rmtree(pkg_dir, ignore_errors=True)
            deleted.append(str(pkg_dir))
    else:
        if apk_path.exists() and apk_path.resolve().is_relative_to(apk_root):
            apk_path.unlink(missing_ok=True)
            deleted.append(str(apk_path))
        if decompiled_path.exists() and decompiled_path.resolve().is_relative_to(apk_root):
            shutil.rmtree(decompiled_path, ignore_errors=True)
            deleted.append(str(decompiled_path))

    # ── Remove from memory ──
    with state_lock:
        scans.pop(scan_id, None)
        scan_events.pop(scan_id, None)

    logger.info(f"[DELETE] scan {scan_id} removed. Paths: {deleted}")
    return jsonify({"status": "deleted", "removed": deleted})


# ─── Callback ────────────────────────────────────────────────────────────────

@app.route("/api/callback", methods=["POST"])
def workflow_callback():
    data = request.get_json(silent=True) or {}
    scan_id = data.get("scan_id")
    workflow_id = data.get("workflow_id") or data.get("type")
    status = data.get("status", "running")
    message = data.get("message", "")
    progress = data.get("progress")

    has_findings = bool(data.get("findings"))
    extra_keys = [k for k in data if k not in ("scan_id", "workflow_id", "type", "status", "message", "progress", "findings")]
    logger.info(
        f"[CALLBACK] <<< scan={scan_id}  wf={workflow_id}  status={status}  "
        f"progress={progress}  msg={message!r}  findings={has_findings}  extra={extra_keys}"
    )

    findings = data.get("findings")
    result = None
    if findings:
        try:
            result = json.loads(findings) if isinstance(findings, str) else findings
        except:
            result = {"raw": str(findings)[:5000]}
        scan_dir = Path(DATA_DIR) / scan_id
        scan_dir.mkdir(parents=True, exist_ok=True)
        findings_path = scan_dir / f"findings_{workflow_id}.json"
        import tempfile
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".tmp", dir=scan_dir, delete=False
        ) as f:
            tmp_path = Path(f.name)
            json.dump(result, f, indent=2)
        tmp_path.replace(findings_path)
        findings_count = len(result) if isinstance(result, list) else (len(result.get("findings", [])) if isinstance(result, dict) else "?")
        logger.info(f"[CALLBACK]     findings saved  wf={workflow_id}  count={findings_count}")

    if not scan_id or not workflow_id:
        logger.warning(f"[CALLBACK] Missing scan_id or workflow_id — raw body: {data}")
        return jsonify({"error": "scan_id and workflow_id required"}), 400

    ok = update_workflow(scan_id, workflow_id, status, message, progress, result)
    if not ok:
        logger.warning(f"[CALLBACK] update_workflow rejected  scan={scan_id}  wf={workflow_id}  status={status}")
        return jsonify({"error": "Scan or workflow not found"}), 404

    # Consolidate component findings
    scan = scans.get(scan_id, {})
    agent_types = ["activity", "service", "receiver", "provider"]
    agent_wfs = {t: scan.get("workflows", {}).get(t, {}) for t in agent_types}
    if all(w.get("status") in ("completed", "error") for w in agent_wfs.values() if w):
        scan_dir = Path(DATA_DIR) / scan_id
        consolidated = []
        for t in agent_types:
            fpath = scan_dir / f"findings_{t}.json"
            if fpath.exists() and fpath.stat().st_size > 0:
                try:
                    with open(fpath) as f:
                        fdata = json.load(f)
                except json.JSONDecodeError:
                    logger.warning(f"[CALLBACK] Skipping malformed findings file: {fpath}")
                    continue
                if isinstance(fdata, list):
                    consolidated.extend(fdata)
                elif isinstance(fdata, dict) and "data" in fdata and isinstance(fdata["data"], list):
                    consolidated.extend(fdata["data"])
        if consolidated:
            with open(scan_dir / "all_findings.json", "w") as f:
                json.dump(consolidated, f, indent=2)

    return jsonify({"status": "ok"})


# ─── Scan APIs ───────────────────────────────────────────────────────────────

@app.route("/api/scans")
def list_scans():
    scan_list = []
    for s in sorted(scans.values(), key=lambda x: x["created_at"], reverse=True):
        wf_top = {k: v for k, v in s["workflows"].items() if not v.get("parent")}
        total = len(wf_top)
        done = sum(1 for w in wf_top.values() if w["status"] in ("completed", "error"))
        scan_list.append({
            "scan_id": s["scan_id"], "apk_name": s["apk_name"],
            "package_name": s.get("package_name", ""),
            "source": s.get("source", "upload"),
            "bundle_type": s.get("bundle_type", "apk"),
            "status": s["status"], "created_at": s["created_at"],
            "progress": round((done / total) * 100) if total > 0 else 0,
            "effort_job_id": s.get("effort_job_id"),
        })
    return jsonify(scan_list)


@app.route("/api/scans/<scan_id>")
def get_scan(scan_id):
    scan = scans.get(scan_id)
    if not scan:
        return jsonify({"error": "Scan not found"}), 404
    return jsonify({
        "scan_id": scan["scan_id"], "apk_name": scan["apk_name"],
        "apk_path": scan["apk_path"], "decompiled_path": scan["decompiled_path"],
        "package_name": scan.get("package_name", ""),
        "source": scan.get("source", "upload"),
        "bundle_type": scan.get("bundle_type", "apk"),
        "status": scan["status"], "created_at": scan["created_at"],
        "updated_at": scan["updated_at"], "workflows": scan["workflows"],
        "results_available": list(scan.get("results", {}).keys()),
        "effort_job_id": scan.get("effort_job_id"),
    })


@app.route("/api/scans/<scan_id>/results")
def get_scan_results(scan_id):
    scan = scans.get(scan_id)
    if not scan:
        return jsonify({"error": "Scan not found"}), 404
    results = scan.get("results", {})
    logger.info(f"[SERVE] results  scan={scan_id}  workflows={list(results.keys())}")
    return jsonify(results)


@app.route("/api/scans/<scan_id>/results/<workflow_id>")
def get_workflow_result(scan_id, workflow_id):
    scan = scans.get(scan_id)
    if not scan:
        return jsonify({"error": "Scan not found"}), 404
    result = scan.get("results", {}).get(workflow_id)
    if not result:
        logger.info(f"[SERVE] result NOT ready  scan={scan_id}  wf={workflow_id}")
        return jsonify({"error": "Result not available yet"}), 404
    size = len(json.dumps(result))
    logger.info(f"[SERVE] result  scan={scan_id}  wf={workflow_id}  size={size}B")
    return jsonify(result)


@app.route("/api/scans/<scan_id>/components")
def get_component_analysis(scan_id):
    if not re.match(r'^[a-zA-Z0-9_.\-]+$', scan_id):
        return jsonify({"error": "Invalid scan_id"}), 400
    aggregated = aggregate_component_findings(scan_id)
    if not aggregated:
        return jsonify({"error": "Component analysis data not found"}), 404
    logger.info(
        f"[SERVE] components  scan={scan_id}  total={aggregated.get('total_findings', '?')}  "
        f"by_type={ {k: v['count'] for k, v in aggregated.get('by_component_type', {}).items()} }"
    )
    return jsonify(aggregated)


@app.route("/api/scans/<scan_id>/components/<component_type>")
def get_component_by_type(scan_id, component_type):
    if not re.match(r'^[a-zA-Z0-9_.\-]+$', scan_id):
        return jsonify({"error": "Invalid scan_id"}), 400
    if component_type not in ["activity", "service", "receiver", "provider"]:
        return jsonify({"error": "Invalid component_type"}), 400
    findings_file = Path(DATA_DIR) / scan_id / f"findings_{component_type}.json"
    if not findings_file.exists():
        logger.info(f"[SERVE] component NOT found  scan={scan_id}  type={component_type}")
        return jsonify({"error": f"No findings for {component_type}"}), 404
    try:
        with open(findings_file) as f:
            data = json.load(f)
        findings = data if isinstance(data, list) else (
            data.get("data", [data]) if isinstance(data, dict) else [data]
        )
        if isinstance(findings, dict):
            findings = [findings]
        logger.info(f"[SERVE] component  scan={scan_id}  type={component_type}  count={len(findings)}")
        return jsonify({"component_type": component_type, "count": len(findings), "findings": findings})
    except Exception as e:
        logger.error(f"[SERVE] component error  scan={scan_id}  type={component_type}  error={e}")
        return jsonify({"error": str(e)}), 500


# ─── SSE Stream ──────────────────────────────────────────────────────────────

@app.route("/api/scans/<scan_id>/stream")
def scan_stream(scan_id):
    if scan_id not in scans:
        return jsonify({"error": "Scan not found"}), 404

    def generate():
        ev_store = scan_events.get(scan_id)
        if ev_store is None:
            return
        scan = scans.get(scan_id, {})
        yield f"data: {json.dumps({'type': 'scan_state', 'scan_id': scan_id, 'status': scan.get('status'), 'workflows': scan.get('workflows', {})})}\n\n"

        if scan.get("status") in ("completed", "error", "cancelled"):
            yield f"data: {json.dumps({'type': 'scan_complete', 'scan_id': scan_id, 'status': scan['status']})}\n\n"
            return

        seen = 0
        while True:
            with ev_store["cond"]:
                notified = ev_store["cond"].wait_for(
                    lambda: len(ev_store["events"]) > seen,
                    timeout=30
                )
                if notified:
                    new_events = ev_store["events"][seen:]
                    seen = len(ev_store["events"])
                else:
                    new_events = []

            if not new_events:
                current = scans.get(scan_id, {}).get("status")
                if current in ("completed", "error", "cancelled"):
                    yield f"data: {json.dumps({'type': 'scan_complete', 'scan_id': scan_id, 'status': current})}\n\n"
                    return
                yield ": keepalive\n\n"
            else:
                for event in new_events:
                    yield f"data: {json.dumps(event)}\n\n"
                    scan_status = event.get("scan_status")
                    if event.get("type") == "scan_complete" or scan_status in ("completed", "error", "cancelled"):
                        return

    return Response(stream_with_context(generate()), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


# ─── Report Serving & Generation ─────────────────────────────────────────────

@app.route("/api/scans/<scan_id>/report/<report_name>")
def serve_report(scan_id, report_name):
    if not re.match(r'^[a-zA-Z0-9_.\-]+$', scan_id) or not re.match(r'^[a-zA-Z0-9_.\-]+$', report_name):
        return jsonify({"error": "Invalid input"}), 400
    report_dir = os.path.join(DATA_DIR, scan_id)
    html_filename = f"{report_name}_report.html"
    if os.path.exists(os.path.join(report_dir, html_filename)):
        return send_from_directory(report_dir, html_filename, mimetype="text/html")
    return jsonify({"error": "Report not found"}), 404


@app.route("/api/scans/<scan_id>/report/consolidated")
def serve_consolidated_report(scan_id):
    if not re.match(r'^[a-zA-Z0-9_.\-]+$', scan_id):
        return jsonify({"error": "Invalid scan_id"}), 400
    report_dir = os.path.join(DATA_DIR, scan_id)
    if os.path.exists(os.path.join(report_dir, "consolidated_report.html")):
        return send_from_directory(report_dir, "consolidated_report.html", mimetype="text/html")
    return jsonify({"error": "Consolidated report not found"}), 404


@app.route("/api/scans/<scan_id>/generate-report/<workflow_id>", methods=["POST"])
def generate_workflow_report(scan_id, workflow_id):
    # Reports auto-generate on completion; this endpoint stays for manual regeneration
    # and delegates to the shared builder used by the auto path.
    if not re.match(r'^[a-zA-Z0-9_.\-]+$', scan_id) or not re.match(r'^[a-zA-Z0-9_.\-]+$', workflow_id):
        return jsonify({"error": "Invalid input"}), 400
    if scan_id not in scans:
        return jsonify({"error": "Scan not found"}), 404
    if _build_workflow_report(scan_id, workflow_id):
        return jsonify({"status": "ok", "report_url": f"/api/scans/{scan_id}/report/{workflow_id}"})
    return jsonify({"error": f"No report could be generated for {workflow_id}"}), 404


@app.route("/api/scans/<scan_id>/generate-consolidated-report", methods=["POST"])
def generate_scan_consolidated_report(scan_id):
    if not re.match(r'^[a-zA-Z0-9_.\-]+$', scan_id):
        return jsonify({"error": "Invalid scan_id"}), 400
    if scan_id not in scans:
        return jsonify({"error": "Scan not found"}), 404
    if _build_consolidated_report(scan_id):
        return jsonify({"status": "ok", "report_url": f"/api/scans/{scan_id}/report/consolidated"})
    return jsonify({"error": "No findings available"}), 404


# ─── n8n API Proxy ──────────────────────────────────────────────────────────


@app.route("/api/n8n/executions")
def n8n_list_executions():
    limit = request.args.get("limit", 50)
    status = request.args.get("status", "")
    workflow_id = request.args.get("workflowId", "")
    params = {"limit": limit, "includeData": "false"}
    if status:
        params["status"] = status
    if workflow_id:
        params["workflowId"] = workflow_id
    try:
        resp = http_session.get(
            f"{N8N_API_BASE}/executions",
            headers=N8N_HEADERS(),
            params=params,
            timeout=15,
        )
        return jsonify(resp.json()), resp.status_code
    except Exception as e:
        logger.error(f"[N8N] executions fetch failed: {e}")
        return jsonify({"error": str(e)}), 502


@app.route("/api/n8n/executions/<exec_id>")
def n8n_execution_detail(exec_id):
    if not re.match(r'^[a-zA-Z0-9_.\-]+$', exec_id):
        return jsonify({"error": "Invalid execution ID"}), 400
    try:
        resp = http_session.get(
            f"{N8N_API_BASE}/executions/{exec_id}",
            headers=N8N_HEADERS(),
            params={"includeData": "true"},
            timeout=15,
        )
        return jsonify(resp.json()), resp.status_code
    except Exception as e:
        return jsonify({"error": str(e)}), 502


@app.route("/api/firebase-verify")
def firebase_verify():
    proj = request.args.get("proj", "")
    if not proj or not re.match(r'^[a-zA-Z0-9\-_.]+$', proj):
        return jsonify({"error": "Invalid project ID"}), 400
    try:
        resp = http_session.get(f"{N8N_BASE}/{N8N_MODE}/firebase-mailverification?proj={proj}", timeout=30)
        return jsonify(resp.json()), resp.status_code
    except Exception as e:
        return jsonify({"error": str(e)}), 502


# ─── Startup ─────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    os.makedirs(APK_DIR, exist_ok=True)
    os.makedirs(DATA_DIR, exist_ok=True)
    os.makedirs(EFFORT_DIR, exist_ok=True)
    _load_scans()
    _load_effort_jobs()
    logger.info(f"Loaded {len(scans)} scans, {len(effort_jobs)} effort jobs")
    logger.info(f"Upload formats: {ALLOWED_EXTENSIONS}")
    app.config["MAX_CONTENT_LENGTH"] = MAX_APK_SIZE
    app.run(host="0.0.0.0", port=9999, threaded=True)