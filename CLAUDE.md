# Flask Server — Mobile Tower

## What this project is

A Flask-based orchestration server that sits between a frontend UI and n8n workflows for automated Android APK security scanning. It handles APK ingestion (upload or package download), triggers n8n analysis workflows, tracks scan state, and serves results.

## Project structure

```
app.py                    — Main Flask server (all routes, state, orchestration)
framework_normalizer.py   — Normalizes n8n workflow output into consistent format
report_generator.py       — Generates HTML reports from scan results
static/index.html         — Main scan UI (upload, scan status, results)
static/admin.html         — Admin panel (trigger/re-trigger workflows, acquire packages, delete scans)
```

## Key directories (on the host)

| Path | Purpose |
|---|---|
| `/home/payatu/apks/` | APK files and decompiled sources. Package-sourced scans live in `apks/{pkg_dir}/` |
| `/home/payatu/n8n_persistant_data/` | Per-scan metadata (`{scan_id}/meta.json`), results, findings JSON |
| `/home/payatu/n8n_persistant_data/_effort_estimations/` | Effort estimation job files |

## Configuration (top of app.py)

| Variable | Default | Env override |
|---|---|---|
| `APK_DIR` | `/home/payatu/apks` | — |
| `DATA_DIR` | `/home/payatu/n8n_persistant_data` | — |
| `N8N_BASE` | `https://n8n.payatu.sh` | `N8N_BASE` |
| `N8N_MODE` | `webhook` | `N8N_MODE` |
| `CALLBACK_BASE` | `http://100.79.125.114:9999` | `CALLBACK_BASE` |

## Workflows

Defined in the `WORKFLOWS` dict in `app.py`. Each entry maps a workflow ID to its n8n webhook path, label, and optional flags.

### Flask WORKFLOWS dict

```python
WORKFLOWS = {
    "secret_scan":        {"path": "secret-scan",        "label": "Secret Scanning"},
    "framework_based":    {"path": "framework-based",     "label": "Framework Detection"},
    "mobsf_scan":         {"path": "mobsf-trigger",       "label": "MobSF Analysis",     "timeout": 1200},
    "component_analysis": {"path": "component-analysis",  "label": "Component Analysis"},
    "activity":           {"path": "activity-agent",      "label": "Activity Agent",      "parent": "component_analysis"},
    "service":            {"path": "service-agent",       "label": "Service Agent",       "parent": "component_analysis"},
    "receiver":           {"path": "receiver-agent",      "label": "Receiver Agent",      "parent": "component_analysis"},
    "provider":           {"path": "provider-agent",      "label": "Provider Agent",      "parent": "component_analysis"},
    "rasp_ssl":           {"path": "rasp-trigger",        "label": "RASP + SSL Pinning",  "timeout": 1200},
    "deeplink_scan":      {"path": "deeplink-analysis",   "label": "Deeplink Analysis"},
}
```

- `"timeout": 1200` — overrides the default 5-minute webhook wait (`mobsf_scan`, `rasp_ssl`)
- `"parent": "component_analysis"` — marks a workflow as a sub-workflow (not directly triggerable from Flask)

### Published n8n Workflows (active)

| n8n Workflow Name | n8n ID | Webhook Path | Flask Key | Notes |
|---|---|---|---|---|
| Mobile Tower - Secret Scan | `J4H1MCKmKyx6u42u9l3Na` | `secret-scan` | `secret_scan` | Synchronous |
| Mobile Tower - Framework Based | `SalPqEbhX2QUxcivR-7xY` | `framework-based` | `framework_based` | Synchronous |
| Mobile Tower - Mobsf Scan | `gMdtDWy3BjZvKB1V` | `mobsf-trigger` | `mobsf_scan` | Synchronous, 20-min timeout |
| Mobile Tower - Manifest Analysis | `wn87XTezn3eOuDMq13MVc` | `manifest-analysis` | — | Active, see note below |
| Mobile Tower - RASP DETECTION | `pSwFgr_IpR-zGy0ty35d_` | `rasp-trigger` | `rasp_ssl` | Synchronous, 20-min timeout |
| Mobile Tower - DeepLink | `loNSkdzZysRq6Wvs` | `deeplink-analysis` | `deeplink_scan` | Synchronous |
| Mobile Tower - Effort Estimation | `FKWJI7XbNfUgdg9l` | `effort-estimation` | — | **Async** (see below) |
| Mobile Tower - Firebase Email Verification | `gU7ujeg4QjadKvUy-78Tr` | (webhook) | — | Standalone Gmail check, not in scan lifecycle |

> **Discrepancy:** The active Manifest Analysis workflow uses webhook path `manifest-analysis`, but the Flask WORKFLOWS dict maps `component_analysis` to `component-analysis`. Flask currently triggers the old sub-workflow architecture (activity-agent, service-agent, etc.). The Manifest Analysis n8n workflow (`manifest-analysis`) embeds all four component agents internally and is not yet wired into the Flask WORKFLOWS dict.

### Webhook payload (common fields)

All scan workflows receive a POST body with:
```json
{
  "decompiled_path": "/home/payatu/apks/{dir}/",
  "apk_path": "/home/payatu/apks/{dir}/{file}.apk",
  "apk_name": "{file}.apk",
  "scan_id": "{scan_id}",
  "callback_url": "http://100.79.125.114:9999/api/callback"
}
```

MobSF only requires `apk_path`, `apk_name`, `scan_id`, `callback_url`.

### n8n webhook response model

n8n webhooks respond **synchronously** — Flask waits for the full response. Results come back in the HTTP response body. `mobsf_scan` and `rasp_ssl` have a 1200-second timeout override.

### Intermediate callbacks

Workflows with long-running steps POST intermediate progress updates to `callback_url` during execution (not just at the end). These are `CB:` nodes in n8n that call Flask's `/api/callback` with `{scan_id, workflow_id, status, message, progress}`. Flask updates the scan state in real time so the SSE stream shows live progress.

## Workflow details

### Secret Scan (`secret-scan`)

Runs 6 security scans in parallel via SSH, then merges and generates an HTML report:

| Sub-scan | Tool | What it finds |
|---|---|---|
| Firebase Misconfig | SSH script | Exposed Firebase endpoints |
| Nuclei Secret Scan | `nuclei` | Hardcoded secrets via templates |
| TruffleHog | `trufflehog` | Secrets in source code |
| Binary PII Scanner | SSH script | PII in native binaries |
| Binary Strings Grep | `grep` | Interesting strings in `.so` files |
| URL Extract from Binaries | SSH script | URLs embedded in native binaries |

Flow: Webhook → Validate → CB:Started → [6 parallel SSH scans] → Merge → Aggregate → CB:Aggregated → Generate HTML Report → CB:Done → Respond

### Framework Based (`framework-based`)

Detects the APK framework via SSH, then routes to framework-specific analysis:

| Framework detected | Analysis path |
|---|---|
| **Native** | Responds immediately (callback only) |
| **React Native** | Finds JS bundle → detects engine (Hermes/plain JS) → decompiles → 9 parallel scans (native modules, AsyncStorage, secrets, URLs, JSluice secrets, JSluice URLs, source maps, TruffleHog, Nuclei) |
| **Cordova** | 7 parallel AI agents (OpenRouter LLM + MCP/JADX tool): JS Injection/XSS→RCE, config.xml hardening, plugin security, WebView config, CSP, navigation whitelist, local storage |
| Flutter / Xamarin / other | Responds immediately (callback only) |

React Native uses JSluice for advanced JS secret/URL extraction. Cordova analysis uses LangChain agents with MCP Client tools backed by JADX.

### MobSF Scan (`mobsf-trigger`)

Uploads APK to MobSF and fetches the JSON report via SSH-executed `curl` commands:

1. Upload APK → get file hash
2. Trigger scan with hash
3. Fetch JSON report
4. Format and return report

MobSF runs at `http://100.79.125.114:8000`. All MobSF API calls are made via SSH on credential `SSH_MT_onprem`.

### Manifest Analysis (`manifest-analysis`)

Retrieves `AndroidManifest.xml` via SSH, then runs 4 parallel AI agents (one each for Activities, Services, Receivers, Providers). Each agent:
- LLM: OpenRouter
- Tool: MCP Client (JADX code access)
- Memory: buffer window

Outputs merge → aggregate → validate → generate HTML report (saved via SSH) → respond.

> Note: This workflow is active in n8n but not yet connected to the Flask WORKFLOWS dict (see discrepancy note above).

### RASP Detection (`rasp-trigger`)

1. Decompile APK with `apktool` (outputs to `{decompiled_path}_apktool`). Falls back to the JADX `decompiled_path` if apktool fails.
2. Run in parallel: SSL Pinning Check (`/home/payatu/Tools/SSLPinDetect/sslpindetect.py`) and RASP Detection Scan (`/home/payatu/Tools/RASP_detections.py`)
3. Merge results → AI cleaning via OpenRouter (`anthropic/claude-opus-4.6`) to remove false positives
4. Aggregate report with RASP level: NONE / WEAK / MODERATE / STRONG

RASP checks: root detection, emulator detection, debug detection, Frida detection, integrity checks.

### DeepLink Analysis (`deeplink-analysis`)

1. Run deeplink scanner via SSH → parse raw output
2. LangChain AI agent (OpenAI model + memory + JADX MCP tool) performs deep analysis
3. Validate & merge AI output with scanner findings
4. Generate HTML report → save via SSH → mark complete → respond

Uses OpenAI (not OpenRouter) for the DeepLink analysis agent.

### Effort Estimation (`effort-estimation`)

**Async workflow** — responds immediately with 202 Accepted, then processes in background and POSTs results back to Flask via callback.

Two entry paths:
- **Skip path** (APK already on disk): Use provided `apk_path` and `decompiled_path`
- **Download path**: Download APK/XAPK via SSH, handle XAPK extraction, split APK bundle, or plain APK

Then: Detect framework → optionally run JADX → extract URLs per framework:

| Framework | URL extraction method |
|---|---|
| Flutter | Strings from `.so` files |
| React Native | Parse JS bundle |
| Cordova | Scan `www/` directory |
| Xamarin | Extract from DLLs |
| Native | JADX + `.so` + XML |

Results normalized → POSTed to `Callback to Flask` endpoint.

### Firebase Email Verification

Standalone webhook — checks Gmail inbox for Firebase verification emails and returns found messages. Not part of the main scan lifecycle; called independently when needed.

## APK acquisition (gplaydl)

Package downloads use `gplaydl`. Auth tokens are cached at `~/.config/gplaydl/auth-arm64.json`.

One-time setup:
```bash
pip install gplaydl
gplaydl auth
```

Downloads use `--no-splits --no-extras` to get only the base APK. Downloaded files are saved to `APK_DIR/{package_name_with_dots_as_underscores}/`.

## Scan lifecycle

1. APK uploaded or package acquired → `new_scan()` creates entry in `scans` dict and persists to `DATA_DIR/{scan_id}/meta.json`
2. `trigger_all_workflows()` fires each non-parent workflow in a background thread via `fire_webhook()`
3. n8n completes and returns result in HTTP response → `update_workflow()` marks it completed
4. Frontend polls `/api/scans/{scan_id}` or uses SSE stream `/api/scans/{scan_id}/stream`

## Key API routes

| Method | Route | Purpose |
|---|---|---|
| `POST` | `/upload` | Upload APK file |
| `POST` | `/acquire` | Download APK by package name (async, poll status) |
| `GET` | `/api/acquire/{id}/status` | Poll acquisition progress |
| `GET` | `/api/scans` | List all scans |
| `GET` | `/api/scans/{id}` | Get scan detail |
| `DELETE` | `/api/scans/{id}` | Delete scan + APK files + n8n data |
| `POST` | `/api/trigger/{scan_id}/{workflow_id}` | Trigger specific workflow (or `all`) |
| `POST` | `/api/scans/{id}/cancel` | Cancel running workflows |
| `POST` | `/api/scans/{id}/complete` | Force-complete all pending workflows |
| `POST` | `/api/callback` | n8n posts intermediate/final results here |
| `GET` | `/api/scans/{id}/stream` | SSE stream for live updates |
| `POST` | `/api/effort-estimation` | Synchronous effort estimation (blocks until done) |
| `POST` | `/api/effort-estimation/async` | Async effort estimation (returns job_id) |
| `GET` | `/api/effort-estimation/status/{job_id}` | Poll async effort estimation status |
| `POST` | `/api/effort-estimation/callback/{job_id}` | n8n posts effort estimation results here |
| `GET` | `/api/effort-estimations` | List all effort estimation jobs |

## In-memory state

Four global dicts hold runtime state. On server restart they are rehydrated from `DATA_DIR`:

- `scans` — all scan objects
- `scan_events` — SSE event queues per scan
- `effort_jobs` — effort estimation jobs
- `acquire_jobs` — package acquisition jobs (not persisted, lost on restart)

## Background threading model

All long-running operations (webhook calls, JADX decompilation, package downloads) run in **daemon threads**. The Flask route returns immediately and the frontend polls for status. There is no job queue — threads are fire-and-forget.

## AI/LLM integration in workflows

Several workflows use LangChain-style AI agents within n8n:

| Workflow | Model provider | Agent type | MCP tool |
|---|---|---|---|
| Framework Based (Cordova) | OpenRouter | Multi-agent (7 parallel) | JADX MCP |
| Manifest Analysis | OpenRouter | Multi-agent (4 parallel) | JADX MCP |
| DeepLink | OpenAI | Single agent | JADX MCP |
| RASP Detection | OpenRouter (`claude-opus-4.6`) | LLM chain (false positive removal) | None |

Agents use a window memory buffer and can read JADX-decompiled source via the MCP Client tool.

## Admin page behaviour

- Loads scan list from `/api/scans` on page open (dropdown, newest first)
- No auto-polling or SSE — all updates are manual via the **↻ Refresh** button
- **✕ Delete Scan** removes n8n data dir + APK dir (package source: whole package dir; upload source: APK file + decompiled dir)
- **Acquire Package** section triggers `gplaydl` download, polls step progress, auto-loads scan when done

## Tools used

| Tool | Purpose | Used by |
|---|---|---|
| **JADX** | APK decompilation to Java source (`jadx` CLI, `jadx-gui` for GUI) | Flask pre-scan, Effort Estimation, MCP tool |
| **apktool** | APK decompilation to smali (for RASP/SSL analysis) | RASP Detection workflow |
| **MobSF** | Static analysis platform at `http://100.79.125.114:8000` | MobSF Scan workflow (via SSH curl) |
| **Nuclei** | Secret scanning with templates | Secret Scan, Framework Based (RN) |
| **TruffleHog** | Secret detection in source code | Secret Scan, Framework Based (RN) |
| **JSluice** | JavaScript secrets and URL extraction | Framework Based (React Native) |
| **SSLPinDetect** | SSL pinning detection script at `/home/payatu/Tools/SSLPinDetect/` | RASP Detection |
| **RASP_detections.py** | RASP mechanism detection at `/home/payatu/Tools/` | RASP Detection |
| **gplaydl** | APK download from Google Play by package name | Flask acquire, Effort Estimation |
| **n8n** | Workflow automation (self-hosted at `n8n.payatu.sh`) | All workflows |

All n8n SSH nodes use the credential named `SSH_MT_onprem`.
