"""
Professional Report Generator for Mobile Tower Security Scanner
Generates beautiful HTML reports from JSON findings data
"""

import json
from datetime import datetime
from pathlib import Path
from collections import defaultdict
from typing import Dict, List, Any

SEVERITY_COLORS = {
    'CRITICAL': {'bg': '#fee2e2', 'text': '#991b1b', 'border': '#dc2626', 'gradient': 'linear-gradient(135deg,#7f1d1d 0%,#991b1b 50%,#dc2626 100%)'},
    'HIGH': {'bg': '#ffedd5', 'text': '#9a3412', 'border': '#ea580c', 'gradient': 'linear-gradient(135deg,#7c2d12 0%,#c2410c 50%,#ea580c 100%)'},
    'MEDIUM': {'bg': '#fef3c7', 'text': '#92400e', 'border': '#f59e0b', 'gradient': 'linear-gradient(135deg,#78350f 0%,#b45309 50%,#f59e0b 100%)'},
    'LOW': {'bg': '#dbeafe', 'text': '#1e3a8a', 'border': '#3b82f6', 'gradient': 'linear-gradient(135deg,#1e40af 0%,#2563eb 50%,#3b82f6 100%)'},
    'INFO': {'bg': '#e0e7ff', 'text': '#3730a3', 'border': '#6366f1', 'gradient': 'linear-gradient(135deg,#4338ca 0%,#5b21b6 50%,#6366f1 100%)'},
}

def escape_html(text: str) -> str:
    """Escape HTML special characters"""
    if not text:
        return ""
    return (str(text)
            .replace('&', '&amp;')
            .replace('<', '&lt;')
            .replace('>', '&gt;')
            .replace('"', '&quot;')
            .replace("'", '&#x27;'))

def format_code_block(code: str) -> str:
    """Format code with syntax highlighting-friendly structure"""
    if not code:
        return ""
    escaped = escape_html(code)
    return f'<div style="background:#0f172a;color:#e2e8f0;padding:16px;border-radius:6px;font-family:\'JetBrains Mono\',monospace;font-size:11px;line-height:1.7;overflow-x:auto;white-space:pre-wrap;word-break:break-all;border-left:3px solid #6366f1">{escaped}</div>'

def generate_summary_cards(findings: List[Dict]) -> str:
    """Generate executive summary cards"""
    severity_counts = defaultdict(int)
    category_counts = defaultdict(int)
    
    for f in findings:
        sev = f.get('severity', 'UNKNOWN').upper()
        severity_counts[sev] += 1
        cat = f.get('category', 'uncategorized')
        category_counts[cat] += 1
    
    cards_html = '<div style="display:flex;gap:10px;margin-bottom:10px;flex-wrap:wrap">'
    
    # Total findings
    cards_html += f'''
    <div style="background:#ffffff;border:1px solid #e2e8f0;border-radius:8px;padding:16px;text-align:center;flex:1;min-width:120px;box-shadow:0 1px 3px rgba(0,0,0,0.04)">
        <div style="font-size:26px;font-weight:800;color:#0f172a">{len(findings)}</div>
        <div style="font-size:10px;color:#64748b;margin-top:4px;font-weight:500">Total Findings</div>
    </div>
    '''
    
    # Severity counts
    for severity in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
        count = severity_counts.get(severity, 0)
        color = SEVERITY_COLORS.get(severity, {}).get('border', '#6b7280')
        cards_html += f'''
        <div style="background:#ffffff;border:1px solid #e2e8f0;border-radius:8px;padding:16px;text-align:center;flex:1;min-width:120px;box-shadow:0 1px 3px rgba(0,0,0,0.04)">
            <div style="font-size:26px;font-weight:800;color:{color}">{count}</div>
            <div style="font-size:10px;color:#64748b;margin-top:4px;font-weight:500">{severity.title()}</div>
        </div>
        '''
    
    cards_html += '</div>'
    return cards_html

def generate_category_breakdown(findings: List[Dict]) -> str:
    """Generate category breakdown section"""
    category_counts = defaultdict(int)
    for f in findings:
        cat = f.get('category', 'uncategorized')
        category_counts[cat] += 1
    
    if not category_counts:
        return ""
    
    html = '<div style="margin-top:20px;background:#ffffff;border:1px solid #e2e8f0;border-radius:8px;padding:20px">'
    html += '<div style="font-size:13px;font-weight:700;color:#1e293b;margin-bottom:12px">Findings by Category</div>'
    html += '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:10px">'
    
    for category, count in sorted(category_counts.items(), key=lambda x: -x[1]):
        html += f'''
        <div style="padding:10px 14px;background:#f8fafc;border-radius:6px;border-left:3px solid #6366f1">
            <div style="font-size:11px;color:#64748b;font-weight:600;text-transform:uppercase">{escape_html(category)}</div>
            <div style="font-size:18px;font-weight:700;color:#0f172a;margin-top:2px">{count}</div>
        </div>
        '''
    
    html += '</div></div>'
    return html

def generate_finding_card(finding: Dict, index: int) -> str:
    """Generate HTML for a single finding card"""
    severity = finding.get('severity', 'UNKNOWN').upper()
    colors = SEVERITY_COLORS.get(severity, SEVERITY_COLORS['INFO'])
    
    title = escape_html(finding.get('title', f'Finding #{index + 1}'))
    vuln_id = escape_html(finding.get('vuln_id', ''))
    description = escape_html(finding.get('description', 'No description available'))
    component = escape_html(finding.get('component', ''))
    method = escape_html(finding.get('method', ''))
    category = escape_html(finding.get('category', ''))
    cwe = escape_html(finding.get('cwe', ''))
    confidence = escape_html(finding.get('confidence', ''))
    
    evidence = finding.get('evidence', '')
    data_flow = finding.get('data_flow', '')
    attack_scenario = finding.get('attack_scenario', '')
    poc = finding.get('poc', '')
    remediation = finding.get('remediation', '')
    
    # Model/Alias info
    model_info = ''
    if finding.get('model') or finding.get('alias'):
        alias = finding.get('alias', finding.get('model', ''))
        model_info = f'<div style="display:inline-block;padding:3px 8px;background:#e0e7ff;border:1px solid #c7d2fe;border-radius:4px;font-family:monospace;font-size:10px;color:#4338ca;margin-left:8px">{escape_html(alias)}</div>'
    
    # Metadata badges
    badges = ''
    if category:
        badges += f'<span style="display:inline-block;padding:3px 8px;background:#f1f5f9;border-radius:4px;font-size:10px;font-weight:600;color:#475569;margin-right:6px">{category}</span>'
    if cwe:
        badges += f'<span style="display:inline-block;padding:3px 8px;background:#f1f5f9;border-radius:4px;font-size:10px;font-weight:600;color:#475569;margin-right:6px">{cwe}</span>'
    if confidence:
        badges += f'<span style="display:inline-block;padding:3px 8px;background:#f1f5f9;border-radius:4px;font-size:10px;font-weight:600;color:#475569;margin-right:6px">Confidence: {confidence}</span>'
    
    html = f'''
    <div style="background:#ffffff;border:1px solid #e2e8f0;border-left:4px solid {colors['border']};border-radius:8px;padding:24px;margin-bottom:20px;box-shadow:0 1px 3px rgba(0,0,0,0.04);page-break-inside:avoid">
        <div style="display:flex;justify-content:space-between;align-items:start;margin-bottom:16px">
            <div style="flex:1">
                <div style="font-size:16px;font-weight:700;color:#0f172a;margin-bottom:6px">{title}</div>
                {f'<div style="font-size:11px;font-family:monospace;color:#64748b;margin-bottom:8px">ID: {vuln_id}</div>' if vuln_id else ''}
                <div style="margin-top:8px">{badges}</div>
            </div>
            <div style="display:flex;align-items:center;gap:8px">
                <span style="padding:6px 14px;background:{colors['bg']};color:{colors['text']};border-radius:20px;font-size:11px;font-weight:700;text-transform:uppercase;white-space:nowrap">{severity}</span>
                {model_info}
            </div>
        </div>
    '''
    
    # Component info
    if component:
        html += f'''
        <div style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:6px;padding:12px;margin-bottom:16px">
            <div style="font-size:10px;font-weight:700;color:#64748b;text-transform:uppercase;letter-spacing:0.5px;margin-bottom:6px">Component</div>
            <div style="font-family:monospace;font-size:11px;color:#0f172a;word-break:break-all">{component}</div>
            {f'<div style="font-family:monospace;font-size:11px;color:#64748b;margin-top:4px">→ {method}</div>' if method else ''}
        </div>
        '''
    
    # Description
    html += f'''
    <div style="margin-bottom:16px">
        <div style="font-size:11px;font-weight:700;color:#6366f1;text-transform:uppercase;letter-spacing:0.5px;margin-bottom:8px">Description</div>
        <div style="font-size:13px;color:#334155;line-height:1.7">{description}</div>
    </div>
    '''
    
    # Evidence
    if evidence:
        html += f'''
        <div style="margin-bottom:16px">
            <div style="font-size:11px;font-weight:700;color:#6366f1;text-transform:uppercase;letter-spacing:0.5px;margin-bottom:8px">Evidence</div>
            {format_code_block(evidence)}
        </div>
        '''
    
    # Data Flow
    if data_flow:
        # Format data flow with arrows
        flow_parts = data_flow.split('→')
        formatted_flow = '<div style="display:flex;flex-wrap:wrap;gap:6px;align-items:center">'
        for i, part in enumerate(flow_parts):
            formatted_flow += f'<span style="padding:4px 10px;background:#e0e7ff;border-radius:4px;font-family:monospace;font-size:11px;color:#4338ca">{escape_html(part.strip())}</span>'
            if i < len(flow_parts) - 1:
                formatted_flow += '<span style="color:#64748b;font-weight:700">→</span>'
        formatted_flow += '</div>'
        
        html += f'''
        <div style="margin-bottom:16px">
            <div style="font-size:11px;font-weight:700;color:#6366f1;text-transform:uppercase;letter-spacing:0.5px;margin-bottom:8px">Data Flow</div>
            {formatted_flow}
        </div>
        '''
    
    # Attack Scenario
    if attack_scenario:
        html += f'''
        <div style="margin-bottom:16px">
            <div style="font-size:11px;font-weight:700;color:#6366f1;text-transform:uppercase;letter-spacing:0.5px;margin-bottom:8px">Attack Scenario</div>
            <div style="font-size:12px;color:#334155;line-height:1.7;background:#fef3c7;border-left:3px solid #f59e0b;padding:12px;border-radius:4px">{escape_html(attack_scenario)}</div>
        </div>
        '''
    
    # Proof of Concept
    if poc:
        html += f'''
        <div style="margin-bottom:16px">
            <div style="font-size:11px;font-weight:700;color:#6366f1;text-transform:uppercase;letter-spacing:0.5px;margin-bottom:8px">Proof of Concept</div>
            {format_code_block(poc)}
        </div>
        '''
    
    # Remediation
    if remediation:
        html += f'''
        <div style="margin-bottom:0">
            <div style="font-size:11px;font-weight:700;color:#10b981;text-transform:uppercase;letter-spacing:0.5px;margin-bottom:8px">Remediation</div>
            <div style="font-size:12px;color:#334155;line-height:1.7;background:#d1fae5;border-left:3px solid #10b981;padding:12px;border-radius:4px">{escape_html(remediation)}</div>
        </div>
        '''
    
    html += '</div>'
    return html


def generate_rasp_ssl_report(scan_id: str, apk_name: str, rasp_data: Dict) -> str:
    """Generate specialized report for RASP/SSL scan results"""
    
    data = rasp_data.get('data', rasp_data)
    summary = data.get('summary', {})
    rasp = data.get('rasp', {})
    ssl = data.get('ssl_pinning', {})
    
    timestamp = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')
    
    # Determine overall status color
    ssl_enabled = summary.get('ssl_pinning_detected', False)
    rasp_level = summary.get('rasp_level', 'NONE')
    
    html = f'''<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>RASP & SSL Pinning Report - {escape_html(apk_name)}</title>
<link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;600;700&family=Space+Grotesk:wght@400;500;600;700&family=DM+Sans:wght@400;500;600;700&display=swap" rel="stylesheet">
<style>
:root {{
  --bg0: #0a0a0f;
  --bg1: #12121a;
  --bg2: #1a1a25;
  --bdr: #1e1e2e;
  --bdr2: #2d2d44;
  --t1: #e4e4ed;
  --t2: #8888a0;
  --t3: #55556a;
  --acc: #6366f1;
  --grn: #22c55e;
  --red: #ef4444;
  --org: #f59e0b;
  --mono: 'JetBrains Mono', monospace;
  --body: 'DM Sans', sans-serif;
  --head: 'Space Grotesk', sans-serif;
}}
* {{ box-sizing: border-box; margin: 0; padding: 0; }}
body {{ 
  background: var(--bg0);
  color: var(--t1);
  font-family: var(--body);
  padding: 36px;
  font-size: 14px;
  line-height: 1.6;
}}
@media print {{
  body {{ padding: 20px; background: white; color: black; }}
  .no-print {{ display: none !important; }}
}}
.btn {{
  position: fixed;
  top: 20px;
  right: 20px;
  padding: 10px 20px;
  background: var(--acc);
  color: white;
  border: none;
  border-radius: 8px;
  font-weight: 600;
  cursor: pointer;
  box-shadow: 0 4px 6px rgba(99, 102, 241, 0.3);
  z-index: 1000;
  font-family: var(--body);
  font-size: 13px;
}}
.btn:hover {{ background: #5558e6; }}
.hdr {{
  background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
  border-radius: 12px;
  padding: 28px 32px;
  margin-bottom: 28px;
  color: white;
  box-shadow: 0 4px 6px rgba(0,0,0,0.3);
}}
.hdr-grid {{
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  flex-wrap: wrap;
  gap: 20px;
}}
.hdr-l {{ flex: 1; min-width: 300px; }}
.hdr-label {{
  font-size: 10px;
  font-weight: 600;
  opacity: 0.7;
  letter-spacing: 1px;
  text-transform: uppercase;
  margin-bottom: 6px;
}}
.hdr-title {{
  font-size: 28px;
  font-weight: 800;
  margin-bottom: 8px;
  font-family: var(--head);
}}
.hdr-sub {{ font-size: 13px; opacity: 0.9; }}
.hdr-r {{ text-align: right; opacity: 0.9; }}
.hdr-meta {{
  font-size: 12px;
  font-family: var(--mono);
  margin-top: 4px;
}}
.status-grid {{
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
  gap: 20px;
  margin-bottom: 28px;
}}
.status-card {{
  background: var(--bg1);
  border: 1px solid var(--bdr);
  border-radius: 12px;
  padding: 24px;
  box-shadow: 0 2px 4px rgba(0,0,0,0.2);
}}
.status-label {{
  font-size: 11px;
  color: var(--t3);
  text-transform: uppercase;
  font-weight: 600;
  margin-bottom: 12px;
  font-family: var(--mono);
}}
.status-value {{
  font-size: 40px;
  font-weight: 800;
  margin-bottom: 8px;
}}
.status-sub {{ font-size: 12px; color: var(--t2); }}
.status-good {{ border-left: 4px solid var(--grn); }}
.status-good .status-value {{ color: var(--grn); }}
.status-bad {{ border-left: 4px solid var(--red); }}
.status-bad .status-value {{ color: var(--red); }}
.status-moderate {{ border-left: 4px solid var(--org); }}
.status-moderate .status-value {{ color: var(--org); }}
.section {{
  background: var(--bg1);
  border: 1px solid var(--bdr);
  border-radius: 12px;
  padding: 24px;
  margin-bottom: 20px;
  box-shadow: 0 2px 4px rgba(0,0,0,0.2);
}}
.section-title {{
  font-size: 16px;
  font-weight: 700;
  color: var(--t1);
  margin-bottom: 16px;
  font-family: var(--head);
}}
.checks-grid {{ display: grid; gap: 12px; }}
.check-item {{
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding: 14px 16px;
  background: var(--bg2);
  border-radius: 8px;
  border-left: 3px solid var(--bdr2);
}}
.check-item.enabled {{ border-left-color: var(--grn); }}
.check-name {{
  display: flex;
  flex-direction: column;
  gap: 4px;
}}
.check-label {{
  font-size: 13px;
  font-weight: 600;
  color: var(--t1);
}}
.check-count {{
  font-size: 11px;
  color: var(--t3);
}}
.check-status {{
  font-size: 24px;
  font-weight: 700;
}}
.check-status.enabled {{ color: var(--grn); }}
.check-status.disabled {{ color: var(--t3); }}
details {{
  margin-bottom: 16px;
  border: 1px solid var(--bdr);
  border-radius: 8px;
  padding: 12px;
  background: var(--bg2);
}}
summary {{
  font-size: 13px;
  font-weight: 600;
  color: var(--acc);
  cursor: pointer;
  padding: 6px 0;
}}
summary:hover {{ color: #5558e6; }}
.file-list {{
  margin-top: 12px;
  padding-left: 8px;
}}
.file-item {{
  font-size: 11px;
  font-family: var(--mono);
  color: var(--t2);
  padding: 6px 0;
  border-bottom: 1px solid var(--bdr);
}}
.footer {{
  margin-top: 40px;
  padding: 20px;
  background: var(--bg1);
  border-radius: 8px;
  text-align: center;
  border: 1px solid var(--bdr);
}}
.footer-text {{
  font-size: 11px;
  color: var(--t3);
}}
</style>
</head>
<body>

<button class="btn no-print" onclick="window.print()">Export PDF</button>

<div class="hdr">
  <div class="hdr-grid">
    <div class="hdr-l">
      <div class="hdr-label">Security Assessment Report</div>
      <div class="hdr-title">RASP & SSL Pinning Analysis</div>
      <div class="hdr-sub">{escape_html(apk_name)}</div>
    </div>
    <div class="hdr-r">
      <div class="hdr-label">Scan Timestamp</div>
      <div class="hdr-meta">{timestamp}</div>
      <div class="hdr-label" style="margin-top:12px">Scan ID</div>
      <div class="hdr-meta">{escape_html(scan_id)}</div>
    </div>
  </div>
</div>

<div class="status-grid">
  <div class="status-card {'status-good' if ssl_enabled else 'status-bad'}">
    <div class="status-label">SSL Pinning</div>
    <div class="status-value">{'ENABLED' if ssl_enabled else 'DISABLED'}</div>
    <div class="status-sub">{'Certificate pinning is active' if ssl_enabled else 'No certificate pinning detected'}</div>
  </div>
  
  <div class="status-card {'status-good' if rasp_level in ('STRONG','HIGH') else 'status-moderate' if rasp_level=='MODERATE' else 'status-bad'}">
    <div class="status-label">RASP Protection Level</div>
    <div class="status-value">{rasp_level}</div>
    <div class="status-sub">Score: {summary.get('rasp_score', 0)}/5 protections active</div>
  </div>
</div>

<div class="section">
  <div class="section-title">RASP Protection Checks</div>
  <div class="checks-grid">
'''
    
    # RASP Checks
    rasp_checks = summary.get('rasp_checks', {})
    check_labels = {
        'root_detection': 'Root Detection',
        'emulator_detection': 'Emulator Detection',
        'debug_detection': 'Debug Detection',
        'frida_detection': 'Frida Detection',
        'integrity_checks': 'Integrity Checks'
    }
    
    for check, enabled in rasp_checks.items():
        files = rasp.get(check, [])
        file_count = len(files) if isinstance(files, list) else 0
        
        html += f'''
    <div class="check-item {'enabled' if enabled else ''}">
      <div class="check-name">
        <div class="check-label">{check_labels.get(check, check.replace('_', ' ').title())}</div>
        {f'<div class="check-count">{file_count} file(s) with protection code</div>' if file_count > 0 else ''}
      </div>
      <div class="check-status {'enabled' if enabled else 'disabled'}">{'yes' if enabled else 'no'}</div>
    </div>
'''
    
    html += '''
  </div>
</div>
'''
    
    # File Locations
    if rasp:
        html += '''
<div class="section">
  <div class="section-title">Detection Code Locations</div>
'''
        
        for check, files in rasp.items():
            if isinstance(files, list) and len(files) > 0:
                html += f'''
  <details>
    <summary>{check.replace('_', ' ').upper()} ({len(files)} files)</summary>
    <div class="file-list">
'''
                for file_path in files[:15]:  # Limit to 15 files
                    short_path = file_path.replace('/home/payatu/apks/', '').replace('/sources/', '/')
                    html += f'      <div class="file-item">{escape_html(short_path)}</div>\n'
                
                if len(files) > 15:
                    html += f'      <div class="file-item" style="font-style:italic;color:var(--t3)">... and {len(files) - 15} more files</div>\n'
                
                html += '''
    </div>
  </details>
'''
        
        html += '</div>'
    
    html += f'''
<div class="footer">
  <div class="footer-text">
    Report generated by <strong>Mobile Tower</strong> Security Scanner<br>
    {timestamp}
  </div>
</div>

</body>
</html>'''
    
    return html

def _sev_class(severity: str) -> str:
    """Map a severity string to the dark-theme sev-* CSS class suffix."""
    s = (severity or 'INFO').upper()
    return s.lower() if s in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO') else 'info'


# Library/framework code paths where a "secret" match is almost always a constant,
# stub, or test artifact baked into a third-party dependency rather than the app's
# own leaked credential.
_LIBRARY_PATH_HINTS = (
    'io/grpc/', 'org/bouncycastle/', 'org/spongycastle/', 'org/conscrypt/',
    'conscrypt/', 'okhttp', 'okio/', 'sun/security/', 'javax/', 'org/apache/',
    'com/google/android/gms/', 'com/google/firebase/', 'androidx/', 'android/support/',
    'kotlin/', 'kotlinx/', 'org/json/', 'com/squareup/', 'retrofit2/',
)

# Email domains that belong to libraries, specs, and toolchains — not the app's users.
_LIBRARY_EMAIL_DOMAINS = (
    'openssl.org', 'example.com', 'example.org', 'example.net', 'w3.org',
    'apache.org', 'android.com', 'googlesource.com', 'schemas.android.com',
    'bouncycastle.org', 'oracle.com', 'gnu.org', 'eclipse.org', 'json.org',
)

# PEM boundary markers — a "private key" finding whose value is only the header
# line (no base64 body) is a string constant, not embedded key material.
_PEM_MARKERS = (
    '-----BEGIN PRIVATE KEY-----', '-----BEGIN RSA PRIVATE KEY-----',
    '-----BEGIN EC PRIVATE KEY-----', '-----BEGIN OPENSSH PRIVATE KEY-----',
    '-----BEGIN DSA PRIVATE KEY-----', '-----BEGIN PGP PRIVATE KEY BLOCK-----',
    '-----BEGIN ENCRYPTED PRIVATE KEY-----',
)


def _is_pem_header_only(value: str) -> bool:
    """True if `value` is just a PEM boundary marker with no actual key body."""
    if not value:
        return False
    collapsed = ' '.join(str(value).split())
    # Strip any trailing END marker; what remains should be only a BEGIN header.
    for marker in _PEM_MARKERS:
        if collapsed == marker:
            return True
        # header + matching end marker, nothing in between
        end = marker.replace('BEGIN', 'END')
        if collapsed.replace(end, '').strip() == marker:
            return True
    # No base64 body line of meaningful length present.
    if collapsed.startswith('-----BEGIN') and len(collapsed) <= 64:
        return True
    return False


def _looks_like_google_api_key(value: str, provider: str) -> bool:
    """Google/Firebase Web API keys (AIza...) are app identifiers, not secrets."""
    prov = (provider or '').lower()
    return str(value or '').startswith('AIza') or 'firebase' in prov or 'google' in prov


def assess_secret_fp(secret: Dict) -> Dict:
    """Classify a secret finding's exploitability.

    Returns {'fp': bool, 'tag': str, 'reason': str} where `fp` marks a likely
    false positive (excluded from headline risk) and `tag` is a short label.
    Non-FP but low-exploitability items (e.g. Firebase web keys) get fp=False
    with an informational tag/reason instead.
    """
    value = str(secret.get('value', '') or '')
    provider = secret.get('provider', '') or ''
    locations = secret.get('sample_locations', []) or []
    loc_blob = ' '.join(str(l) for l in locations).lower()
    in_library = any(h in loc_blob for h in _LIBRARY_PATH_HINTS)

    # 1) PEM header with no key material — string constant, not a leaked key.
    if _is_pem_header_only(value):
        where = ' (library code)' if in_library else ''
        return {
            'fp': True,
            'tag': 'Likely False Positive',
            'reason': (
                'Only the PEM header line was matched — no private-key body is present, '
                'so this is a string constant' + where + ', not embedded key material. '
                'Confirm no base64 body follows before rotating.'
            ),
        }

    # 2) Google/Firebase Web API key — an identifier, not a confidential secret.
    if _looks_like_google_api_key(value, provider):
        return {
            'fp': False,
            'tag': 'Low Exploitability',
            'reason': (
                'Firebase/Google API keys are public client identifiers, not secret '
                'credentials — they are designed to ship in the app. Risk comes only '
                'from missing restrictions. Mitigate with Firebase App Check and '
                'package/SHA + API restrictions in Google Cloud Console rather than '
                'treating this as a leaked secret.'
            ),
        }

    # 3) Generic match sitting inside a third-party library path.
    if in_library and not secret.get('verified'):
        return {
            'fp': True,
            'tag': 'Likely False Positive',
            'reason': (
                'Match originates from third-party library code, not the application’s '
                'own sources — typically a bundled test fixture or constant. Verify '
                'before treating as an app-owned secret.'
            ),
        }

    return {'fp': False, 'tag': '', 'reason': ''}


def assess_pii_fp(category: str, value: str) -> Dict:
    """Classify a PII value. Flags library-artifact emails as false positives."""
    val = str(value or '')
    if category == 'emails':
        domain = val.rsplit('@', 1)[-1].lower() if '@' in val else ''
        if any(domain == d or domain.endswith('.' + d) for d in _LIBRARY_EMAIL_DOMAINS):
            return {
                'fp': True,
                'tag': 'Likely False Positive',
                'reason': (
                    f'`{escape_html(domain)}` is a library/toolchain domain, not a real '
                    'user address — this address is shipped inside a bundled dependency '
                    '(e.g. OpenSSL/BoringSSL) and is not PII belonging to the app.'
                ),
            }
    return {'fp': False, 'tag': '', 'reason': ''}


def generate_secret_scan_report(scan_id: str, apk_name: str, data: Dict) -> str:
    """Generate a specialized report for the structured secret-scan output.

    Expects the n8n secret-scan payload shape (the `data` object):
        {
          "exposed_endpoints": [{url, type, severity, notes}, ...],
          "firebase": {api_key, asset_links_public, linked_android_packages, project_exposed},
          "pii_exposure": {emails, jwt_tokens, pan_numbers, phone_numbers},
          "report": {overall_risk, scanned_at, target, summary: {critical, high, ...}},
          "secrets": [{id, category, provider, value, severity, occurrences,
                       sample_locations, remediation, verified}, ...],
          "top_risks": [{title, severity, impact, fix}, ...]
        }
    Accepts either the inner `data` dict or the full {data, received_at} wrapper.
    """

    # Accept the full callback wrapper as well as the bare data object
    if isinstance(data, dict) and 'data' in data and isinstance(data['data'], dict) \
            and any(k in data['data'] for k in ('secrets', 'exposed_endpoints', 'report', 'top_risks')):
        data = data['data']
    if not isinstance(data, dict):
        data = {}

    exposed_endpoints = data.get('exposed_endpoints', []) or []
    firebase = data.get('firebase', {}) or {}
    pii = data.get('pii_exposure', {}) or {}
    report = data.get('report', {}) or {}
    secrets = data.get('secrets', []) or []
    top_risks = data.get('top_risks', []) or []

    summary = report.get('summary', {}) or {}
    overall_risk = (report.get('overall_risk') or 'UNKNOWN').upper()
    target = report.get('target', '')
    scanned_at = report.get('scanned_at', '')
    timestamp = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')

    risk_class = _sev_class(overall_risk)

    # ── False-positive / exploitability triage ──
    # Annotate (never drop) each secret; count likely FPs so the headline risk
    # can be reported net of noise.
    for s in secrets:
        s['_assess'] = assess_secret_fp(s)
    fp_secrets = sum(1 for s in secrets if s['_assess']['fp'])
    lowexp_secrets = sum(1 for s in secrets if s['_assess']['tag'] == 'Low Exploitability')

    fp_pii = 0
    for cat_key in ('emails', 'phone_numbers', 'pan_numbers', 'jwt_tokens'):
        for v in (pii.get(cat_key) or []):
            if assess_pii_fp(cat_key, v)['fp']:
                fp_pii += 1

    total_fp = fp_secrets + fp_pii
    actionable_secrets = len(secrets) - fp_secrets

    html = f'''<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Secret Scan Report - {escape_html(apk_name)}</title>
<link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;600;700&family=Space+Grotesk:wght@400;500;600;700&family=DM+Sans:wght@400;500;600;700&display=swap" rel="stylesheet">
<style>
:root {{
  --bg0:#0a0a0f; --bg1:#12121a; --bg2:#1a1a25; --bdr:#1e1e2e; --bdr2:#2d2d44;
  --t1:#e4e4ed; --t2:#8888a0; --t3:#55556a;
  --acc:#6366f1; --grn:#22c55e; --red:#ef4444; --org:#f59e0b; --yel:#eab308; --cyn:#06b6d4;
  --mono:'JetBrains Mono',monospace; --body:'DM Sans',sans-serif; --head:'Space Grotesk',sans-serif;
}}
* {{ box-sizing:border-box; margin:0; padding:0; }}
body {{ background:var(--bg0); color:var(--t1); font-family:var(--body); padding:36px; font-size:14px; line-height:1.6; }}
@media print {{ body {{ padding:20px; background:white; color:black; }} .no-print {{ display:none !important; }} }}
.btn {{ position:fixed; top:20px; right:20px; padding:10px 20px; background:var(--acc); color:#fff; border:none; border-radius:8px; font-weight:600; cursor:pointer; box-shadow:0 4px 6px rgba(99,102,241,.3); z-index:1000; font-family:var(--body); font-size:13px; }}
.btn:hover {{ background:#5558e6; }}
.hdr {{ background:linear-gradient(135deg,#667eea 0%,#764ba2 100%); border-radius:12px; padding:28px 32px; margin-bottom:28px; color:#fff; box-shadow:0 4px 6px rgba(0,0,0,.3); }}
.hdr-grid {{ display:flex; justify-content:space-between; align-items:flex-start; flex-wrap:wrap; gap:20px; }}
.hdr-l {{ flex:1; min-width:300px; }}
.hdr-label {{ font-size:10px; font-weight:600; opacity:.7; letter-spacing:1px; text-transform:uppercase; margin-bottom:6px; }}
.hdr-title {{ font-size:28px; font-weight:800; margin-bottom:8px; font-family:var(--head); }}
.hdr-sub {{ font-size:13px; opacity:.9; }}
.hdr-r {{ text-align:right; opacity:.9; }}
.hdr-meta {{ font-size:12px; font-family:var(--mono); margin-top:4px; word-break:break-all; }}
.risk-banner {{ display:flex; align-items:center; gap:20px; border-radius:12px; padding:20px 28px; margin-bottom:28px; border:1px solid var(--bdr); }}
.risk-banner .lbl {{ font-size:11px; color:var(--t3); text-transform:uppercase; font-weight:600; font-family:var(--mono); margin-bottom:4px; }}
.risk-banner .val {{ font-size:34px; font-weight:800; }}
.risk-critical {{ background:rgba(239,68,68,.08); border-left:5px solid var(--red); }} .risk-critical .val {{ color:var(--red); }}
.risk-high {{ background:rgba(245,158,11,.08); border-left:5px solid var(--org); }} .risk-high .val {{ color:var(--org); }}
.risk-medium {{ background:rgba(234,179,8,.08); border-left:5px solid var(--yel); }} .risk-medium .val {{ color:var(--yel); }}
.risk-low {{ background:rgba(6,182,212,.08); border-left:5px solid var(--cyn); }} .risk-low .val {{ color:var(--cyn); }}
.risk-info {{ background:rgba(99,102,241,.08); border-left:5px solid var(--acc); }} .risk-info .val {{ color:var(--acc); }}
.summary {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(140px,1fr)); gap:16px; margin-bottom:28px; }}
.card {{ background:var(--bg1); border:1px solid var(--bdr); border-radius:12px; padding:18px; box-shadow:0 2px 4px rgba(0,0,0,.2); }}
.card-label {{ font-size:11px; color:var(--t3); text-transform:uppercase; font-weight:600; margin-bottom:8px; font-family:var(--mono); }}
.card-value {{ font-size:34px; font-weight:800; }}
.card-total .card-value {{ color:var(--t1); }}
.card-critical {{ border-left:4px solid var(--red); }} .card-critical .card-value {{ color:var(--red); }}
.card-high {{ border-left:4px solid var(--org); }} .card-high .card-value {{ color:var(--org); }}
.card-medium {{ border-left:4px solid var(--yel); }} .card-medium .card-value {{ color:var(--yel); }}
.card-low {{ border-left:4px solid var(--cyn); }} .card-low .card-value {{ color:var(--cyn); }}
.section {{ background:var(--bg1); border:1px solid var(--bdr); border-radius:12px; padding:24px; margin-bottom:20px; box-shadow:0 2px 4px rgba(0,0,0,.2); }}
.section-title {{ font-size:16px; font-weight:700; color:var(--t1); margin-bottom:16px; font-family:var(--head); display:flex; align-items:center; gap:8px; }}
.section-title .count {{ font-size:12px; color:var(--t3); font-family:var(--mono); font-weight:500; }}
.item {{ background:var(--bg2); border:1px solid var(--bdr); border-radius:8px; padding:18px; margin-bottom:14px; page-break-inside:avoid; }}
.item:last-child {{ margin-bottom:0; }}
.item-hdr {{ display:flex; justify-content:space-between; align-items:start; gap:16px; margin-bottom:12px; }}
.item-title {{ font-size:15px; font-weight:700; color:var(--t1); }}
.item-meta {{ font-size:11px; font-family:var(--mono); color:var(--t3); margin-top:4px; }}
.sev-badge {{ padding:5px 12px; border-radius:20px; font-size:10px; font-weight:700; text-transform:uppercase; white-space:nowrap; }}
.sev-critical {{ background:rgba(239,68,68,.15); color:var(--red); border:1px solid var(--red); }}
.sev-high {{ background:rgba(245,158,11,.15); color:var(--org); border:1px solid var(--org); }}
.sev-medium {{ background:rgba(234,179,8,.15); color:var(--yel); border:1px solid var(--yel); }}
.sev-low {{ background:rgba(6,182,212,.15); color:var(--cyn); border:1px solid var(--cyn); }}
.sev-info {{ background:rgba(99,102,241,.15); color:var(--acc); border:1px solid var(--acc); }}
.field {{ margin-bottom:12px; }} .field:last-child {{ margin-bottom:0; }}
.field-label {{ font-size:10px; font-weight:700; color:var(--acc); text-transform:uppercase; letter-spacing:.5px; margin-bottom:6px; }}
.field-text {{ font-size:13px; color:var(--t1); line-height:1.7; }}
.code {{ background:#08080e; border:1px solid var(--bdr); border-left:3px solid var(--acc); border-radius:6px; padding:10px 12px; font-family:var(--mono); font-size:11.5px; line-height:1.6; overflow-x:auto; white-space:pre-wrap; word-break:break-all; color:#fca5a5; }}
.tag {{ display:inline-block; padding:3px 9px; background:var(--bg1); border:1px solid var(--bdr2); border-radius:4px; font-size:10px; font-weight:600; color:var(--t2); font-family:var(--mono); margin:0 4px 4px 0; }}
.fix {{ background:rgba(34,197,94,.08); border-left:3px solid var(--grn); border-radius:6px; padding:10px 12px; font-size:12px; line-height:1.6; color:var(--t1); }}
.impact {{ background:rgba(245,158,11,.08); border-left:3px solid var(--org); border-radius:6px; padding:10px 12px; font-size:12px; line-height:1.6; color:var(--t1); }}
.kv {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(220px,1fr)); gap:12px; }}
.kv-item {{ background:var(--bg2); border:1px solid var(--bdr); border-radius:8px; padding:14px 16px; border-left:3px solid var(--bdr2); }}
.kv-item.bad {{ border-left-color:var(--red); }}
.kv-item.good {{ border-left-color:var(--grn); }}
.kv-key {{ font-size:11px; color:var(--t3); font-weight:600; text-transform:uppercase; font-family:var(--mono); margin-bottom:6px; }}
.kv-val {{ font-size:13px; color:var(--t1); font-family:var(--mono); word-break:break-all; }}
.file-list {{ margin-top:8px; }}
.file-item {{ font-size:11px; font-family:var(--mono); color:var(--t2); padding:5px 0; border-bottom:1px solid var(--bdr); }}
.file-item:last-child {{ border-bottom:none; }}
.empty {{ font-size:12px; color:var(--t3); font-style:italic; }}
.item.fp {{ opacity:.72; border-left:3px solid var(--t3); }}
.fp-badge {{ padding:5px 12px; border-radius:20px; font-size:10px; font-weight:700; text-transform:uppercase; white-space:nowrap; background:rgba(136,136,160,.15); color:var(--t2); border:1px dashed var(--t2); }}
.lowexp-badge {{ padding:5px 12px; border-radius:20px; font-size:10px; font-weight:700; text-transform:uppercase; white-space:nowrap; background:rgba(6,182,212,.12); color:var(--cyn); border:1px solid var(--cyn); }}
.note {{ background:rgba(99,102,241,.08); border-left:3px solid var(--acc); border-radius:6px; padding:10px 12px; font-size:12px; line-height:1.6; color:var(--t2); }}
.note.fp {{ background:rgba(136,136,160,.08); border-left-color:var(--t2); }}
.triage-bar {{ display:flex; gap:10px; flex-wrap:wrap; margin-bottom:20px; font-size:12px; color:var(--t2); }}
.triage-bar .chip {{ background:var(--bg1); border:1px solid var(--bdr); border-radius:20px; padding:6px 14px; }}
.triage-bar .chip b {{ color:var(--t1); }}
.footer {{ margin-top:40px; padding:20px; background:var(--bg1); border-radius:8px; text-align:center; border:1px solid var(--bdr); }}
.footer-text {{ font-size:11px; color:var(--t3); }}
</style>
</head>
<body>

<button class="btn no-print" onclick="window.print()">Export PDF</button>

<div class="hdr">
  <div class="hdr-grid">
    <div class="hdr-l">
      <div class="hdr-label">Security Assessment Report</div>
      <div class="hdr-title">Secret &amp; Firebase Analysis</div>
      <div class="hdr-sub">{escape_html(apk_name)}</div>
    </div>
    <div class="hdr-r">
      <div class="hdr-label">Scanned At</div>
      <div class="hdr-meta">{escape_html(scanned_at or timestamp)}</div>
      <div class="hdr-label" style="margin-top:12px">Scan ID</div>
      <div class="hdr-meta">{escape_html(scan_id)}</div>
    </div>
  </div>
</div>

<div class="risk-banner risk-{risk_class}">
  <div>
    <div class="lbl">Overall Risk</div>
    <div class="val">{escape_html(overall_risk)}</div>
  </div>
  {f'<div style="flex:1"><div class="lbl">Target</div><div class="hdr-meta" style="color:var(--t2)">{escape_html(target)}</div></div>' if target else ''}
</div>
'''

    # ── Summary cards ──
    total = summary.get('total_unique_findings', len(secrets) + len(exposed_endpoints))
    html += '<div class="summary">'
    html += f'''
  <div class="card card-total"><div class="card-label">Total Findings</div><div class="card-value">{total}</div></div>'''
    for key, cls, label in [('critical', 'card-critical', 'Critical'), ('high', 'card-high', 'High'),
                            ('medium', 'card-medium', 'Medium'), ('low', 'card-low', 'Low')]:
        html += f'''
  <div class="card {cls}"><div class="card-label">{label}</div><div class="card-value">{summary.get(key, 0)}</div></div>'''
    html += '</div>'

    # ── Triage summary ──
    # Surface how much of the raw finding count is likely noise so readers
    # don't over-weight the headline numbers.
    if total_fp or lowexp_secrets:
        html += '<div class="triage-bar">'
        html += f'<div class="chip"><b>{actionable_secrets}</b> actionable of {len(secrets)} secrets</div>'
        if total_fp:
            html += f'<div class="chip"><b>{total_fp}</b> likely false positive(s) flagged</div>'
        if lowexp_secrets:
            html += f'<div class="chip"><b>{lowexp_secrets}</b> low-exploitability identifier(s)</div>'
        html += '</div>'
        html += ('<div class="note" style="margin-bottom:20px">Findings flagged below are '
                 'retained for completeness but de-emphasised: PEM-header-only matches, '
                 'library-code constants, vendor/toolchain emails, and public Firebase/Google '
                 'API keys rarely represent an exploitable leak. Review them, but prioritise '
                 'the actionable findings.</div>')

    # ── Top Risks ──
    if top_risks:
        html += f'<div class="section"><div class="section-title">Top Risks <span class="count">{len(top_risks)}</span></div>'
        for risk in top_risks:
            sev = (risk.get('severity') or 'INFO').upper()
            html += f'''
  <div class="item">
    <div class="item-hdr">
      <div class="item-title">{escape_html(risk.get('title', 'Untitled Risk'))}</div>
      <span class="sev-badge sev-{_sev_class(sev)}">{escape_html(sev)}</span>
    </div>
    {f'<div class="field"><div class="field-label">Impact</div><div class="impact">{escape_html(risk.get("impact", ""))}</div></div>' if risk.get('impact') else ''}
    {f'<div class="field"><div class="field-label">Recommended Fix</div><div class="fix">{escape_html(risk.get("fix", ""))}</div></div>' if risk.get('fix') else ''}
  </div>'''
        html += '</div>'

    # ── Secrets ──
    if secrets:
        html += f'<div class="section"><div class="section-title">Hardcoded Secrets <span class="count">{len(secrets)}</span></div>'
        for s in secrets:
            sev = (s.get('severity') or 'INFO').upper()
            provider = s.get('provider', '')
            category = s.get('category', '')
            occurrences = s.get('occurrences', 0)
            verified = s.get('verified', False)
            locations = s.get('sample_locations', []) or []
            badges = ''
            if provider:
                badges += f'<span class="tag">{escape_html(provider)}</span>'
            if category:
                badges += f'<span class="tag">{escape_html(category)}</span>'
            badges += f'<span class="tag">{occurrences} occurrence(s)</span>'
            badges += f'<span class="tag" style="color:{"var(--grn)" if verified else "var(--t3)"}">{"verified" if verified else "unverified"}</span>'
            files_html = ''.join(
                f'<div class="file-item">{escape_html(str(loc).replace("/home/payatu/apks/", ""))}</div>'
                for loc in locations
            )
            assess = s.get('_assess') or {'fp': False, 'tag': '', 'reason': ''}
            item_cls = 'item fp' if assess['fp'] else 'item'
            if assess['fp']:
                triage_badge = f'<span class="fp-badge">{escape_html(assess["tag"])}</span>'
            elif assess['tag']:
                triage_badge = f'<span class="lowexp-badge">{escape_html(assess["tag"])}</span>'
            else:
                triage_badge = ''
            note_cls = 'note fp' if assess['fp'] else 'note'
            triage_note = (
                f'<div class="field"><div class="field-label">Triage</div>'
                f'<div class="{note_cls}">{assess["reason"]}</div></div>'
                if assess['reason'] else ''
            )
            html += f'''
  <div class="{item_cls}">
    <div class="item-hdr">
      <div>
        <div class="item-title">{escape_html(provider or category or "Secret")} {escape_html(category) if provider else ""}</div>
        {f'<div class="item-meta">ID: {escape_html(s.get("id", ""))}</div>' if s.get('id') else ''}
      </div>
      <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">{triage_badge}<span class="sev-badge sev-{_sev_class(sev)}">{escape_html(sev)}</span></div>
    </div>
    <div class="field"><div class="field-label">Value</div><div class="code">{escape_html(str(s.get("value", "")))}</div></div>
    <div class="field">{badges}</div>
    {f'<div class="field"><div class="field-label">Sample Locations</div><div class="file-list">{files_html}</div></div>' if files_html else ''}
    {triage_note}
    {f'<div class="field"><div class="field-label">Remediation</div><div class="fix">{escape_html(s.get("remediation", ""))}</div></div>' if s.get('remediation') else ''}
  </div>'''
        html += '</div>'

    # ── Exposed Endpoints ──
    if exposed_endpoints:
        html += f'<div class="section"><div class="section-title">Exposed Endpoints <span class="count">{len(exposed_endpoints)}</span></div>'
        for ep in exposed_endpoints:
            sev = (ep.get('severity') or 'INFO').upper()
            ep_type = ep.get('type', '')
            html += f'''
  <div class="item">
    <div class="item-hdr">
      <div>
        <div class="item-title" style="font-family:var(--mono);font-size:13px;word-break:break-all">{escape_html(ep.get('url', ''))}</div>
        {f'<div class="item-meta">{escape_html(ep_type)}</div>' if ep_type else ''}
      </div>
      <span class="sev-badge sev-{_sev_class(sev)}">{escape_html(sev)}</span>
    </div>
    {f'<div class="field"><div class="field-text">{escape_html(ep.get("notes", ""))}</div></div>' if ep.get('notes') else ''}
  </div>'''
        html += '</div>'

    # ── Firebase ──
    if firebase:
        project_exposed = firebase.get('project_exposed', False)
        asset_links = firebase.get('asset_links_public', False)
        linked_pkgs = firebase.get('linked_android_packages', []) or []
        html += '<div class="section"><div class="section-title">Firebase Configuration</div><div class="kv">'
        if firebase.get('api_key'):
            html += f'<div class="kv-item"><div class="kv-key">API Key</div><div class="kv-val">{escape_html(firebase.get("api_key"))}</div></div>'
        html += f'<div class="kv-item {"bad" if project_exposed else "good"}"><div class="kv-key">Project Exposed</div><div class="kv-val">{"YES" if project_exposed else "No"}</div></div>'
        html += f'<div class="kv-item {"bad" if asset_links else "good"}"><div class="kv-key">Asset Links Public</div><div class="kv-val">{"YES" if asset_links else "No"}</div></div>'
        html += f'<div class="kv-item"><div class="kv-key">Linked Android Packages</div><div class="kv-val">{escape_html(", ".join(linked_pkgs)) if linked_pkgs else "—"}</div></div>'
        html += '</div>'
        if firebase.get('api_key') and not project_exposed:
            html += ('<div class="note" style="margin-top:14px">The Firebase API key is a public '
                     'client identifier, not a confidential secret — exposure alone is not a breach. '
                     'The project itself is not exposed here. Harden by enabling App Check and '
                     'restricting the key to this app’s package/SHA in Google Cloud Console.</div>')
        html += '</div>'

    # ── PII Exposure ──
    if pii:
        pii_meta = [
            ('emails', 'Email Addresses'),
            ('phone_numbers', 'Phone Numbers'),
            ('pan_numbers', 'PAN / Card Numbers'),
            ('jwt_tokens', 'JWT Tokens'),
        ]
        has_pii = any(pii.get(k) for k, _ in pii_meta)
        html += '<div class="section"><div class="section-title">PII Exposure</div>'
        if has_pii:
            html += '<div class="kv">'
            for key, label in pii_meta:
                values = pii.get(key, []) or []
                if not values:
                    continue
                rows = []
                fp_in_group = 0
                for v in values:
                    a = assess_pii_fp(key, v)
                    if a['fp']:
                        fp_in_group += 1
                        rows.append(
                            f'<div class="kv-val" style="margin-top:4px">{escape_html(str(v))} '
                            f'<span class="fp-badge" style="margin-left:6px">{escape_html(a["tag"])}</span></div>'
                            f'<div class="note fp" style="margin-top:4px">{a["reason"]}</div>'
                        )
                    else:
                        rows.append(f'<div class="kv-val" style="margin-top:4px">{escape_html(str(v))}</div>')
                # Group is only "bad" if at least one value is genuine PII.
                kv_cls = 'kv-item' if fp_in_group == len(values) else 'kv-item bad'
                html += f'<div class="{kv_cls}"><div class="kv-key">{label} ({len(values)})</div>{"".join(rows)}</div>'
            html += '</div>'
        else:
            html += '<div class="empty">No PII detected.</div>'
        html += '</div>'

    html += f'''
<div class="footer">
  <div class="footer-text">
    Report generated by <strong>Mobile Tower</strong> Security Scanner<br>
    {timestamp}
  </div>
</div>

</body>
</html>'''

    return html


def generate_report_html(
    scan_id: str,
    apk_name: str,
    findings: List[Dict],
    report_type: str = "Security Analysis",
    metadata: Dict = None
) -> str:
    """Generate complete HTML report"""
    
    # Sort findings by severity
    severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3, 'INFO': 4, 'UNKNOWN': 5}
    findings_sorted = sorted(findings, key=lambda x: severity_order.get(x.get('severity', 'UNKNOWN').upper(), 5))
    
    # Get primary color based on highest severity
    highest_severity = findings_sorted[0].get('severity', 'INFO').upper() if findings_sorted else 'INFO'
    
    # Generate timestamp
    timestamp = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')
    
    # Metadata
    meta = metadata or {}
    package_name = meta.get('package_name', 'com.example.app')
    
    html = f'''<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{escape_html(report_type)} - {escape_html(apk_name)}</title>
<link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;600;700&family=Space+Grotesk:wght@400;500;600;700&family=DM+Sans:wght@400;500;600;700&display=swap" rel="stylesheet">
<style>
:root {{
  --bg0: #0a0a0f;
  --bg1: #12121a;
  --bg2: #1a1a25;
  --bdr: #1e1e2e;
  --bdr2: #2d2d44;
  --t1: #e4e4ed;
  --t2: #8888a0;
  --t3: #55556a;
  --acc: #6366f1;
  --grn: #22c55e;
  --red: #ef4444;
  --org: #f59e0b;
  --yel: #eab308;
  --cyn: #06b6d4;
  --mono: 'JetBrains Mono', monospace;
  --body: 'DM Sans', sans-serif;
  --head: 'Space Grotesk', sans-serif;
}}
* {{ box-sizing: border-box; margin: 0; padding: 0; }}
body {{ 
  background: var(--bg0);
  color: var(--t1);
  font-family: var(--body);
  padding: 36px;
  font-size: 14px;
  line-height: 1.6;
}}
@media print {{
  body {{ padding: 20px; background: white; color: black; }}
  .no-print {{ display: none !important; }}
  .hdr {{ background: linear-gradient(135deg, #667eea 0%, #764ba2 100%) !important; }}
}}
.btn {{
  position: fixed;
  top: 20px;
  right: 20px;
  padding: 10px 20px;
  background: var(--acc);
  color: white;
  border: none;
  border-radius: 8px;
  font-weight: 600;
  cursor: pointer;
  box-shadow: 0 4px 6px rgba(99, 102, 241, 0.3);
  z-index: 1000;
  font-family: var(--body);
  font-size: 13px;
}}
.btn:hover {{ background: #5558e6; }}
.hdr {{
  background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
  border-radius: 12px;
  padding: 28px 32px;
  margin-bottom: 28px;
  color: white;
  box-shadow: 0 4px 6px rgba(0,0,0,0.3);
}}
.hdr-grid {{
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  flex-wrap: wrap;
  gap: 20px;
}}
.hdr-l {{ flex: 1; min-width: 300px; }}
.hdr-label {{
  font-size: 10px;
  font-weight: 600;
  opacity: 0.7;
  letter-spacing: 1px;
  text-transform: uppercase;
  margin-bottom: 6px;
}}
.hdr-title {{
  font-size: 28px;
  font-weight: 800;
  margin-bottom: 8px;
  font-family: var(--head);
}}
.hdr-sub {{ font-size: 13px; opacity: 0.9; }}
.hdr-r {{ text-align: right; opacity: 0.9; }}
.hdr-meta {{
  font-size: 12px;
  font-family: var(--mono);
  margin-top: 4px;
}}
.summary {{
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
  gap: 20px;
  margin-bottom: 28px;
}}
.card {{
  background: var(--bg1);
  border: 1px solid var(--bdr);
  border-radius: 12px;
  padding: 20px;
  box-shadow: 0 2px 4px rgba(0,0,0,0.2);
}}
.card-label {{
  font-size: 11px;
  color: var(--t3);
  text-transform: uppercase;
  font-weight: 600;
  margin-bottom: 8px;
  font-family: var(--mono);
}}
.card-value {{
  font-size: 36px;
  font-weight: 800;
  margin-bottom: 4px;
}}
.card-sub {{ font-size: 12px; color: var(--t2); }}
.card-critical {{ border-left: 4px solid var(--red); }}
.card-critical .card-value {{ color: var(--red); }}
.card-high {{ border-left: 4px solid var(--org); }}
.card-high .card-value {{ color: var(--org); }}
.card-medium {{ border-left: 4px solid var(--yel); }}
.card-medium .card-value {{ color: var(--yel); }}
.card-low {{ border-left: 4px solid var(--cyn); }}
.card-low .card-value {{ color: var(--cyn); }}
.card-info {{ border-left: 4px solid var(--acc); }}
.card-info .card-value {{ color: var(--acc); }}
.section {{
  background: var(--bg1);
  border: 1px solid var(--bdr);
  border-radius: 12px;
  padding: 24px;
  margin-bottom: 20px;
  box-shadow: 0 2px 4px rgba(0,0,0,0.2);
}}
.section-title {{
  font-size: 16px;
  font-weight: 700;
  color: var(--t1);
  margin-bottom: 16px;
  font-family: var(--head);
  text-transform: uppercase;
  letter-spacing: 0.5px;
}}
.cat-grid {{
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
  gap: 12px;
}}
.cat-item {{
  padding: 12px 16px;
  background: var(--bg2);
  border-radius: 8px;
  border-left: 3px solid var(--acc);
}}
.cat-name {{
  font-size: 11px;
  color: var(--t3);
  font-weight: 600;
  text-transform: uppercase;
  font-family: var(--mono);
}}
.cat-count {{
  font-size: 20px;
  font-weight: 700;
  color: var(--t1);
  margin-top: 4px;
}}
.finding {{
  background: var(--bg2);
  border: 1px solid var(--bdr);
  border-radius: 8px;
  padding: 20px;
  margin-bottom: 16px;
  page-break-inside: avoid;
}}
.finding-hdr {{
  display: flex;
  justify-content: space-between;
  align-items: start;
  margin-bottom: 16px;
  gap: 16px;
}}
.finding-title {{
  font-size: 16px;
  font-weight: 700;
  color: var(--t1);
  margin-bottom: 6px;
}}
.finding-id {{
  font-size: 11px;
  font-family: var(--mono);
  color: var(--t3);
  margin-bottom: 8px;
}}
.badges {{ display: flex; gap: 6px; flex-wrap: wrap; }}
.badge {{
  padding: 3px 8px;
  background: var(--bg1);
  border: 1px solid var(--bdr);
  border-radius: 4px;
  font-size: 10px;
  font-weight: 600;
  color: var(--t2);
  font-family: var(--mono);
}}
.sev-badge {{
  padding: 6px 14px;
  border-radius: 20px;
  font-size: 11px;
  font-weight: 700;
  text-transform: uppercase;
  white-space: nowrap;
}}
.sev-critical {{ background: rgba(239,68,68,0.15); color: var(--red); border: 1px solid var(--red); }}
.sev-high {{ background: rgba(245,158,11,0.15); color: var(--org); border: 1px solid var(--org); }}
.sev-medium {{ background: rgba(234,179,8,0.15); color: var(--yel); border: 1px solid var(--yel); }}
.sev-low {{ background: rgba(6,182,212,0.15); color: var(--cyn); border: 1px solid var(--cyn); }}
.sev-info {{ background: rgba(99,102,241,0.15); color: var(--acc); border: 1px solid var(--acc); }}
.comp-box {{
  background: var(--bg1);
  border: 1px solid var(--bdr);
  border-radius: 6px;
  padding: 12px;
  margin-bottom: 16px;
}}
.comp-label {{
  font-size: 10px;
  font-weight: 700;
  color: var(--acc);
  text-transform: uppercase;
  letter-spacing: 0.5px;
  margin-bottom: 6px;
}}
.comp-name {{
  font-family: var(--mono);
  font-size: 11px;
  color: var(--t1);
  word-break: break-all;
}}
.comp-method {{
  font-family: var(--mono);
  font-size: 11px;
  color: var(--t3);
  margin-top: 4px;
}}
.field {{
  margin-bottom: 16px;
}}
.field-label {{
  font-size: 11px;
  font-weight: 700;
  color: var(--acc);
  text-transform: uppercase;
  letter-spacing: 0.5px;
  margin-bottom: 8px;
}}
.field-text {{
  font-size: 13px;
  color: var(--t1);
  line-height: 1.7;
}}
.code {{
  background: #08080e;
  border: 1px solid var(--bdr);
  border-left: 3px solid var(--acc);
  border-radius: 6px;
  padding: 14px;
  font-family: var(--mono);
  font-size: 11.5px;
  line-height: 1.7;
  overflow-x: auto;
  white-space: pre-wrap;
  word-break: break-all;
  color: #86efac;
}}
.flow {{
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  align-items: center;
}}
.flow-item {{
  padding: 6px 12px;
  background: rgba(99,102,241,0.15);
  border: 1px solid var(--acc);
  border-radius: 6px;
  font-family: var(--mono);
  font-size: 11px;
  color: var(--acc);
}}
.flow-arrow {{
  color: var(--t3);
  font-weight: 700;
}}
.alert {{
  padding: 12px;
  border-radius: 6px;
  font-size: 12px;
  line-height: 1.7;
}}
.alert-warning {{
  background: rgba(245,158,11,0.1);
  border-left: 3px solid var(--org);
  color: var(--t1);
}}
.alert-success {{
  background: rgba(34,197,94,0.1);
  border-left: 3px solid var(--grn);
  color: var(--t1);
}}
.footer {{
  margin-top: 40px;
  padding: 20px;
  background: var(--bg1);
  border-radius: 8px;
  text-align: center;
  border: 1px solid var(--bdr);
}}
.footer-text {{
  font-size: 11px;
  color: var(--t3);
}}
</style>
</head>
<body>

<button class="btn no-print" onclick="window.print()">Export PDF</button>

<div class="hdr">
  <div class="hdr-grid">
    <div class="hdr-l">
      <div class="hdr-label">Security Assessment Report</div>
      <div class="hdr-title">{escape_html(report_type)}</div>
      <div class="hdr-sub">{escape_html(package_name)} • {escape_html(apk_name)}</div>
    </div>
    <div class="hdr-r">
      <div class="hdr-label">Scan Timestamp</div>
      <div class="hdr-meta">{timestamp}</div>
      <div class="hdr-label" style="margin-top:12px">Scan ID</div>
      <div class="hdr-meta">{escape_html(scan_id)}</div>
    </div>
  </div>
</div>

<div class="summary">
  <div class="card card-info">
    <div class="card-label">Total Findings</div>
    <div class="card-value">{len(findings)}</div>
  </div>
'''
    
    # Severity counts
    severity_counts = defaultdict(int)
    category_counts = defaultdict(int)
    
    for f in findings:
        sev = f.get('severity', 'UNKNOWN').upper()
        severity_counts[sev] += 1
        cat = f.get('category', 'uncategorized')
        category_counts[cat] += 1
    
    severity_cards = {
        'CRITICAL': ('card-critical', 'Critical'),
        'HIGH': ('card-high', 'High'),
        'MEDIUM': ('card-medium', 'Medium'),
        'LOW': ('card-low', 'Low')
    }
    
    for severity, (card_class, label) in severity_cards.items():
        count = severity_counts.get(severity, 0)
        html += f'''
  <div class="card {card_class}">
    <div class="card-label">{label}</div>
    <div class="card-value">{count}</div>
  </div>
'''
    
    html += '</div>'
    
    # Category breakdown
    if category_counts:
        html += '''
<div class="section">
  <div class="section-title">Findings by Category</div>
  <div class="cat-grid">
'''
        for category, count in sorted(category_counts.items(), key=lambda x: -x[1])[:8]:
            html += f'''
    <div class="cat-item">
      <div class="cat-name">{escape_html(category)}</div>
      <div class="cat-count">{count}</div>
    </div>
'''
        html += '''
  </div>
</div>
'''
    
    # Findings
    html += '''
<div class="section">
  <div class="section-title">Detailed Findings</div>
'''
    
    for i, finding in enumerate(findings_sorted):
        severity = finding.get('severity', 'UNKNOWN').upper()
        title = escape_html(finding.get('title', f'Finding #{i + 1}'))
        vuln_id = escape_html(finding.get('vuln_id', ''))
        description = escape_html(finding.get('description', 'No description available'))
        component = escape_html(finding.get('component', ''))
        method = escape_html(finding.get('method', ''))
        category = escape_html(finding.get('category', ''))
        cwe = escape_html(finding.get('cwe', ''))
        confidence = escape_html(finding.get('confidence', ''))
        
        evidence = finding.get('evidence', '')
        data_flow = finding.get('data_flow', '')
        attack_scenario = finding.get('attack_scenario', '')
        poc = finding.get('poc', '')
        remediation = finding.get('remediation', '')
        
        model_info = ''
        if finding.get('model') or finding.get('alias'):
            alias = finding.get('alias', finding.get('model', ''))
            model_info = f'<span class="badge" style="border-color:var(--acc);color:var(--acc)">{escape_html(alias)}</span>'
        
        badges_html = ''
        if category:
            badges_html += f'<span class="badge">{category}</span>'
        if cwe:
            badges_html += f'<span class="badge">{cwe}</span>'
        if confidence:
            badges_html += f'<span class="badge">{confidence}</span>'
        
        html += f'''
  <div class="finding">
    <div class="finding-hdr">
      <div style="flex:1">
        <div class="finding-title">{title}</div>
        {f'<div class="finding-id">ID: {vuln_id}</div>' if vuln_id else ''}
        <div class="badges">{badges_html} {model_info}</div>
      </div>
      <span class="sev-badge sev-{severity.lower()}">{severity}</span>
    </div>
'''
        
        if component:
            html += f'''
    <div class="comp-box">
      <div class="comp-label">Component</div>
      <div class="comp-name">{component}</div>
      {f'<div class="comp-method">→ {method}</div>' if method else ''}
    </div>
'''
        
        html += f'''
    <div class="field">
      <div class="field-label">Description</div>
      <div class="field-text">{description}</div>
    </div>
'''
        
        if evidence:
            html += f'''
    <div class="field">
      <div class="field-label">Evidence</div>
      <div class="code">{escape_html(evidence)}</div>
    </div>
'''
        
        if data_flow:
            flow_parts = data_flow.split('→')
            flow_html = '<div class="flow">'
            for idx, part in enumerate(flow_parts):
                flow_html += f'<span class="flow-item">{escape_html(part.strip())}</span>'
                if idx < len(flow_parts) - 1:
                    flow_html += '<span class="flow-arrow">→</span>'
            flow_html += '</div>'
            
            html += f'''
    <div class="field">
      <div class="field-label">Data Flow</div>
      {flow_html}
    </div>
'''
        
        if attack_scenario:
            html += f'''
    <div class="field">
      <div class="field-label">Attack Scenario</div>
      <div class="alert alert-warning">{escape_html(attack_scenario)}</div>
    </div>
'''
        
        if poc:
            html += f'''
    <div class="field">
      <div class="field-label">Proof of Concept</div>
      <div class="code">{escape_html(poc)}</div>
    </div>
'''
        
        if remediation:
            html += f'''
    <div class="field">
      <div class="field-label">Remediation</div>
      <div class="alert alert-success">{escape_html(remediation)}</div>
    </div>
'''
        
        html += '  </div>\n'
    
    html += '</div>'
    
    html += f'''
<div class="footer">
  <div class="footer-text">
    Report generated by <strong>Mobile Tower</strong> Security Scanner<br>
    {timestamp}
  </div>
</div>

</body>
</html>'''
    
    return html
def generate_framework_report(normalized_data: Dict, report_type: str = "framework_based") -> str:
    """Generate HTML report from normalized framework output"""
    
    framework_label = normalized_data.get('framework_label', 'Unknown Framework')
    findings = normalized_data.get('findings', [])
    summary = normalized_data.get('summary', {})
    
    # Use existing report generator with framework context
    return generate_report_html(
        scan_id="",  # Will be set by caller if needed
        apk_name=f"{framework_label} Analysis",
        findings=findings,
        report_type=f"{framework_label} Security Analysis",
        metadata={
            'framework': normalized_data.get('framework', 'unknown'),
            'summary': summary
        }
    )
def generate_consolidated_report(
    scan_id: str,
    apk_name: str,
    all_findings: Dict[str, List[Dict]],
    metadata: Dict = None
) -> str:
    """Generate a consolidated report from all workflow findings"""
    
    # Flatten all findings
    consolidated = []
    for workflow_name, findings in all_findings.items():
        for finding in findings:
            # Add source workflow to finding
            f = finding.copy()
            f['source_workflow'] = workflow_name
            consolidated.append(f)
    
    # Deduplicate based on vuln_id or title
    seen = set()
    unique_findings = []
    for f in consolidated:
        key = f.get('vuln_id') or f.get('title') or str(f)[:100]
        if key not in seen:
            seen.add(key)
            unique_findings.append(f)
    
    return generate_report_html(
        scan_id=scan_id,
        apk_name=apk_name,
        findings=unique_findings,
        report_type="Comprehensive Security Analysis",
        metadata=metadata
    )

def save_report(html_content: str, output_path: Path) -> bool:
    """Save HTML report to file"""
    try:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(html_content, encoding='utf-8')
        return True
    except Exception as e:
        print(f"Error saving report: {e}")
        return False

# Command-line usage
if __name__ == "__main__":
    import sys
    
    if len(sys.argv) < 4:
        print("Usage: python report_generator.py <scan_id> <apk_name> <findings_json> [output_html]")
        sys.exit(1)
    
    scan_id = sys.argv[1]
    apk_name = sys.argv[2]
    findings_json = Path(sys.argv[3])
    output_html = Path(sys.argv[4]) if len(sys.argv) > 4 else Path(f"{scan_id}_report.html")
    
    if not findings_json.exists():
        print(f"Error: {findings_json} not found")
        sys.exit(1)
    
    with open(findings_json) as f:
        findings_data = json.load(f)
    
    # Handle different JSON formats
    if isinstance(findings_data, list):
        findings = findings_data
    elif isinstance(findings_data, dict) and 'data' in findings_data:
        findings = findings_data['data'] if isinstance(findings_data['data'], list) else [findings_data['data']]
    else:
        findings = [findings_data]
    
    html = generate_report_html(scan_id, apk_name, findings)
    
    if save_report(html, output_html):
        print(f"Report generated: {output_html}")
    else:
        print("Failed to generate report")
        sys.exit(1)