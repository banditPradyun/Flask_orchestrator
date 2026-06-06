"""
Framework Output Normalizer
Converts different framework analysis outputs into a unified format for consistent reporting
"""


def _ensure_dict(val):
    """Ensure a value is a dict — merge if list of dicts, unwrap nested lists."""
    if isinstance(val, dict):
        return val
    if isinstance(val, list):
        if len(val) == 0:
            return {}
        # Unwrap single-element lists
        if len(val) == 1:
            return _ensure_dict(val[0])
        # Merge list of dicts into one
        if all(isinstance(item, dict) for item in val):
            merged = {}
            for item in val:
                for k, v in item.items():
                    if k in merged:
                        # Both values are lists → concatenate
                        if isinstance(merged[k], list) and isinstance(v, list):
                            merged[k] = merged[k] + v
                        # Existing is list, new is not → append
                        elif isinstance(merged[k], list):
                            merged[k].append(v)
                        # New is list, existing is not → prepend
                        elif isinstance(v, list):
                            merged[k] = [merged[k]] + v
                        # Both non-list → make list
                        else:
                            merged[k] = [merged[k], v]
                    else:
                        merged[k] = v
            return merged
        # Mixed types — find first dict
        for item in val:
            if isinstance(item, dict):
                return item
        return {}
    return {}


def _ensure_list(val):
    """Ensure a value is a list."""
    if isinstance(val, list):
        return val
    if val is None:
        return []
    return [val]


def normalize_framework_output(data, framework_type):
    """
    Normalize framework-specific output to unified format
    """
    if isinstance(data, list):
        data = _ensure_dict(data)

    if framework_type == 'cordova':
        return normalize_cordova_output(data)
    elif framework_type == 'react_native':
        return normalize_react_native_output(data)
    elif framework_type == 'flutter':
        return normalize_flutter_output(data)
    elif framework_type == 'xamarin':
        return normalize_xamarin_output(data)
    elif framework_type == 'native':
        return normalize_native_output(data)
    else:
        return normalize_generic_output(data)


def normalize_cordova_output(data):
    """Normalize Cordova audit output"""

    if isinstance(data, list) and len(data) > 0:
        data = _ensure_dict(data)

    all_findings = []

    audit_keys = {
        'plugin_audit': 'Plugin Security',
        'webview_audit': 'WebView Configuration',
        'csp_audit': 'Content Security Policy',
        'navigation_whitelist_audit': 'Navigation & Access Control',
        'storage_audit': 'Data Storage',
        'xss_rce_audit': 'XSS & RCE',
        'hardening_audit': 'Android Hardening',
    }

    for key, label in audit_keys.items():
        audit_data = data.get(key, {})
        if isinstance(audit_data, list):
            audit_data = _ensure_dict(audit_data)
        findings = _ensure_list(audit_data.get('findings', []) if isinstance(audit_data, dict) else [])
        for finding in findings:
            if isinstance(finding, dict):
                all_findings.append({
                    **finding,
                    'audit_category': label,
                    'framework': 'cordova'
                })

    severity_counts = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'INFO': 0}
    category_counts = {}

    for finding in all_findings:
        sev = finding.get('severity', 'UNKNOWN').upper()
        if sev in severity_counts:
            severity_counts[sev] += 1
        cat = finding.get('audit_category', 'Unknown')
        category_counts[cat] = category_counts.get(cat, 0) + 1

    return {
        'framework': 'cordova',
        'framework_label': 'Apache Cordova',
        'scan_type': 'framework_analysis',
        'summary': {
            'total_findings': len(all_findings),
            'by_severity': severity_counts,
            'by_category': category_counts
        },
        'findings': all_findings,
        'metadata': {k: data.get(k, {}) for k in audit_keys}
    }


def normalize_react_native_output(data):
    """Normalize React Native analysis output"""

    if isinstance(data, list):
        data = _ensure_dict(data)

    all_findings = []
    finding_counter = 1

    for secret in _ensure_list(data.get('secrets', [])):
        if not isinstance(secret, dict):
            continue
        source = secret.get('source', 'unknown')
        detector = secret.get('detector_name', secret.get('DetectorName', secret.get('extractor', 'unknown')))
        raw_value = str(secret.get('raw', secret.get('Raw', secret.get('matched_at', ''))))[:200]

        severity = 'HIGH'
        if 'aws' in detector.lower() or 'api' in detector.lower():
            severity = 'CRITICAL'

        all_findings.append({
            'id': f"RN_SECRET_{finding_counter:03d}",
            'severity': severity,
            'title': f"Hardcoded {detector} Detected",
            'category': 'hardcoded_secret',
            'component': 'JavaScript Bundle',
            'method': '',
            'description': f"A hardcoded secret of type '{detector}' was detected in the React Native bundle by {source}.",
            'evidence': raw_value,
            'data_flow': 'JavaScript Bundle → Hardcoded Value',
            'attack_scenario': 'An attacker can decompile the APK, extract the JavaScript bundle, and retrieve this secret.',
            'poc': f"1. Decompile APK\n2. Extract JavaScript bundle from assets/\n3. Search for: {raw_value[:50]}...",
            'remediation': 'Move secrets to secure server-side storage. Use environment variables or secure key management.',
            'confidence': 'high',
            'cwe': 'CWE-798',
            'audit_category': 'Secret Management',
            'framework': 'react_native'
        })
        finding_counter += 1

    source_maps = _ensure_list(data.get('source_maps', []))
    if source_maps:
        all_findings.append({
            'id': f"RN_INFO_{finding_counter:03d}",
            'severity': 'MEDIUM',
            'title': 'Source Maps Exposed in APK',
            'category': 'information_disclosure',
            'component': 'Source Maps',
            'method': '',
            'description': f"{len(source_maps)} source map files were found in the APK.",
            'evidence': '\n'.join(str(s) for s in source_maps[:5]),
            'data_flow': 'Source Maps → Original Code Structure',
            'attack_scenario': 'Attacker uses source maps to reconstruct original source code.',
            'poc': 'Extract source maps from APK and use them with browser dev tools.',
            'remediation': 'Remove source maps from production builds.',
            'confidence': 'high',
            'cwe': 'CWE-200',
            'audit_category': 'Build Configuration',
            'framework': 'react_native'
        })
        finding_counter += 1

    severity_counts = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'INFO': 0}
    category_counts = {}

    for finding in all_findings:
        sev = finding.get('severity', 'UNKNOWN').upper()
        if sev in severity_counts:
            severity_counts[sev] += 1
        cat = finding.get('audit_category', 'Unknown')
        category_counts[cat] = category_counts.get(cat, 0) + 1

    summary_data = data.get('summary', {})
    if isinstance(summary_data, list):
        summary_data = _ensure_dict(summary_data)

    return {
        'framework': 'react_native',
        'framework_label': 'React Native',
        'scan_type': 'framework_analysis',
        'summary': {
            'total_findings': len(all_findings),
            'by_severity': severity_counts,
            'by_category': category_counts,
            'total_secrets': summary_data.get('total_secrets_found', 0),
            'total_urls': summary_data.get('total_unique_urls', 0),
            'native_modules': summary_data.get('native_modules_count', 0),
            'source_maps_exposed': summary_data.get('source_maps_exposed', False)
        },
        'findings': all_findings,
        'metadata': {
            'urls': _ensure_list(data.get('urls', []))[:20],
            'native_modules': _ensure_list(data.get('native_modules', [])),
            'source_maps': source_maps,
            'async_storage_hits': _ensure_list(data.get('async_storage_hits', []))
        }
    }


def normalize_flutter_output(data):
    """Normalize Flutter analysis output"""
    return normalize_generic_output(data)


def normalize_xamarin_output(data):
    """Normalize Xamarin analysis output"""
    return normalize_generic_output(data)


def normalize_native_output(data):
    """Normalize Native (Java/Kotlin) analysis output"""
    return normalize_generic_output(data)


def normalize_secret_scan_output(data):
    """Normalize secret scan output (nuclei + firebase + trufflehog + binary)"""

    # Robustly unwrap any list nesting
    if isinstance(data, list):
        data = _ensure_dict(data)
    if not isinstance(data, dict):
        data = {}

    # Get findings — could be dict, list of dicts, or nested
    findings_raw = data.get('findings', {})
    if isinstance(findings_raw, list):
        findings_raw = _ensure_dict(findings_raw)
    if not isinstance(findings_raw, dict):
        findings_raw = {}

    all_findings = []
    finding_counter = 1
    seen = set()

    # --- Nuclei secrets ---
    for item in _ensure_list(findings_raw.get('nuclei', [])):
        if not isinstance(item, dict):
            continue
        key = (item.get('extractor_name', ''), item.get('matched_at', ''))
        if key in seen:
            continue
        seen.add(key)

        extractor = item.get('extractor_name', 'unknown')
        matched_at = item.get('matched_at', '').replace('/home/payatu/apks/', '')
        extracted = _ensure_list(item.get('extracted_results', []))

        severity = 'CRITICAL' if any(k in extractor.lower() for k in ['private-key', 'aws', 'jwt']) else 'HIGH'

        all_findings.append({
            'id': f'SECRET_{finding_counter:03d}',
            'severity': severity,
            'title': f'Hardcoded Secret: {extractor}',
            'category': 'hardcoded_secret',
            'component': matched_at,
            'method': '',
            'description': f"A hardcoded '{extractor}' was detected by Nuclei in {matched_at.split('/')[-1]}.",
            'evidence': '\n'.join(str(e) for e in extracted[:3]),
            'data_flow': f'Source File → Hardcoded Value → {extractor}',
            'attack_scenario': f'Attacker decompiles APK, extracts {extractor} from {matched_at.split("/")[-1]}.',
            'poc': f'1. Decompile APK with JADX\n2. Open {matched_at}\n3. Extract: {str(extracted[0])[:60] if extracted else "N/A"}',
            'remediation': 'Move secrets to server-side. Use Android Keystore or environment variables.',
            'confidence': 'high',
            'cwe': 'CWE-798',
            'audit_category': 'Secret Management',
            'source': 'nuclei'
        })
        finding_counter += 1

    # --- Firebase ---
    for fb in _ensure_list(findings_raw.get('firebase', [])):
        if not isinstance(fb, dict):
            continue
        for result in _ensure_list(fb.get('unauth_results', [])):
            if not isinstance(result, dict):
                continue
            if not result.get('Accessible'):
                continue

            service = result.get('Service', 'Unknown')
            endpoint = result.get('Endpoint', '')

            # DataSample is a direct array in TruffleHog Firebase output
            data_sample = result.get('DataSample', [])
            if isinstance(data_sample, dict):
                items = _ensure_list(data_sample.get('items', []))
            else:
                items = _ensure_list(data_sample)

            all_findings.append({
                'id': f'SECRET_{finding_counter:03d}',
                'severity': 'CRITICAL',
                'title': f'Firebase {service} Publicly Accessible',
                'category': 'firebase_misconfiguration',
                'component': endpoint,
                'method': result.get('Method', 'GET'),
                'description': f'Firebase {service} is publicly accessible without authentication. {len(items)} objects exposed.',
                'evidence': '\n'.join([
                    (item.get('name', str(item)) if isinstance(item, dict) else str(item))
                    for item in items[:5]
                ]) + (f'\n... and {len(items)-5} more' if len(items) > 5 else ''),
                'data_flow': f'Unauthenticated Request → Firebase {service} → Data Exposed',
                'attack_scenario': f'Attacker accesses {endpoint} without credentials and retrieves data.',
                'poc': f'curl -s "{endpoint}" | jq .',
                'remediation': f'Configure Firebase {service} security rules to require authentication.',
                'confidence': 'high',
                'cwe': 'CWE-284',
                'audit_category': 'Firebase Security',
                'source': 'firebase'
            })
            finding_counter += 1

    # --- TruffleHog ---
    for item in _ensure_list(findings_raw.get('trufflehog', [])):
        if not isinstance(item, dict):
            continue
        detector = item.get('detector_name', item.get('DetectorName', item.get('detector', 'unknown')))
        raw = str(item.get('raw', item.get('Raw', '')))[:200]
        source_meta = item.get('source_metadata', item.get('SourceMetadata', {}))
        if isinstance(source_meta, list):
            source_meta = _ensure_dict(source_meta)
        # source_metadata.Data.Filesystem.file (TruffleHog v3 schema)
        source_file = 'unknown'
        if isinstance(source_meta, dict):
            data_block = source_meta.get('Data', source_meta.get('data', {}))
            if isinstance(data_block, dict):
                fs_block = data_block.get('Filesystem', data_block.get('filesystem', {}))
                if isinstance(fs_block, dict):
                    source_file = fs_block.get('file', 'unknown')
            if source_file == 'unknown':
                source_file = source_meta.get('file', 'unknown')

        all_findings.append({
            'id': f'SECRET_{finding_counter:03d}',
            'severity': 'HIGH',
            'title': f'Secret Detected by TruffleHog: {detector}',
            'category': 'hardcoded_secret',
            'component': source_file,
            'method': '',
            'description': f"TruffleHog detected a '{detector}' secret.",
            'evidence': raw,
            'data_flow': f'Source → Hardcoded {detector}',
            'attack_scenario': f'Attacker extracts {detector} credential from decompiled source.',
            'poc': f'Search decompiled source for: {raw[:50]}',
            'remediation': 'Remove secret from source code. Rotate the compromised credential immediately.',
            'confidence': 'high',
            'cwe': 'CWE-798',
            'audit_category': 'Secret Management',
            'source': 'trufflehog'
        })
        finding_counter += 1

    # --- Binary strings ---
    _binary_field_meta = {
        'api_keys':   ('API Key',         'CRITICAL', 'CWE-798', 'Do not embed API keys in native code. Use secure key management.'),
        'jwt_tokens': ('JWT Token',       'CRITICAL', 'CWE-798', 'Do not embed JWT tokens in native code. Rotate immediately.'),
        'emails':     ('Email Address',   'LOW',      'CWE-200', 'Remove hardcoded email addresses from native binaries.'),
        'phones':     ('Phone Number',    'LOW',      'CWE-200', 'Remove hardcoded phone numbers from native binaries.'),
        'urls':       ('URL',             'MEDIUM',   'CWE-200', 'Review hardcoded URLs; prefer runtime configuration.'),
        'uuids':      ('UUID',            'INFO',     'CWE-200', 'Review hardcoded UUIDs; may expose internal identifiers.'),
        'pan_numbers':('PAN/Card Number', 'CRITICAL', 'CWE-359', 'Remove hardcoded card numbers immediately.'),
    }
    for item in _ensure_list(findings_raw.get('binary_strings', [])):
        if not isinstance(item, dict):
            continue
        for field, (label, severity, cwe, remediation) in _binary_field_meta.items():
            field_data = item.get(field, {})
            if isinstance(field_data, list):
                field_data = _ensure_dict(field_data)
            if not isinstance(field_data, dict):
                field_data = {}
            for provider, values in field_data.items():
                for val in _ensure_list(values):
                    all_findings.append({
                        'id': f'SECRET_{finding_counter:03d}',
                        'severity': severity,
                        'title': f'{provider.upper()} {label} in Native Binary',
                        'category': 'hardcoded_secret',
                        'component': 'Native Binary (.so)',
                        'method': '',
                        'description': f'A {provider} {label.lower()} was found hardcoded in the native binary.',
                        'evidence': str(val)[:100],
                        'data_flow': f'Native Binary → Hardcoded {label}',
                        'attack_scenario': f'Attacker runs strings on .so files to extract {label.lower()}s.',
                        'poc': f'strings lib*.so | grep -i "{provider}"',
                        'remediation': remediation,
                        'confidence': 'medium',
                        'cwe': cwe,
                        'audit_category': 'Secret Management',
                        'source': 'binary_strings'
                    })
                    finding_counter += 1

    # Build summary
    severity_counts = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'INFO': 0}
    category_counts = {}
    source_counts = {}

    for f in all_findings:
        sev = f.get('severity', 'UNKNOWN').upper()
        if sev in severity_counts:
            severity_counts[sev] += 1
        cat = f.get('audit_category', 'Unknown')
        category_counts[cat] = category_counts.get(cat, 0) + 1
        src = f.get('source', 'unknown')
        source_counts[src] = source_counts.get(src, 0) + 1

    summary_data = data.get('summary', {})
    if isinstance(summary_data, list):
        summary_data = _ensure_dict(summary_data)
    if not isinstance(summary_data, dict):
        summary_data = {}

    return {
        'framework': 'secret_scan',
        'framework_label': 'Secret & Firebase Scan',
        'scan_type': 'secret_analysis',
        'summary': {
            'total_findings': len(all_findings),
            'by_severity': severity_counts,
            'by_category': category_counts,
            'by_source': source_counts
        },
        'findings': all_findings,
        'metadata': summary_data
    }


def normalize_generic_output(data):
    """Generic normalization for unknown framework types"""

    if isinstance(data, list):
        data = _ensure_dict(data)
    if not isinstance(data, dict):
        data = {}

    findings = []
    if 'findings' in data:
        findings = _ensure_list(data.get('findings', []))
    elif 'results' in data:
        findings = _ensure_list(data.get('results', []))

    severity_counts = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'INFO': 0}
    category_counts = {}

    for finding in findings:
        if not isinstance(finding, dict):
            continue
        sev = finding.get('severity', 'UNKNOWN').upper()
        if sev in severity_counts:
            severity_counts[sev] += 1
        cat = finding.get('category', 'Unknown')
        category_counts[cat] = category_counts.get(cat, 0) + 1

    return {
        'framework': 'unknown',
        'framework_label': 'Unknown Framework',
        'scan_type': 'framework_analysis',
        'summary': {
            'total_findings': len(findings),
            'by_severity': severity_counts,
            'by_category': category_counts
        },
        'findings': findings,
        'metadata': data
    }