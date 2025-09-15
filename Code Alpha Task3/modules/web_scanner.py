import os
import re
import ssl
import json
import time
import logging
import requests
from bs4 import BeautifulSoup
from urllib.parse import urlparse, urljoin, parse_qs
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

# ─── Configuration ───────────────────────────────────────────────────────────
TIMEOUT     = 10
USER_AGENT  = "VulXplore/1.0"
BASE_DIR    = os.path.dirname(os.path.abspath(__file__))
REPORT_DIR  = os.path.join(BASE_DIR, "reports")
PAYLOAD_DIR = os.path.join(BASE_DIR, "payloads")
os.makedirs(REPORT_DIR, exist_ok=True)

# ─── Logger & HTTP Session ──────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s: %(message)s",
    datefmt="%H:%M:%S"
)
logger = logging.getLogger(__name__)
session = requests.Session()
session.headers.update({"User-Agent": USER_AGENT})

# ─── Load payloads ────────────────────────────────────────────────────────────
def load_payloads():
    payloads = {}
    for fname in os.listdir(PAYLOAD_DIR):
        if not fname.endswith('.txt'):
            continue
        category = os.path.splitext(fname)[0]
        path = os.path.join(PAYLOAD_DIR, fname)
        with open(path, encoding='utf-8') as f:
            lines = [l.strip() for l in f if l.strip() and not l.startswith('#')]
        payloads[category] = lines
    return payloads

PAYLOADS = load_payloads()

# ─── Helpers ─────────────────────────────────────────────────────────────────
def sanitize_url(url):
    """
    Ensure URL starts with http:// or https://,
    strip only surrounding whitespace and any fragment (#...),
    but keep the query string intact.
    """
    url = url.strip()
    if not url.startswith(('http://', 'https://')):
        raise ValueError("Invalid URL format")
    # Drop any trailing fragment (#...)
    if '#' in url:
        url = url.split('#', 1)[0]
    # Optionally drop a trailing slash
    return url.rstrip('/')


def map_severity(text):
    t = text.lower()
    if 'critical' in t or 'exploit' in t:
        return 'Critical'
    if 'high' in t or 'unauthorized' in t:
        return 'High'
    if 'medium' in t or 'warning' in t:
        return 'Medium'
    return 'Low'

# ─── Site Crawling ───────────────────────────────────────────────────────────

def crawl_endpoints(base_url, max_pages=50):
    base = urlparse(base_url)
    base_netloc = base.netloc
    seen, to_crawl = set(), [base_url]
    forms_map = {}

    while to_crawl and len(seen) < max_pages:
        url = to_crawl.pop(0)
        if url in seen: continue
        seen.add(url)
        try:
            r = session.get(url, timeout=TIMEOUT)
            soup = BeautifulSoup(r.text, 'html.parser')
            for a in soup.select('a[href]'):
                href = a['href']
                full = urljoin(base_url, href)
                p = urlparse(full)
                endpoint = f"{p.scheme}://{p.netloc}{p.path}"

                # NEW: same-host regardless of scheme
                if p.netloc == base_netloc and endpoint not in seen:
                    to_crawl.append(endpoint)

                # extract query params
                if p.query:
                    params = list(parse_qs(p.query).keys())
                    if params:
                        forms_map.setdefault(endpoint, set()).update(params)

            # form inputs as before
            for form in soup.select('form'):
                action = urljoin(url, form.get('action', url))
                params = [inp['name'] for inp in form.select('input[name]')]
                if params:
                    forms_map.setdefault(action, set()).update(params)

        except Exception:
            pass

    return {u: list(ps) for u, ps in forms_map.items()}


# ─── Enhanced Checks ──────────────────────────────────────────────────────────
def check_security_headers(url):
    findings = []
    try:
        r = session.get(url, timeout=TIMEOUT)
        required = {
            'Content-Security-Policy': None,
            'X-Frame-Options': 'DENY',
            'X-Content-Type-Options': 'nosniff',
            'Strict-Transport-Security': None
        }
        for header, val in required.items():
            got = r.headers.get(header)
            if not got or (val and val not in got):
                desc = f"Missing/invalid header: {header}"
                findings.append({
                    'category': 'security_headers',
                    'description': desc,
                    'severity': map_severity('Medium')
                })
    except Exception:
        pass
    return findings

def check_robots_txt(base_url):
    findings = []
    seen = set()
    try:
        r = session.get(urljoin(base_url, '/robots.txt'), timeout=TIMEOUT)
        for line in r.text.splitlines():
            if line.lower().startswith('disallow'):
                path = line.split(':',1)[1].strip()
                if path in seen:
                    continue
                seen.add(path)
                desc = f"Disallowed path in robots.txt: {path}"
                findings.append({
                    'category':'robots',
                    'description':desc,
                    'severity':map_severity('Low')
                })
    except Exception:
        pass
    return findings


def check_sqli_timing(endpoint, param):
    findings = []
    payload = "1' OR IF(1=1,SLEEP(5),0)-- "
    try:
        start = time.time()
        session.get(f"{endpoint}?{param}={payload}", timeout=TIMEOUT+3)
        if time.time() - start > 4:
            desc = f"Time-based SQLi on {param}"
            findings.append({
                'category': 'sql_injection',
                'description': desc,
                'severity': 'High'
            })
    except Exception:
        pass
    return findings

# ─── Base Checks ─────────────────────────────────────────────────────────────
def check_sql_injection_base(endpoint, param=None):
    findings = []
    for p in PAYLOADS.get('sql_injection', []):
        target = f"{endpoint}?search={p}"
        try:
            r = session.get(target, timeout=TIMEOUT)
            if re.search(r"syntax|error", r.text, re.I):
                desc = f"SQL injection with payload {p}"
                findings.append({
                    'category': 'sql_injection',
                    'payload': p,
                    'description': desc,
                    'severity': map_severity(desc)
                })
        except Exception:
            pass
    return findings

def check_xss_base(endpoint, param=None):
    findings = []
    for p in PAYLOADS.get('xss', []):
        target = f"{endpoint}?search={p}"
        try:
            r = session.get(target, timeout=TIMEOUT)
            if p in r.text:
                desc = f"XSS with payload {p}"
                findings.append({
                    'category': 'xss',
                    'payload': p,
                    'description': desc,
                    'severity': map_severity(desc)
                })
        except Exception:
            pass
    return findings

def check_csrf_base(endpoint, param=None):
    findings = []
    try:
        r = session.get(endpoint, timeout=TIMEOUT)
        for keyword in PAYLOADS.get('csrf', []):
            if keyword.lower() in r.text.lower():
                desc = "CSRF token missing or detected in page"
                findings.append({
                    'category': 'csrf',
                    'description': desc,
                    'severity': map_severity(desc)
                })
                break
    except Exception:
        pass
    return findings

def check_ssl_certificate_base(endpoint, param=None):
    findings = []
    host = urlparse(endpoint).netloc
    try:
        cert = ssl.get_server_certificate((host, 443))
        if cert:
            desc = "Valid SSL certificate present"
            findings.append({
                'category': 'ssl_certificate',
                'description': desc,
                'severity': map_severity(desc)
            })
    except Exception as e:
        desc = f"SSL error: {e}"
        findings.append({
            'category': 'ssl_certificate',
            'description': desc,
            'severity': map_severity('High')
        })
    return findings

def check_directory_traversal_base(endpoint, param=None):
    findings = []
    for p in PAYLOADS.get('traversal', []):
        target = f"{endpoint}?file={p}"
        try:
            r = session.get(target, timeout=TIMEOUT)
            if re.search(r"root:|system32", r.text, re.I):
                desc = f"Directory traversal with payload {p}"
                findings.append({
                    'category': 'traversal',
                    'payload': p,
                    'description': desc,
                    'severity': map_severity(desc)
                })
        except Exception:
            pass
    return findings

def check_command_injection_base(endpoint, param=None):
    findings = []
    for p in PAYLOADS.get('cmd', []):
        target = f"{endpoint}?cmd={p}"
        try:
            r = session.get(target, timeout=TIMEOUT)
            if 'ls' in r.text or 'sh' in r.text:
                desc = f"Command injection with payload {p}"
                findings.append({
                    'category': 'command_injection',
                    'payload': p,
                    'description': desc,
                    'severity': map_severity(desc)
                })
        except Exception:
            pass
    return findings

def check_insecure_deserialization_base(endpoint, param=None):
    findings = []
    for p in PAYLOADS.get('deserialization', []):
        try:
            r = session.post(endpoint, data=p, timeout=TIMEOUT)
            if re.search(r"error|exception", r.text, re.I):
                desc = f"Insecure deserialization with payload {p}"
                findings.append({
                    'category': 'deserialization',
                    'payload': p,
                    'description': desc,
                    'severity': map_severity(desc)
                })
        except Exception:
            pass
    return findings

def fuzz_input_base(endpoint, param=None):
    findings = []
    for p in PAYLOADS.get('fuzzing', []):
        try:
            r = session.get(f"{endpoint}?input={p}", timeout=TIMEOUT)
            if re.search(r"error|exception|traceback", r.text, re.I):
                desc = f"Fuzzing error with payload length {len(p)}"
                findings.append({
                    'category': 'fuzzing',
                    'payload': p[:30] + '...',
                    'description': desc,
                    'severity': map_severity(desc)
                })
        except Exception:
            pass
    return findings

def check_api_security_base(endpoint, param=None):
    findings = []
    for ep in PAYLOADS.get('api_security', []):
        target = urljoin(endpoint, ep)
        try:
            r = session.get(target, headers={'Authorization':'Bearer invalid'}, timeout=TIMEOUT)
            if r.status_code == 401:
                desc = f"Unauthorized access accepted at {ep}"
                findings.append({
                    'category': 'api_security',
                    'endpoint': ep,
                    'description': desc,
                    'severity': map_severity('High')
                })
            elif r.status_code == 429:
                desc = f"Rate limiting detected on {ep}"
                findings.append({
                    'category': 'api_security',
                    'endpoint': ep,
                    'description': desc,
                    'severity': map_severity('Medium')
                })
        except Exception:
            pass
    return findings

def check_file_inclusion_base(endpoint, param=None):
    findings = []
    for p in PAYLOADS.get('file_inclusion', []):
        try:
            r = session.get(f"{endpoint}?include={p}", timeout=TIMEOUT)
            if 'root:' in r.text:
                desc = f"File inclusion via {p}"
                findings.append({
                    'category': 'file_inclusion',
                    'payload': p,
                    'description': desc,
                    'severity': map_severity(desc)
                })
        except Exception:
            pass
    return findings

def check_email_spoofing_base(endpoint, param=None):
    findings = []
    try:
        r = session.get(endpoint, timeout=TIMEOUT)
        for k in PAYLOADS.get('social_engineering', []):
            if k in r.text:
                desc = "Possible phishing link detected"
                findings.append({
                    'category': 'social_engineering',
                    'description': desc,
                    'severity': map_severity('Medium')
                })
                break
    except Exception:
        pass
    return findings

def check_outdated_libraries_base(endpoint, param=None):
    findings = []
    try:
        r = session.get(endpoint, timeout=TIMEOUT)
        for entry in PAYLOADS.get('outdated_libraries', []):
            name, ver = entry.split(':', 1)
            if ver in r.text:
                desc = f"Outdated {name} {ver}"
                findings.append({
                    'category': 'outdated_libraries',
                    'library': name,
                    'description': desc,
                    'severity': map_severity(desc)
                })
    except Exception:
        pass
    return findings

def check_docker_security_base(endpoint, param=None):
    findings = []
    for p in PAYLOADS.get('docker_security', []):
        try:
            r = session.get(f"http://localhost:2375{p}", timeout=TIMEOUT)
            if r.status_code == 200:
                desc = f"Exposed container path {p}"
                findings.append({
                    'category': 'docker_security',
                    'description': desc,
                    'severity': map_severity('High')
                })
        except Exception:
            pass
    return findings

# ─── Wrapper Checks ───────────────────────────────────────────────────────────
def param_check_sql(endpoint, params):
    findings = []
    for param in params:
        findings.extend(check_sqli_timing(endpoint, param))
        for p in PAYLOADS.get('sql_injection', []):
            try:
                r = session.get(f"{endpoint}?{param}={p}", timeout=TIMEOUT)
                if re.search(r"syntax|error", r.text, re.I):
                    desc = f"SQL injection with payload {p} on param {param}"
                    findings.append({
                        'category': 'sql_injection',
                        'payload': p,
                        'description': desc,
                        'severity': map_severity(desc)
                    })
            except Exception:
                pass
    return findings

def param_check_xss(endpoint, params):
    findings = []
    for param in params:
        for p in PAYLOADS.get('xss', []):
            try:
                r = session.get(f"{endpoint}?{param}={p}", timeout=TIMEOUT)
                if p in r.text:
                    desc = f"XSS with payload {p} on param {param}"
                    findings.append({
                        'category': 'xss',
                        'payload': p,
                        'description': desc,
                        'severity': map_severity(desc)
                    })
            except Exception:
                pass
    return findings

def param_check_csrf(endpoint, params):
    findings = []
    for param in params:
        try:
            r = session.get(f"{endpoint}?{param}=", timeout=TIMEOUT)
            for keyword in PAYLOADS.get('csrf', []):
                if keyword.lower() in r.text.lower():
                    desc = f"CSRF token missing on param {param}"
                    findings.append({
                        'category': 'csrf',
                        'description': desc,
                        'severity': map_severity(desc)
                    })
                    break
        except Exception:
            pass
    return findings

def param_check_directory_traversal(endpoint, params):
    findings = []
    for param in params:
        for p in PAYLOADS.get('traversal', []):
            try:
                r = session.get(f"{endpoint}?{param}={p}", timeout=TIMEOUT)
                if re.search(r"root:|system32", r.text, re.I):
                    desc = f"Directory traversal with payload {p} on param {param}"
                    findings.append({   
                        'category': 'traversal',
                        'payload': p,
                        'description': desc,
                        'severity': map_severity(desc)
                    })
            except Exception:
                pass
    return findings

def param_check_command_injection(endpoint, params):
    findings = []
    for param in params:
        for p in PAYLOADS.get('cmd', []):
            try:
                r = session.get(f"{endpoint}?{param}={p}", timeout=TIMEOUT)
                if 'ls' in r.text or 'sh' in r.text:
                    desc = f"Command injection with payload {p} on param {param}"
                    findings.append({
                        'category': 'command_injection',
                        'payload': p,
                        'description': desc,
                        'severity': map_severity(desc)
                    })
            except Exception:
                pass
    return findings

def param_check_deserialization(endpoint, params):
    findings = []
    for param in params:
        findings.extend(check_insecure_deserialization_base(endpoint))
    return findings

def param_check_fuzzing(endpoint, params):
    findings = []
    for param in params:
        findings.extend(fuzz_input_base(endpoint))
    return findings

def param_check_api_security(endpoint, params):
    findings = []
    for param in params:
        findings.extend(check_api_security_base(endpoint))
    return findings

def param_check_file_inclusion(endpoint, params):
    findings = []
    for param in params:
        findings.extend(check_file_inclusion_base(endpoint))
    return findings

def param_check_social_engineering(endpoint, params):
    findings = []
    for param in params:
        findings.extend(check_email_spoofing_base(endpoint))
    return findings

def param_check_outdated_libraries(endpoint, params):
    findings = []
    for param in params:
        findings.extend(check_outdated_libraries_base(endpoint))
    return findings

def param_check_docker_security(endpoint, params):
    findings = []
    for param in params:
        findings.extend(check_docker_security_base(endpoint))
    return findings

# ─── Main Scan ────────────────────────────────────────────────────────────────

def scan_website(url):
    # ─── 1) Sanitize and log ─────────────────────────────────────────────
    url = sanitize_url(url)
    logger.info(f"Scanning {url}")

    # ─── 2) Crawl for endpoints & params ─────────────────────────────────
    forms = crawl_endpoints(url)
    logger.info(f"crawl_endpoints returned {len(forms)} endpoints with parameters")

    # ─── 2a) Fallback: if the seed URL itself has query params, add them ──
    parsed = urlparse(url)
    if parsed.query:
        seed_ep = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        params  = list(parse_qs(parsed.query).keys())
        existing = set(forms.get(seed_ep, []))
        forms[seed_ep] = list(existing.union(params))
        logger.info(f"Added seed‐URL params for {seed_ep}: {params}")

    module_results = {}

    # ─── 3) Define your param-based checks ────────────────────────────────
    check_funcs = [
        ('sql_injection',      param_check_sql),
        ('xss',                param_check_xss),
        ('csrf',               param_check_csrf),
        ('traversal',          param_check_directory_traversal),
        ('command_injection',  param_check_command_injection),
        ('deserialization',    param_check_deserialization),
        ('fuzzing',            param_check_fuzzing),
        ('api_security',       param_check_api_security),
        ('file_inclusion',     param_check_file_inclusion),
        ('social_engineering', param_check_social_engineering),
        ('outdated_libraries', param_check_outdated_libraries),
        ('docker_security',    param_check_docker_security),
    ]

    # ─── 4) Run all param-based checks in parallel ────────────────────────
    with ThreadPoolExecutor(max_workers=8) as executor:
        futures = {}
        for name, fn in check_funcs:
            for endpoint, params in forms.items():
                # submit(fn, endpoint, [param1, param2, …])
                fut = executor.submit(fn, endpoint, params)
                futures[fut] = (name, endpoint, params)

        for fut in as_completed(futures):
            name, endpoint, params = futures[fut]
            try:
                findings = fut.result() or []
            except Exception as e:
                logger.warning(f"{name} failed on {endpoint}?{params}: {e}")
                findings = []
            module_results.setdefault(name, []).extend(findings)
            logger.info(f" → {name}: {len(findings)} findings on {endpoint}?{params}")

    # ─── 5) Site-wide checks ───────────────────────────────────────────────
    module_results['security_headers'] = check_security_headers(url)
    module_results['robots']           = check_robots_txt(url)

    # ─── 6) Write JSON report ─────────────────────────────────────────────
    ts   = datetime.utcnow().strftime('%Y%m%dT%H%M%SZ')
    host = urlparse(url).netloc.replace(':', '_')
    fname= f"{host}_{ts}.json"
    path = os.path.join(REPORT_DIR, fname)
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(module_results, f, indent=2)
    logger.info(f"Report saved: {path}")

    return module_results

# ─── CLI Entry Point ─────────────────────────────────────────────────────────
if __name__ == '__main__':
    import sys
    if len(sys.argv) != 2:
        print("Usage: python scanner.py <url>")
        sys.exit(1)
    results = scan_website(sys.argv[1])
    total   = sum(len(v) for v in results.values())
    print(f"\nFound {total} issue(s) across {len(results)} categories.")