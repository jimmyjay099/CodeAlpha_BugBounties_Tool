import os
import re

PATTERNS = [
    {"id": "eval_exec", "desc": "Use of eval/exec", "regex": re.compile(r"\b(eval|exec)\s*\(")},
    {"id": "subprocess_shell", "desc": "subprocess with shell=True", "regex": re.compile(r"subprocess\.Popen\(|subprocess\.call\(|subprocess\.run\(")},
    {"id": "hardcoded_password", "desc": "Hardcoded password or secret", "regex": re.compile(r"(password|passwd|secret|api_key|apikey|TOKEN|ACCESS_TOKEN)\s*[:=]\s*['\"]{1}.{1,100}['\"]{1}", re.I)},
    {"id": "insecure_random", "desc": "Use of insecure random (random.random for security)", "regex": re.compile(r"\brandom\.(random|randint|choice)\(")},
    {"id": "http_insecure", "desc": "Plaintext HTTP URLs or credentials in code", "regex": re.compile(r"http://[^\s'\"<>()]+")},
]

def scan_file(path):
    findings = []
    try:
        with open(path, "r", errors="ignore") as f:
            text = f.read()
    except Exception:
        return findings

    for p in PATTERNS:
        for m in p["regex"].finditer(text):
            lineno = text[:m.start()].count("\n") + 1
            snippet = text[m.start():m.start()+120].splitlines()[0]
            findings.append({
                "file": path,
                "pattern_id": p["id"],
                "description": p["desc"],
                "lineno": lineno,
                "snippet": snippet.strip()
            })
    return findings

def scan_codebase(root_dir):
    results = []
    for subdir, dirs, files in os.walk(root_dir):
        for fname in files:
            if fname.endswith((".py", ".js", ".java", ".php", ".rb", ".go", ".c", ".cpp", ".sh")):
                path = os.path.join(subdir, fname)
                results += scan_file(path)
    return results
