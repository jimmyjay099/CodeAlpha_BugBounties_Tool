import requests

def scan(url):
    print(f"[*] Checking Directory Traversal vulnerability at: {url}")
    traversal_payloads = ['../', '../../', '../../../', '/etc/passwd', '/windows/win.ini']
    vulnerable = False
    
    for payload in traversal_payloads:
        response = requests.get(f"{url}/{payload}")
        if "root:" in response.text or "windows" in response.text:
            vulnerable = True
            return f"Directory Traversal vulnerability detected with payload: {payload}"
    
    return "No Directory Traversal vulnerability detected"
