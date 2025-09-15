import requests

def scan(url):
    print(f"[*] Checking CSRF token at: {url}")
    response = requests.get(url)
    
    if 'csrf_token' not in response.text:
        return "CSRF token missing: Potential vulnerability"
    return "CSRF token present"
