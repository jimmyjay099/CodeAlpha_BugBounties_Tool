import requests

def scan(url, mode):
    print(f"[*] Checking SQL Injection vulnerability at: {url}")
    payloads = load_payloads('payloads/sql_payloads.txt')
    results = []
    
    for payload in payloads:
        response = requests.get(f"{url}?id={payload}")
        
        if is_vulnerable(response):
            results.append(f"SQL Injection detected with payload: {payload}")
    
    return results

def load_payloads(file):
    with open(file, 'r') as f:
        return [line.strip() for line in f]

def is_vulnerable(response):
    error_messages = ["you have an error in your SQL syntax", "Warning: mysql"]
    for error in error_messages:
        if error in response.text:
            return True
    return False
