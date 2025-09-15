import requests
import jwt

def check_oauth_token_leakage(oauth_url):
    print(f"[*] Checking OAuth token leakage at: {oauth_url}")
    response = requests.post(oauth_url, data={"client_id": "test", "client_secret": "secret"})
    
    token = response.json().get("access_token")
    
    if not jwt.decode(token, verify=False):  # Weak decoding without secret verification
        return "Potential OAuth token leakage detected"
    
    return "OAuth token management appears secure"
