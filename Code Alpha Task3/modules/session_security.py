import requests

def test_session_timeout(url):
    print(f"[*] Testing session timeout at: {url}")
    # Example test for session timeout
    session = requests.Session()
    session.get(url)
    
    # Wait for some time to simulate timeout (in production, this would be configurable)
    import time
    time.sleep(600)  # 10 minutes
    
    response = session.get(url)
    if "session expired" in response.text:
        return "Session Timeout working as expected"
    return "Session Timeout vulnerability detected"

def test_session_hijacking(url):
    print(f"[*] Testing session hijacking at: {url}")
    # Simulate stealing cookies and checking HttpOnly/Secure flags
    session = requests.Session()
    response = session.get(url)
    
    cookies = session.cookies.get_dict()
    hijack_possible = False
    
    for cookie in cookies:
        if not cookies[cookie]['httponly'] or not cookies[cookie]['secure']:
            hijack_possible = True
    
    if hijack_possible:
        return "Session Hijacking vulnerability detected"
    return "Session Hijacking protected"
