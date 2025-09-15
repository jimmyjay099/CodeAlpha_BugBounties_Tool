import requests
import time

def test_rate_limiting(url):
    print(f"[*] Testing rate-limiting at: {url}")
    # Make multiple requests to test rate-limiting
    success_responses = 0
    for _ in range(10):
        response = requests.get(url)
        if response.status_code == 200:
            success_responses += 1
        time.sleep(1)  # Add a delay to mimic non-DOS requests
    
    if success_responses == 10:
        return "Rate-limiting not enforced, potential DoS vulnerability"
    return "Rate-limiting appears to be working"
