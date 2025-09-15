import requests

def scan(url):
    print(f"[*] Checking File Upload vulnerability at: {url}")
    # Try to upload a file with malicious extension
    files = {'file': ('evil.php', '<?php echo "vulnerable"; ?>', 'application/x-php')}
    
    response = requests.post(f"{url}/upload", files=files)
    
    if "file uploaded" in response.text:
        if requests.get(f"{url}/uploads/evil.php").status_code == 200:
            return "File Upload vulnerability detected"
    
    return "No File Upload vulnerability detected"
