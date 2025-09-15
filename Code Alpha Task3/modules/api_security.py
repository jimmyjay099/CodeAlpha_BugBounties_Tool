import requests

def test_broken_object_level_authorization(api_url):
    print(f"Testing BOLA on {api_url}")
    # Test unauthorized access to an API resource
    response = requests.get(f"{api_url}/users/1")
    if response.status_code == 200:
        return "BOLA vulnerability detected: Access to user 1 without authorization"
    return "No BOLA vulnerability"

def test_mass_assignment(api_url):
    print(f"Testing Mass Assignment on {api_url}")
    # Test if sensitive fields can be updated via mass assignment
    data = {"role": "admin"}
    response = requests.put(f"{api_url}/users/update/1", json=data)
    
    if response.status_code == 200 and "admin" in response.text:
        return "Mass Assignment vulnerability detected"
    return "No Mass Assignment vulnerability"
