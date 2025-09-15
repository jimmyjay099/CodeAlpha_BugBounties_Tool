import requests
from selenium import webdriver
from selenium.webdriver.common.by import By
from selenium.webdriver.chrome.options import Options
from selenium.common.exceptions import TimeoutException, NoSuchElementException

def load_payloads(file):
    print(f"[*] Loading payloads from file: {file}")
    """Loads payloads from the given file."""
    try:
        with open(file, 'r') as f:
            return [line.strip() for line in f.readlines()]
    except FileNotFoundError:
        print(f"Error: Payload file {file} not found.")
        return []

def scan(url, mode):
    print(f"[*] Checking XSS vulnerability at: {url}")
    """
    Scans the given URL for XSS vulnerabilities using both basic request-based payload injection
    and Selenium for advanced script execution testing.

    :param url: The target URL to scan.
    :param mode: The scan mode (e.g., passive, active, aggressive).
    :return: List of scan results.
    """
    payloads = load_payloads('payloads/xss_payloads.txt')
    results = []

    # 1. Basic XSS Testing with Requests
    for payload in payloads:
        try:
            response = requests.get(f"{url}?search={payload}", timeout=10)  # Basic GET request with payload
            if payload in response.text:
                results.append(f"XSS detected with payload: {payload}")
        except requests.exceptions.RequestException as e:
            print(f"Error during basic XSS scan with payload '{payload}': {e}")
            continue

    # 2. Advanced XSS Testing with Selenium
    options = Options()
    options.add_argument('--headless')  # Run in headless mode
    driver = webdriver.Chrome(options=options)

    try:
        driver.set_page_load_timeout(60)  # Set timeout for page loading
        driver.get(url)  # Open the URL in Selenium
        for payload in payloads:
            try:
                # Find the input field and submit button using the new Selenium By methods
                input_field = driver.find_element(By.NAME, 'input')  # Adjust this to match the field name on the page
                submit_button = driver.find_element(By.NAME, 'submit')  # Adjust this to match the submit button name

                # Inject the payload
                input_field.clear()
                input_field.send_keys(payload)
                submit_button.click()

                # Check for XSS through script execution
                if driver.find_element(By.TAG_NAME, 'script'):
                    results.append(f"XSS detected through Selenium with payload: {payload}")

            except NoSuchElementException:
                print(f"Could not find input or submit element for payload '{payload}' on {url}")
                continue
            except Exception as e:
                print(f"Error during Selenium XSS scan with payload '{payload}': {e}")
                continue
    except TimeoutException:
        print(f"Error: Timeout while loading the page {url}")
    except Exception as e:
        print(f"Error initializing Selenium for {url}: {e}")
    finally:
        driver.quit()  # Ensure the driver is closed after the scan

    # If no results were found
    if not results:
        results.append("No XSS vulnerabilities detected.")

    return results
