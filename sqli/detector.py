import requests
import time

def send_payload(url, payload):
    start = time.time()
    try:
        response = requests.get(url + payload, timeout=10)
        elapsed = time.time() - start
        return response.text, response.status_code, elapsed
    except:
        return None, None, None
