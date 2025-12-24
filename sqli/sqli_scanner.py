from .payloads import *
from .detector import send_payload
from .comparer import *

def scan_url_for_sqli(url):
    findings = []

    # Error-based
    for payload in ERROR_BASED:
        text, status, _ = send_payload(url, payload)
        if text and is_error_based(text):
            findings.append({
                "type": "Error-Based SQL Injection",
                "url": url,
                "payload": payload,
                "severity": "High"
            })

    # Boolean-based
    true_text, _, _ = send_payload(url, BOOLEAN_BASED[0])
    false_text, _, _ = send_payload(url, BOOLEAN_BASED[1])

    if true_text and false_text and is_boolean_based(true_text, false_text):
        findings.append({
            "type": "Boolean-Based SQL Injection",
            "url": url,
            "severity": "Medium"
        })

    # Time-based
    for payload in TIME_BASED:
        _, _, elapsed = send_payload(url, payload)
        if elapsed and is_time_based(elapsed):
            findings.append({
                "type": "Time-Based SQL Injection",
                "url": url,
                "payload": payload,
                "severity": "High"
            })

    return findings
