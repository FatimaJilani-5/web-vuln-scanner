# Web Vulnerability Scanner

This is a Python-based web vulnerability scanner built as a semester project for Information Security. The tool scans web applications for common vulnerabilities.

## Features / Components

- **URL Crawler** – Finds pages and forms to scan.
- **SQL Injection Scanner** – Detects SQLi vulnerabilities.
- **XSS Scanner** – Checks for cross-site scripting issues.
- **Directory Exposure Scanner** – Finds exposed directories/files.
- **Report Engine** – Aggregates results, adds mitigation tips.
- **CLI Interface** – Run scans and view results in terminal.

## Usage

1. Clone the repo
   
2.Install dependencies:

pip install -r requirements.txt


3.Run the scanner:

python main.py

Notes

Ethical use only! Scan only targets you have permission to test.

Supports JSON and TXT report exports