from collections import Counter

class ReportEngine:
    def __init__(self):
        self.findings = []

    def add(self, vuln):
        standardized = {
            "type": vuln.get("type", "Unknown"),
            "url": vuln.get("url", "N/A"),
            "severity": vuln.get("severity", "Info"),
            "description": vuln.get("reason", vuln.get("type", "No description")),
            "evidence": vuln.get("payload", str(vuln.get("status", ""))),
            "mitigation": self.get_mitigation(vuln.get("type", ""))
        }

       
        for existing in self.findings:
            if (existing["type"], existing["url"]) == (standardized["type"], standardized["url"]):
                return

        self.findings.append(standardized)

    def add_bulk(self, vulnerabilities):
        for v in vulnerabilities:
            self.add(v)

    def get_mitigation(self, vuln_type):
        if "SQL" in vuln_type:
            return "Use prepared statements and input validation"
        if "XSS" in vuln_type:
            return "Escape output and use Content Security Policy"
        if "Directory" in vuln_type or "Found" in vuln_type:
            return "Restrict access to sensitive paths"
        return "Apply secure coding practices"

    def get_all(self):
        return self.findings

    
    def get_summary(self):
        counter = Counter()

        for finding in self.findings:
            counter[finding["type"]] += 1

        return {
            "total": len(self.findings),
            "by_type": dict(counter)
        }
