import json

def export_json(findings, filename="scan_report.json"):
    with open(filename, "w") as f:
        json.dump(findings, f, indent=4)

    print(f"[✔] JSON report saved as {filename}")

if __name__ == "__main__":
    export_json([])
