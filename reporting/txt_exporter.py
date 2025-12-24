def export_txt(findings, filename="scan_report.txt"):
    with open(filename, "w") as f:
        for v in findings:
            f.write(f"""
Type: {v['type']}
URL: {v['url']}
Severity: {v['severity']}
------------------------
""")

    print(f"[✔] TXT report saved as {filename}")

if __name__ == "__main__":
    export_txt([])
