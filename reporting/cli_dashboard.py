from rich.console import Console
from rich.table import Table
from datetime import datetime

class CLIDashboard:
    def __init__(self):
        self.console = Console()

    def show(self, findings):
        table = Table(title="Scan Summary")

        table.add_column("Module")
        table.add_column("URL")
        table.add_column("Severity")
        table.add_column("Time")

        for f in findings:
            table.add_row(
                f["type"],
                f["url"],
                f["severity"],
                f.get("time", str(datetime.now()))
            )

        self.console.print(table)

# ✅ OPTIONAL TEST (SAFE)
if __name__ == "__main__":
    demo = [{
        "type": "SQL Injection",
        "url": "http://testsite.com?id=1",
        "severity": "High",
        "time": "Demo"
    }]
    CLIDashboard().show(demo)
