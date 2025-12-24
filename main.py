from crawler import EnhancedCrawler
from xss import XSSScanner
from directory_scanner import DirectoryScanner
from sqli.sqli_scanner import scan_url_for_sqli

from reporting.report_engine import ReportEngine
from reporting.cli_dashboard import CLIDashboard
from reporting.json_exporter import export_json
from reporting.txt_exporter import export_txt

from rich.console import Console
from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn
from rich.panel import Panel
from rich.text import Text

console = Console()

def main():
    # --- Welcome & Ethical Warning ---
    console.print(Panel(
        "[bold cyan]WEB VULNERABILITY SCANNER[/bold cyan]\n"
        "[yellow]Ethical Use Only! Scan only targets you have permission to test.[/yellow]\n"
        "Enter target URL to start scanning."
    ), style="cyan")
    target = console.input("[bold yellow]Target URL:[/bold yellow] ")

    # Initialize reporting engine
    report = ReportEngine()

    # --- Step 1: Crawl ---
    console.print("\n[bold green]Step 1: Crawling the target...[/bold green]")
    crawler = EnhancedCrawler(target)
    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}")) as progress:
        crawl_task = progress.add_task("Crawling...", start=False)
        crawler.start()
        urls = list(crawler.vulnerable_candidates)
        progress.update(crawl_task, completed=1)
    console.print(f"[bold blue]Crawling complete. Found {len(urls)} potential URLs.[/bold blue]")

    # --- Step 2: SQL Injection Scan ---
    console.print("\n[bold green]Step 2: Scanning for SQL Injection...[/bold green]")
    sqli_count = 0
    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}")) as progress:
        sql_task = progress.add_task("Scanning URLs for SQL Injection...", total=len(urls))
        for url in urls:
            findings = scan_url_for_sqli(url)
            report.add_bulk(findings)
            sqli_count += len(findings)
            progress.update(sql_task, advance=1)
    console.print(f"[bold blue]SQL Injection scan completed. Found {sqli_count} potential issues.[/bold blue]")

    # --- Step 3: XSS Scan ---
    console.print("\n[bold green]Step 3: Scanning for XSS vulnerabilities...[/bold green]")
    xss_scanner = XSSScanner()
    xss_findings = xss_scanner.scan(urls)
    report.add_bulk(xss_findings)
    xss_count = len(xss_findings)
    console.print(f"[bold blue]XSS scan completed. Found {xss_count} potential issues.[/bold blue]")

    # --- Step 4: Directory Scan ---
    console.print("\n[bold green]Step 4: Scanning for exposed directories...[/bold green]")
    dir_scanner = DirectoryScanner()
    dir_results = dir_scanner.scan(target)
    for r in dir_results:
        r["type"] = "Directory Exposure"
        report.add(r)

    # --- Step 5: Display & Export Results ---
    console.print("\n[bold green]Step 5: Generating report...[/bold green]")
    findings = report.get_all()

    # Severity-based coloring
    for f in findings:
        severity = f.get("severity", "Info").lower()
        if severity == "high":
            f["colored_type"] = f"[bold red]{f['type']}[/bold red]"
        elif severity == "medium":
            f["colored_type"] = f"[yellow]{f['type']}[/yellow]"
        elif severity == "low":
            f["colored_type"] = f"[green]{f['type']}[/green]"
        else:
            f["colored_type"] = f['type']

    dashboard = CLIDashboard()
    dashboard.show(findings)

    # Export reports
    export_json(findings)
    export_txt(findings)

    # --- Scan Summary ---
    console.print("\n[bold magenta]Scan Summary[/bold magenta]")
    console.print(f"Total URLs scanned: [bold cyan]{len(urls)}[/bold cyan]")
    console.print(f"SQL Injection findings: [bold red]{sqli_count}[/bold red]")
    console.print(f"XSS findings: [bold red]{xss_count}[/bold red]")

    if len(findings) == 0:
        console.print("[bold green]No vulnerabilities found! Target appears safe (ethical scanning only).[/bold green]")
    else:
        console.print("[bold yellow]Scan completed. Review findings carefully and fix issues promptly.[/bold yellow]")

if __name__ == "__main__":
    main()
