import argparse
import json
from rich.console import Console
from rich.table import Table
from checks.dockerfile_audit import audit_dockerfile
from checks.compose_audit import audit_compose
from checks.runtime_audit import audit_runtime

console = Console()

def render_table(title: str, results: list[dict]):
    if not results:
        console.print(f"[green]✔ {title}: No security issues detected.[/green]\n")
        return

    table = Table(title=title, show_lines=True)
    table.add_column("CIS ID", style="bold cyan", no_wrap=True)
    table.add_column("Severity", style="bold")
    table.add_column("Location")
    table.add_column("Security Issue")
    table.add_column("Recommended Fix")

    colors = {"CRITICAL": "bold red", "HIGH": "red", "MEDIUM": "yellow", "LOW": "blue", "INFO": "cyan"}
    for item in results:
        sev = item["severity"]
        cis = item.get("cis_id", "N/A")
        table.add_row(cis, f"[{colors.get(sev, 'white')}]{sev}[/]", item["location"], item["issue"], item["fix"])

    console.print(table)

def main():
    parser = argparse.ArgumentParser(description="Automated Docker Security Audit Tool")
    parser.add_argument("-d", "--dockerfile", help="Path to a Dockerfile to audit")
    parser.add_argument("-c", "--compose", help="Path to a docker-compose.yml file to audit")
    parser.add_argument("-r", "--runtime", action="store_true", help="Audit live running containers")
    parser.add_argument("--json", help="Export full audit report to a JSON file")
    args = parser.parse_args()

    report = {}

    if args.dockerfile:
        report["dockerfile"] = audit_dockerfile(args.dockerfile)
        render_table(f"Dockerfile Audit ({args.dockerfile})", report["dockerfile"])

    if args.compose:
        report["compose"] = audit_compose(args.compose)
        render_table(f"Compose Audit ({args.compose})", report["compose"])

    if args.runtime:
        report["runtime"] = audit_runtime()
        render_table("Live Runtime Container Audit", report["runtime"])

    if args.json:
        with open(args.json, "w", encoding="utf-8") as out:
            json.dump(report, out, indent=2)
        console.print(f"[bold green]Report saved to {args.json}[/bold green]")

if __name__ == "__main__":
    main()
