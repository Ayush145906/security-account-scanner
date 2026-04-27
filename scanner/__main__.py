"""Security Account Scanner CLI entry point."""
import json
import sys
from pathlib import Path

import boto3
import click
from rich.console import Console
from rich.table import Table

# Make sibling `scanners` package importable
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from scanners import scan_s3, scan_iam, scan_security_groups, scan_detective_services  # noqa: E402

console = Console()

SEVERITY_COLOR = {
    "CRITICAL": "bold red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "cyan",
    "INFO": "blue",
    "ERROR": "magenta",
}


@click.command()
@click.option("--profile", default=None, help="AWS profile name")
@click.option("--regions", default="us-east-1", help="Comma-separated regions")
@click.option("--output", default="report.json", help="JSON report output path")
def main(profile, regions, output):
    """Scan an AWS account for common security misconfigurations."""
    session = boto3.Session(profile_name=profile) if profile else boto3.Session()
    region_list = [r.strip() for r in regions.split(",") if r.strip()]

    all_findings = []

    with console.status("[bold green]Scanning S3 (global)..."):
        all_findings.extend(scan_s3(session))

    with console.status("[bold green]Scanning IAM (global)..."):
        all_findings.extend(scan_iam(session))

    for region in region_list:
        with console.status(f"[bold green]Scanning region {region}..."):
            all_findings.extend(scan_security_groups(session, region))
            all_findings.extend(scan_detective_services(session, region))

    # Print table
    table = Table(title=f"Security Findings ({len(all_findings)})", show_lines=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Resource")
    table.add_column("Issue")

    severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4, "ERROR": 5}
    all_findings.sort(key=lambda f: severity_order.get(f["severity"], 99))

    for f in all_findings:
        color = SEVERITY_COLOR.get(f["severity"], "white")
        table.add_row(f"[{color}]{f['severity']}[/{color}]", f["resource"], f["issue"])

    console.print(table)

    # Write JSON
    Path(output).write_text(json.dumps(all_findings, indent=2, default=str))
    console.print(f"\n[bold]Report written to[/bold] {output}")


if __name__ == "__main__":
    main()
