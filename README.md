# AWS Security Account Scanner

A Python CLI tool that scans an AWS account for common security misconfigurations and reports findings as both a colored console table and a machine-readable JSON file.

Built by a security engineer to speed up ad-hoc account audits.

## What it checks

| Check | Severity | Description |
|---|---|---|
| Public S3 buckets | HIGH | ACL grants to AllUsers/AuthenticatedUsers or public bucket policy |
| IAM console users without MFA | HIGH | Users with console access but no MFA device |
| Stale IAM access keys | MEDIUM | Active keys older than 90 days |
| Open security groups | CRITICAL/HIGH | 0.0.0.0/0 on all traffic or sensitive ports (22, 3389, 3306, 5432, 1433, 6379, 27017, 9200) |
| GuardDuty enablement | MEDIUM | Detectors present per region |
| Security Hub enablement | MEDIUM | Hub configured per region |

## Requirements

- Python 3.9+
- AWS credentials configured via `aws configure` or a named profile
- IAM permissions: `s3:List*`, `iam:List*`, `iam:GetLoginProfile`, `ec2:DescribeSecurityGroups`, `guardduty:ListDetectors`, `securityhub:DescribeHub`

## Install

```bash
git clone https://github.com/<your-username>/security-account-scanner.git
cd security-account-scanner
pip install -r requirements.txt
```

## Usage

```bash
# Default: scan us-east-1 with default credentials
python -m scanner

# Scan multiple regions with a named profile
python -m scanner --profile my-profile --regions us-east-1,us-west-2,eu-west-1

# Custom output file
python -m scanner --output my-account-report.json
```

## Example output

```
                          Security Findings (42)
┌──────────┬───────────────────────────────┬───────────────────────────────┐
│ Severity │ Resource                      │ Issue                         │
├──────────┼───────────────────────────────┼───────────────────────────────┤
│ CRITICAL │ sg/sg-xxxxxxxx (us-east-1)    │ All traffic open to the world │
│ HIGH     │ sg/sg-yyyyyyyy (us-east-1)    │ SSH (port 22) open to world   │
│ HIGH     │ s3://my-bucket                │ Public ACL grant: READ to ... │
│ MEDIUM   │ iam-user/old-user             │ Access key AKIA... is 412 ... │
└──────────┴───────────────────────────────┴───────────────────────────────┘
```

## Architecture

Each check lives in its own module under `scanners/`, following a simple interface:
- Global scanners (S3, IAM): `scan(session) -> list[Finding]`
- Region-scoped scanners (EC2, GuardDuty, Security Hub): `scan(session, region) -> list[Finding]`

Add a new check by dropping a new module in `scanners/` and registering it.

## Project structure

```
security-scanner/
├── scanner/__main__.py       # CLI entry point
├── scanners/
│   ├── s3.py
│   ├── iam.py
│   ├── security_groups.py
│   └── detective_services.py
├── requirements.txt
├── LICENSE
└── README.md
```

## Specification

Full requirements documented in [`docs/requirements.md`](docs/requirements.md). The spec covers 12 testable requirements in EARS (Easy Approach to Requirements Syntax) format.

## License

MIT — see [LICENSE](LICENSE).
