"""Check enablement of GuardDuty and Security Hub per region."""
from botocore.exceptions import ClientError


def scan_detective_services(session, region):
    findings = []

    # GuardDuty
    try:
        gd = session.client("guardduty", region_name=region)
        detectors = gd.list_detectors().get("DetectorIds", [])
        if not detectors:
            findings.append({
                "severity": "MEDIUM",
                "resource": f"guardduty/{region}",
                "issue": "GuardDuty not enabled",
            })
    except ClientError as e:
        findings.append({"severity": "INFO", "resource": f"guardduty/{region}", "issue": str(e)})

    # Security Hub
    try:
        sh = session.client("securityhub", region_name=region)
        sh.describe_hub()
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        if code == "InvalidAccessException":
            findings.append({
                "severity": "MEDIUM",
                "resource": f"securityhub/{region}",
                "issue": "Security Hub not enabled",
            })

    return findings
