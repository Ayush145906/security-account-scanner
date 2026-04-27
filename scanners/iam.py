"""Scan IAM for users without MFA and stale access keys."""
from datetime import datetime, timezone, timedelta
from botocore.exceptions import ClientError

STALE_DAYS = 90


def scan_iam(session):
    findings = []
    iam = session.client("iam")
    cutoff = datetime.now(timezone.utc) - timedelta(days=STALE_DAYS)

    try:
        users = iam.list_users().get("Users", [])
    except ClientError as e:
        return [{"severity": "ERROR", "resource": "iam", "issue": str(e)}]

    for u in users:
        uname = u["UserName"]

        # MFA check (only relevant if user has a console login)
        try:
            iam.get_login_profile(UserName=uname)
            has_console = True
        except ClientError:
            has_console = False

        if has_console:
            mfa = iam.list_mfa_devices(UserName=uname).get("MFADevices", [])
            if not mfa:
                findings.append({
                    "severity": "HIGH",
                    "resource": f"iam-user/{uname}",
                    "issue": "Console user without MFA",
                })

        # Stale access key check
        try:
            keys = iam.list_access_keys(UserName=uname).get("AccessKeyMetadata", [])
        except ClientError:
            keys = []

        for k in keys:
            if k["Status"] != "Active":
                continue
            if k["CreateDate"] < cutoff:
                age_days = (datetime.now(timezone.utc) - k["CreateDate"]).days
                findings.append({
                    "severity": "MEDIUM",
                    "resource": f"iam-user/{uname}",
                    "issue": f"Access key {k['AccessKeyId']} is {age_days} days old",
                })

    return findings
