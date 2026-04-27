"""Scan S3 buckets for public exposure."""
from botocore.exceptions import ClientError


def scan_s3(session):
    findings = []
    s3 = session.client("s3")

    try:
        buckets = s3.list_buckets().get("Buckets", [])
    except ClientError as e:
        return [{"severity": "ERROR", "resource": "s3", "issue": str(e)}]

    for b in buckets:
        name = b["Name"]
        # Check public access block
        try:
            pab = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
            fully_blocked = all(pab.values())
        except ClientError:
            fully_blocked = False

        if fully_blocked:
            continue

        # Check ACL grants
        try:
            acl = s3.get_bucket_acl(Bucket=name)
            for grant in acl.get("Grants", []):
                uri = grant.get("Grantee", {}).get("URI", "")
                if "AllUsers" in uri or "AuthenticatedUsers" in uri:
                    findings.append({
                        "severity": "HIGH",
                        "resource": f"s3://{name}",
                        "issue": f"Public ACL grant: {grant['Permission']} to {uri}",
                    })
        except ClientError:
            pass

        # Check bucket policy status
        try:
            status = s3.get_bucket_policy_status(Bucket=name)["PolicyStatus"]
            if status.get("IsPublic"):
                findings.append({
                    "severity": "HIGH",
                    "resource": f"s3://{name}",
                    "issue": "Bucket policy marks bucket as public",
                })
        except ClientError:
            pass

    return findings
