"""Scan security groups for overly permissive ingress rules."""
from botocore.exceptions import ClientError

SENSITIVE_PORTS = {22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "Postgres",
                   1433: "MSSQL", 6379: "Redis", 27017: "MongoDB", 9200: "Elasticsearch"}


def scan_security_groups(session, region):
    findings = []
    ec2 = session.client("ec2", region_name=region)

    try:
        sgs = ec2.describe_security_groups().get("SecurityGroups", [])
    except ClientError as e:
        return [{"severity": "ERROR", "resource": f"ec2/{region}", "issue": str(e)}]

    for sg in sgs:
        sg_id = sg["GroupId"]
        for rule in sg.get("IpPermissions", []):
            open_ipv4 = any(r.get("CidrIp") == "0.0.0.0/0" for r in rule.get("IpRanges", []))
            open_ipv6 = any(r.get("CidrIpv6") == "::/0" for r in rule.get("Ipv6Ranges", []))
            if not (open_ipv4 or open_ipv6):
                continue

            from_port = rule.get("FromPort")
            to_port = rule.get("ToPort")
            proto = rule.get("IpProtocol", "-1")

            # All traffic open
            if proto == "-1":
                findings.append({
                    "severity": "CRITICAL",
                    "resource": f"sg/{sg_id} ({region})",
                    "issue": "All traffic open to the world",
                })
                continue

            # Sensitive port check
            for port, name in SENSITIVE_PORTS.items():
                if from_port is not None and to_port is not None and from_port <= port <= to_port:
                    findings.append({
                        "severity": "HIGH",
                        "resource": f"sg/{sg_id} ({region})",
                        "issue": f"{name} (port {port}) open to the world",
                    })

    return findings
