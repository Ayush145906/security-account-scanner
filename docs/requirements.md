# Requirements Document

## Introduction

The Security Account Scanner is a command-line tool that inspects an AWS account for common security misconfigurations across one or more regions and produces both a human-readable console report and a machine-readable JSON report. It targets four initial finding domains — public S3 buckets, risky IAM posture (missing MFA, stale access keys), overly permissive security group ingress rules, and enablement of AWS detective services (GuardDuty, Security Hub) — with an extensible architecture that allows additional scanners to be added without modifying the core runtime. The tool is intended for use by AWS support and security engineers running ad-hoc audits against accounts reachable through a standard AWS credential chain or a named profile.

## Glossary

- **Scanner**: The Security Account Scanner CLI tool as a whole.
- **Scan_Module**: A pluggable unit of scanning logic that inspects one AWS service or concern (for example S3, IAM, security groups, detective services) and returns a list of Findings.
- **Finding**: A single structured record describing one detected issue, containing at minimum a severity, a resource identifier, and an issue description.
- **Severity**: A classification of finding impact. Allowed values are CRITICAL, HIGH, MEDIUM, LOW, INFO, and ERROR.
- **Report**: The aggregate collection of Findings produced by a single scan run, rendered to the console and written to a JSON file.
- **Console_Report**: The human-readable table rendered to standard output by the Scanner.
- **JSON_Report**: The machine-readable file produced by the Scanner containing all Findings serialized as JSON.
- **AWS_Session**: A boto3 session used by the Scanner to issue AWS API calls, constructed either from a named profile or from the default credential chain.
- **Region**: An AWS region identifier (for example `us-east-1`) passed to region-scoped Scan_Modules.
- **Stale_Access_Key**: An IAM access key whose Status is `Active` and whose CreateDate is older than 90 days.
- **Sensitive_Port**: A TCP port associated with a commonly targeted service. The initial set is 22 (SSH), 3389 (RDP), 3306 (MySQL), 5432 (Postgres), 1433 (MSSQL), 6379 (Redis), 27017 (MongoDB), and 9200 (Elasticsearch).
- **Public_CIDR**: An IP range of `0.0.0.0/0` for IPv4 or `::/0` for IPv6.
- **Detective_Service**: An AWS security service that detects threats or aggregates findings. For this spec the Detective_Services are GuardDuty and Security Hub.

## Requirements

### Requirement 1: Run a Multi-Region Account Scan

**User Story:** As an AWS support engineer, I want to run a single command that scans an AWS account across one or more regions, so that I can produce a consolidated list of security findings without orchestrating each check by hand.

#### Acceptance Criteria

1. WHEN the Scanner is invoked, THE Scanner SHALL construct an AWS_Session from the `--profile` option if provided, and otherwise from the default AWS credential chain.
2. WHEN the Scanner is invoked with a `--regions` option containing a comma-separated list of Region identifiers, THE Scanner SHALL execute every region-scoped Scan_Module once per listed Region.
3. WHEN the Scanner is invoked without a `--regions` option, THE Scanner SHALL use `us-east-1` as the default Region list.
4. THE Scanner SHALL execute every global Scan_Module exactly once per run, independent of the Region list.
5. WHEN all Scan_Modules have completed, THE Scanner SHALL produce a Report containing the union of all Findings returned by those Scan_Modules.

### Requirement 2: Detect Public S3 Buckets

**User Story:** As a security engineer, I want the Scanner to flag S3 buckets that are publicly accessible, so that I can remediate unintended data exposure.

#### Acceptance Criteria

1. THE S3_Scan_Module SHALL enumerate all S3 buckets visible to the AWS_Session.
2. WHERE a bucket has a Public Access Block configuration with all four settings enabled, THE S3_Scan_Module SHALL exclude that bucket from public-exposure checks.
3. IF a bucket has an ACL grant to the `AllUsers` or `AuthenticatedUsers` predefined group, THEN THE S3_Scan_Module SHALL emit a HIGH-severity Finding identifying the bucket, the granted permission, and the grantee URI.
4. IF the bucket policy status reports `IsPublic` as true, THEN THE S3_Scan_Module SHALL emit a HIGH-severity Finding identifying the bucket and noting that the bucket policy marks it as public.
5. IF the S3_Scan_Module fails to list buckets due to an AWS client error, THEN THE S3_Scan_Module SHALL emit a single ERROR-severity Finding containing the client error message and return without raising.

### Requirement 3: Detect IAM Users Without MFA

**User Story:** As a security engineer, I want the Scanner to flag IAM users who can sign in to the console without MFA, so that I can enforce MFA on all human identities.

#### Acceptance Criteria

1. THE IAM_Scan_Module SHALL enumerate all IAM users visible to the AWS_Session.
2. WHERE an IAM user has a login profile, THE IAM_Scan_Module SHALL retrieve the list of MFA devices associated with that user.
3. IF an IAM user has a login profile and zero MFA devices, THEN THE IAM_Scan_Module SHALL emit a HIGH-severity Finding identifying the user and noting that the user is a console user without MFA.
4. IF an IAM user has no login profile, THEN THE IAM_Scan_Module SHALL NOT emit an MFA Finding for that user.

### Requirement 4: Detect Stale IAM Access Keys

**User Story:** As a security engineer, I want the Scanner to flag active access keys older than 90 days, so that I can rotate credentials on a predictable cadence.

#### Acceptance Criteria

1. THE IAM_Scan_Module SHALL enumerate all access keys for each IAM user visible to the AWS_Session.
2. WHERE an access key has Status `Active` and a CreateDate older than 90 days, THE IAM_Scan_Module SHALL classify the key as a Stale_Access_Key.
3. WHEN a Stale_Access_Key is identified, THE IAM_Scan_Module SHALL emit a MEDIUM-severity Finding identifying the owning user, the access key ID, and the age of the key in days.
4. IF an access key has Status other than `Active`, THEN THE IAM_Scan_Module SHALL NOT emit a staleness Finding for that key.
5. IF the IAM_Scan_Module fails to list IAM users due to an AWS client error, THEN THE IAM_Scan_Module SHALL emit a single ERROR-severity Finding containing the client error message and return without raising.

### Requirement 5: Detect Security Groups Open to the Public Internet

**User Story:** As a security engineer, I want the Scanner to flag security groups that expose sensitive ports or all traffic to the public internet, so that I can close off network paths that attackers commonly target.

#### Acceptance Criteria

1. THE SecurityGroups_Scan_Module SHALL enumerate all security groups in the target Region.
2. WHERE an ingress rule contains a Public_CIDR in either its IPv4 ranges or its IPv6 ranges, THE SecurityGroups_Scan_Module SHALL evaluate that rule for exposure.
3. IF an ingress rule open to a Public_CIDR has an IP protocol of `-1`, THEN THE SecurityGroups_Scan_Module SHALL emit a CRITICAL-severity Finding identifying the security group ID and Region and noting that all traffic is open to the world.
4. IF an ingress rule open to a Public_CIDR covers a port range that includes a Sensitive_Port, THEN THE SecurityGroups_Scan_Module SHALL emit a HIGH-severity Finding identifying the security group ID, the Region, the service name, and the Sensitive_Port.
5. WHERE an ingress rule open to a Public_CIDR covers a port range that includes multiple Sensitive_Ports, THE SecurityGroups_Scan_Module SHALL emit one HIGH-severity Finding per matched Sensitive_Port.
6. IF the SecurityGroups_Scan_Module fails to describe security groups in the target Region due to an AWS client error, THEN THE SecurityGroups_Scan_Module SHALL emit a single ERROR-severity Finding containing the Region and the client error message and return without raising.

### Requirement 6: Detect GuardDuty and Security Hub Enablement

**User Story:** As a security engineer, I want the Scanner to report which regions do not have GuardDuty or Security Hub enabled, so that I can ensure detective controls are in place everywhere my workloads run.

#### Acceptance Criteria

1. WHEN a Region is scanned, THE DetectiveServices_Scan_Module SHALL query GuardDuty for the list of detectors in that Region.
2. IF GuardDuty in the target Region returns zero detectors, THEN THE DetectiveServices_Scan_Module SHALL emit a MEDIUM-severity Finding identifying the Region and noting that GuardDuty is not enabled.
3. WHEN a Region is scanned, THE DetectiveServices_Scan_Module SHALL query Security Hub for the hub configuration in that Region.
4. IF Security Hub in the target Region responds with an `InvalidAccessException`, THEN THE DetectiveServices_Scan_Module SHALL emit a MEDIUM-severity Finding identifying the Region and noting that Security Hub is not enabled.
5. IF GuardDuty returns a non-access AWS client error, THEN THE DetectiveServices_Scan_Module SHALL emit an INFO-severity Finding containing the Region and the client error message.

### Requirement 7: Finding Data Model

**User Story:** As a consumer of the Scanner output, I want every Finding to share a consistent shape, so that I can process the Report with downstream tools without special casing each Scan_Module.

#### Acceptance Criteria

1. THE Scanner SHALL represent each Finding as a record containing a `severity` field, a `resource` field, and an `issue` field.
2. THE Scanner SHALL set the `severity` field of every Finding to one of the values CRITICAL, HIGH, MEDIUM, LOW, INFO, or ERROR.
3. THE Scanner SHALL set the `resource` field of every Finding to a non-empty string that identifies the AWS resource or service the Finding refers to.
4. THE Scanner SHALL set the `issue` field of every Finding to a non-empty string describing the detected issue in human-readable form.

### Requirement 8: Human-Readable Console Report

**User Story:** As an engineer running the Scanner interactively, I want a readable table on the console, so that I can triage findings at a glance without opening a file.

#### Acceptance Criteria

1. WHEN the scan completes, THE Scanner SHALL render a Console_Report as a table with columns for Severity, Resource, and Issue.
2. THE Scanner SHALL order Console_Report rows by Severity in the order CRITICAL, HIGH, MEDIUM, LOW, INFO, ERROR.
3. THE Scanner SHALL render each Severity value using a distinct visual style so that CRITICAL, HIGH, MEDIUM, LOW, INFO, and ERROR are visually distinguishable.
4. THE Scanner SHALL include the total Finding count in the Console_Report title.

### Requirement 9: Machine-Readable JSON Report

**User Story:** As an operator integrating the Scanner with other tools, I want a structured JSON output, so that I can diff scans over time and feed findings into ticketing systems.

#### Acceptance Criteria

1. WHEN the scan completes, THE Scanner SHALL write a JSON_Report to the path supplied by the `--output` option.
2. WHEN the Scanner is invoked without an `--output` option, THE Scanner SHALL write the JSON_Report to `report.json` in the current working directory.
3. THE JSON_Report SHALL contain a JSON array whose elements are the Findings produced by the scan run.
4. THE Scanner SHALL serialize every Finding field as valid JSON, converting non-JSON-native values such as timestamps to string form.
5. FOR ALL scan runs, parsing the JSON_Report and re-serializing the resulting Findings SHALL produce a JSON document whose array elements are equivalent to the original Findings (round-trip property).

### Requirement 10: Per-Check Permission Error Isolation

**User Story:** As an engineer running the Scanner with limited-permission roles, I want a single denied API call to not abort the whole scan, so that I still get useful results from the checks that did succeed.

#### Acceptance Criteria

1. IF a Scan_Module encounters an AWS client error while executing, THEN THE Scanner SHALL continue executing the remaining Scan_Modules.
2. IF a Scan_Module encounters an AWS client error while executing, THEN THE Scan_Module SHALL surface that error as a Finding with severity ERROR or INFO rather than by raising an exception out of the Scanner.
3. WHEN one Region produces a Scan_Module error, THE Scanner SHALL still execute all Scan_Modules for the remaining Regions in the Region list.

### Requirement 11: Extensible Scan_Module Architecture

**User Story:** As a developer extending the Scanner, I want to add a new scanner by writing a single module, so that new checks can be contributed without modifying the core runtime.

#### Acceptance Criteria

1. THE Scanner SHALL define a documented interface that every Scan_Module implements, consisting of a callable that accepts an AWS_Session and, for region-scoped Scan_Modules, a Region identifier, and returns a list of Findings.
2. THE Scanner SHALL discover and execute every registered Scan_Module during a scan run without requiring changes to the CLI entry point for each new Scan_Module.
3. WHEN a new Scan_Module is added following the documented interface, THE Scanner SHALL include that Scan_Module in subsequent scan runs without requiring modifications to any existing Scan_Module.
4. THE Scanner SHALL classify each registered Scan_Module as either global or region-scoped, and SHALL invoke region-scoped Scan_Modules once per Region and global Scan_Modules exactly once per run.

### Requirement 12: AWS Credential Source Selection

**User Story:** As an engineer working across multiple AWS accounts, I want to select credentials by AWS profile or fall back to the default credential chain, so that I can scan different accounts without editing configuration files.

#### Acceptance Criteria

1. WHEN the `--profile` option is provided, THE Scanner SHALL construct the AWS_Session using the named profile as resolved by the AWS SDK.
2. WHEN the `--profile` option is not provided, THE Scanner SHALL construct the AWS_Session using the default AWS credential chain.
3. IF the AWS SDK cannot resolve credentials for the selected source, THEN THE Scanner SHALL terminate with a non-zero exit code and print an error message identifying the missing credentials.
