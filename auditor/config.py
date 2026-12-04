from dataclasses import dataclass
from typing import Optional, Dict, Any

class Severity:
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

@dataclass
class Finding:
    control_id: str
    control_name: str
    service: str
    severity: str
    resource_id: str
    resource_name: str
    description: str
    remediation: str
    is_compliant: bool
    evidence: str

CIS_BENCHMARKS = {
    "CIS-1.5": "Ensure MFA is enabled for the root user account",
    "CIS-1.10": "Ensure multi-factor authentication (MFA) is enabled for all IAM users with console access",
    "CIS-1.14": "Ensure access keys are rotated every 90 days or less",
    "CIS-2.1.1": "Ensure all S3 buckets employ encryption-at-rest (SSE-S3 or SSE-KMS)",
    "CIS-2.1.5": "Ensure S3 Block Public Access setting is enabled at bucket or account level",
    "CIS-2.1.2": "Ensure S3 Bucket Access Logging is enabled",
    "CIS-5.2": "Ensure no security groups allow ingress from 0.0.0.0/0 to remote management ports (22, 3389)",
    "CIS-5.3": "Ensure no security groups allow unrestricted ingress to database ports (3306, 5432, 1433)",
    "CIS-2.2.1": "Ensure EBS volume encryption is enabled",
    "CIS-2.3.1": "Ensure RDS database instances are not publicly accessible",
    "CIS-2.3.2": "Ensure automated backup retention is configured for RDS instances",
}
