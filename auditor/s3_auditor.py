from typing import List, Dict, Any
from .config import Finding, Severity

class S3Auditor:
    def __init__(self, session=None, mock_data: Dict[str, Any] = None):
        self.session = session
        self.mock_data = mock_data

    def audit(self) -> List[Finding]:
        if self.mock_data:
            return self._audit_mock(self.mock_data)

        findings: List[Finding] = []
        import boto3
        from botocore.exceptions import ClientError

        s3 = self.session.client('s3') if self.session else boto3.client('s3')

        try:
            buckets = s3.list_buckets().get('Buckets', [])
            for b in buckets:
                bname = b['Name']

                # 1. Check Block Public Access
                has_bpa = False
                try:
                    conf = s3.get_public_access_block(Bucket=bname).get('PublicAccessBlockConfiguration', {})
                    has_bpa = all([
                        conf.get('BlockPublicAcls', False),
                        conf.get('IgnorePublicAcls', False),
                        conf.get('BlockPublicPolicy', False),
                        conf.get('RestrictPublicBuckets', False)
                    ])
                except ClientError:
                    has_bpa = False

                if not has_bpa:
                    findings.append(Finding(
                        control_id="CIS-2.1.5",
                        control_name="S3 Block Public Access Enforcement",
                        service="S3",
                        severity=Severity.HIGH,
                        resource_id=bname,
                        resource_name=f"s3://{bname}",
                        description="S3 bucket does not have complete S3 Block Public Access enabled.",
                        remediation="Apply PutPublicAccessBlock configuration setting all 4 parameters to True.",
                        is_compliant=False,
                        evidence=f"Bucket {bname} lacks full PublicAccessBlock configuration."
                    ))

                # 2. Check Encryption at Rest
                has_enc = False
                enc_type = "None"
                try:
                    enc_conf = s3.get_bucket_encryption(Bucket=bname)
                    rules = enc_conf.get('ServerSideEncryptionConfiguration', {}).get('Rules', [])
                    if rules:
                        has_enc = True
                        enc_type = rules[0].get('ApplyServerSideEncryptionByDefault', {}).get('SSEAlgorithm', 'Unknown')
                except ClientError:
                    has_enc = False

                if not has_enc:
                    findings.append(Finding(
                        control_id="CIS-2.1.1",
                        control_name="S3 Bucket Server-Side Encryption at Rest",
                        service="S3",
                        severity=Severity.HIGH,
                        resource_id=bname,
                        resource_name=f"s3://{bname}",
                        description="S3 bucket objects are stored without mandatory server-side encryption.",
                        remediation="Enable Default Encryption on bucket using SSE-S3 (AES-256) or customer-managed KMS key.",
                        is_compliant=False,
                        evidence=f"Bucket {bname} encryption returned ServerSideEncryptionConfigurationNotFoundError."
                    ))
        except Exception as e:
            pass

        return findings

    def _audit_mock(self, data: Dict[str, Any]) -> List[Finding]:
        findings = []
        s3_buckets = data.get("s3", [])

        for b in s3_buckets:
            name = b["name"]

            # CIS 2.1.5: Block Public Access
            bpa = b.get("block_public_access", False)
            if not bpa:
                findings.append(Finding(
                    control_id="CIS-2.1.5",
                    control_name="S3 Block Public Access Enforcement",
                    service="S3",
                    severity=Severity.HIGH,
                    resource_id=name,
                    resource_name=f"s3://{name}",
                    description="Bucket public access controls are not fully engaged, risking unintended exposure.",
                    remediation="Enable S3 Block Public Access (all 4 flags) via AWS Console or CLI.",
                    is_compliant=False,
                    evidence="BlockPublicAccess: False (Potential public data leakage)"
                ))

            # CIS 2.1.1: Server-Side Encryption
            encrypted = b.get("encrypted", False)
            if not encrypted:
                findings.append(Finding(
                    control_id="CIS-2.1.1",
                    control_name="S3 Bucket Server-Side Encryption at Rest",
                    service="S3",
                    severity=Severity.HIGH,
                    resource_id=name,
                    resource_name=f"s3://{name}",
                    description="Objects deposited into this bucket are stored unencrypted at the storage volume tier.",
                    remediation="Enable default bucket encryption with AES256 or AWS KMS key.",
                    is_compliant=False,
                    evidence="Encryption: None (Violates data confidentiality standard)"
                ))
            else:
                findings.append(Finding(
                    control_id="CIS-2.1.1",
                    control_name="S3 Bucket Server-Side Encryption at Rest",
                    service="S3",
                    severity=Severity.INFO,
                    resource_id=name,
                    resource_name=f"s3://{name}",
                    description="Bucket enforces default server-side encryption.",
                    remediation="Maintain existing configuration.",
                    is_compliant=True,
                    evidence=f"Encryption algorithm: {b.get('encryption_type', 'AES256')}"
                ))

        return findings
