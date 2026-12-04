from typing import List, Dict, Any
from .config import Finding, Severity

class RDSAuditor:
    def __init__(self, session=None, mock_data: Dict[str, Any] = None):
        self.session = session
        self.mock_data = mock_data

    def audit(self) -> List[Finding]:
        if self.mock_data:
            return self._audit_mock(self.mock_data)

        findings: List[Finding] = []
        import boto3

        rds = self.session.client('rds') if self.session else boto3.client('rds')

        try:
            instances = rds.describe_db_instances().get('DBInstances', [])
            for db in instances:
                db_id = db['DBInstanceIdentifier']
                public = db.get('PubliclyAccessible', False)
                encrypted = db.get('StorageEncrypted', False)
                retention = db.get('BackupRetentionPeriod', 0)

                # CIS 2.3.1: Publicly accessible
                if public:
                    findings.append(Finding(
                        control_id="CIS-2.3.1",
                        control_name="RDS Database Internet Public Accessibility",
                        service="RDS",
                        severity=Severity.CRITICAL,
                        resource_id=db_id,
                        resource_name=f"RDS Instance {db_id}",
                        description="Database instance is designated as Publicly Accessible with internet DNS resolution.",
                        remediation="Modify RDS instance setting PubliclyAccessible=False and isolate within private subnets.",
                        is_compliant=False,
                        evidence=f"DB {db_id} PubliclyAccessible: True"
                    ))

                # Storage encryption
                if not encrypted:
                    findings.append(Finding(
                        control_id="CIS-2.3.1",
                        control_name="RDS Storage Volume Encryption at Rest",
                        service="RDS",
                        severity=Severity.HIGH,
                        resource_id=db_id,
                        resource_name=f"RDS Instance {db_id}",
                        description="Database storage volume does not utilize KMS encryption.",
                        remediation="Create snapshot, copy with KMS encryption enabled, and restore new instance.",
                        is_compliant=False,
                        evidence=f"DB {db_id} StorageEncrypted: False"
                    ))

                # Automated backup retention
                if retention < 7:
                    findings.append(Finding(
                        control_id="CIS-2.3.2",
                        control_name="RDS Automated Backup Retention Period",
                        service="RDS",
                        severity=Severity.MEDIUM,
                        resource_id=db_id,
                        resource_name=f"RDS Instance {db_id}",
                        description="Database automated backup retention period is less than the 7-day minimum threshold.",
                        remediation="Update BackupRetentionPeriod to a minimum of 7 days (or 30 days for production).",
                        is_compliant=False,
                        evidence=f"DB {db_id} BackupRetentionPeriod: {retention} days (Target: >= 7 days)"
                    ))
        except Exception as e:
            pass

        return findings

    def _audit_mock(self, data: Dict[str, Any]) -> List[Finding]:
        findings = []
        rds_instances = data.get("rds", [])

        for db in rds_instances:
            db_id = db["db_instance_id"]
            public = db.get("publicly_accessible", False)
            encrypted = db.get("storage_encrypted", False)
            retention = db.get("backup_retention_days", 0)

            if public:
                findings.append(Finding(
                    control_id="CIS-2.3.1",
                    control_name="RDS Database Internet Public Accessibility",
                    service="RDS",
                    severity=Severity.CRITICAL,
                    resource_id=db_id,
                    resource_name=f"RDS Instance {db_id}",
                    description="Relational database endpoint has public IP addressing and is resolvable over public internet.",
                    remediation="Disable public accessibility flag; place instance in isolated DB subnet group.",
                    is_compliant=False,
                    evidence=f"Database {db_id} is exposed publicly on internet"
                ))

            if not encrypted:
                findings.append(Finding(
                    control_id="CIS-2.3.1",
                    control_name="RDS Storage Volume Encryption at Rest",
                    service="RDS",
                    severity=Severity.HIGH,
                    resource_id=db_id,
                    resource_name=f"RDS Instance {db_id}",
                    description="Underlying database storage volume lacks cryptographic KMS encryption at rest.",
                    remediation="Migrate database to encrypted storage volume using AWS KMS.",
                    is_compliant=False,
                    evidence="StorageEncrypted: False"
                ))

            if retention < 7:
                findings.append(Finding(
                    control_id="CIS-2.3.2",
                    control_name="RDS Automated Backup Retention Period",
                    service="RDS",
                    severity=Severity.MEDIUM,
                    resource_id=db_id,
                    resource_name=f"RDS Instance {db_id}",
                    description="Disaster recovery automated backup window is below baseline compliance requirements.",
                    remediation="Set automated backup retention window to at least 7-14 days.",
                    is_compliant=False,
                    evidence=f"Retention period: {retention} days (Requires >= 7 days)"
                ))

        return findings
