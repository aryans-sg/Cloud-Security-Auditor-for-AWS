from typing import List, Dict, Any
from .config import Finding, Severity

class IAMAuditor:
    def __init__(self, session=None, mock_data: Dict[str, Any] = None):
        self.session = session
        self.mock_data = mock_data

    def audit(self) -> List[Finding]:
        findings: List[Finding] = []
        if self.mock_data:
            return self._audit_mock(self.mock_data)
        
        # Real AWS Boto3 Integration
        import boto3
        from datetime import datetime, timezone

        iam = self.session.client('iam') if self.session else boto3.client('iam')

        # 1. Check Root Account MFA
        try:
            summary = iam.get_account_summary().get('SummaryMap', {})
            root_mfa = summary.get('AccountMFAEnabled', 0) == 1
            findings.append(Finding(
                control_id="CIS-1.5",
                control_name="Root Account MFA Enforcement",
                service="IAM",
                severity=Severity.CRITICAL if not root_mfa else Severity.INFO,
                resource_id="root",
                resource_name="AWS Account Root User",
                description="The root user account has unrestricted administrative privileges.",
                remediation="Enable hardware or virtual MFA device on the AWS root account immediately via AWS IAM Console.",
                is_compliant=root_mfa,
                evidence="AccountMFAEnabled=1" if root_mfa else "AccountMFAEnabled=0 (Root MFA is MISSING)"
            ))
        except Exception as e:
            pass

        # 2. Check Users
        try:
            paginator = iam.get_paginator('list_users')
            now = datetime.now(timezone.utc)
            for page in paginator.paginate():
                for user in page['Users']:
                    uname = user['UserName']
                    
                    # Check MFA
                    mfa_devices = iam.list_mfa_devices(UserName=uname).get('MFADevices', [])
                    has_mfa = len(mfa_devices) > 0
                    
                    # Check if user has login profile (console access)
                    has_console = False
                    try:
                        iam.get_login_profile(UserName=uname)
                        has_console = True
                    except Exception:
                        has_console = False

                    if has_console and not has_mfa:
                        findings.append(Finding(
                            control_id="CIS-1.10",
                            control_name="IAM Console User MFA Enforcement",
                            service="IAM",
                            severity=Severity.HIGH,
                            resource_id=user['UserId'],
                            resource_name=uname,
                            description="IAM user has web management console access without mandatory MFA.",
                            remediation="Enforce Virtual MFA or FIDO2 key association for console users.",
                            is_compliant=False,
                            evidence=f"User {uname} has console access enabled but 0 registered MFA devices."
                        ))

                    # Check Access Keys
                    keys = iam.list_access_keys(UserName=uname).get('AccessKeyMetadata', [])
                    for k in keys:
                        if k['Status'] == 'Active':
                            age = (now - k['CreateDate']).days
                            if age > 90:
                                findings.append(Finding(
                                    control_id="CIS-1.14",
                                    control_name="IAM Access Key 90-Day Rotation",
                                    service="IAM",
                                    severity=Severity.MEDIUM,
                                    resource_id=k['AccessKeyId'],
                                    resource_name=f"{uname} ({k['AccessKeyId']})",
                                    description="Active programmatic access key has not been rotated within the 90-day threshold.",
                                    remediation="Rotate access key, update CI/CD pipelines, and deactivate stale key.",
                                    is_compliant=False,
                                    evidence=f"Key {k['AccessKeyId']} was generated {age} days ago (limit: 90 days)."
                                ))
        except Exception as e:
            pass

        return findings

    def _audit_mock(self, data: Dict[str, Any]) -> List[Finding]:
        findings = []
        iam_data = data.get("iam", {})

        # CIS 1.5: Root MFA
        root_mfa = iam_data.get("root_mfa_enabled", False)
        findings.append(Finding(
            control_id="CIS-1.5",
            control_name="Root Account MFA Enforcement",
            service="IAM",
            severity=Severity.CRITICAL if not root_mfa else Severity.INFO,
            resource_id="root",
            resource_name="AWS Account Root User",
            description="The root account possesses unrestricted superuser cloud permissions.",
            remediation="Enable hardware security key (FIDO2) or virtual authenticator app on root account.",
            is_compliant=root_mfa,
            evidence="Root MFA: " + ("Enabled" if root_mfa else "DISABLED (Immediate Triage)")
        ))

        # Users
        for user in iam_data.get("users", []):
            uname = user["username"]
            if user.get("password_enabled") and not user.get("mfa_active"):
                findings.append(Finding(
                    control_id="CIS-1.10",
                    control_name="IAM Console User MFA Enforcement",
                    service="IAM",
                    severity=Severity.HIGH,
                    resource_id=f"iam-user-{uname}",
                    resource_name=uname,
                    description="User has AWS Management Console login enabled without secondary factor authentication.",
                    remediation="Apply IAM conditional policy enforcing aws:MultiFactorAuthPresent.",
                    is_compliant=False,
                    evidence=f"Console login password enabled; MFA Active: False."
                ))

            for key in user.get("access_keys", []):
                if key["status"] == "Active" and key["age_days"] > 90:
                    findings.append(Finding(
                        control_id="CIS-1.14",
                        control_name="IAM Access Key 90-Day Rotation",
                        service="IAM",
                        severity=Severity.MEDIUM,
                        resource_id=key["key_id"],
                        resource_name=f"{uname} ({key['key_id']})",
                        description=f"Access key age is {key['age_days']} days, exceeding maximum recommended 90-day lifespan.",
                        remediation="Issue replacement access key and revoke previous key pair.",
                        is_compliant=False,
                        evidence=f"Key {key['key_id']} age: {key['age_days']} days (Threshold: 90)."
                    ))

        return findings
