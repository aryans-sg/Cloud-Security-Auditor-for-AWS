from typing import List, Dict, Any
from .config import Finding, Severity

class EC2Auditor:
    def __init__(self, session=None, mock_data: Dict[str, Any] = None):
        self.session = session
        self.mock_data = mock_data

    def audit(self) -> List[Finding]:
        if self.mock_data:
            return self._audit_mock(self.mock_data)

        findings: List[Finding] = []
        import boto3

        ec2 = self.session.client('ec2') if self.session else boto3.client('ec2')

        # 1. Security Groups Audit
        try:
            sgs = ec2.describe_security_groups().get('SecurityGroups', [])
            for sg in sgs:
                sg_id = sg['GroupId']
                sg_name = sg.get('GroupName', sg_id)
                
                for rule in sg.get('IpPermissions', []):
                    from_port = rule.get('FromPort')
                    to_port = rule.get('ToPort')
                    protocol = rule.get('IpProtocol', '')

                    is_public = any(
                        ip.get('CidrIp') == '0.0.0.0/0' 
                        for ip in rule.get('IpRanges', [])
                    )

                    if not is_public:
                        continue

                    # Check SSH (22)
                    if from_port and to_port and from_port <= 22 <= to_port:
                        findings.append(Finding(
                            control_id="CIS-5.2",
                            control_name="Unrestricted Remote Management Ingress (SSH)",
                            service="VPC/EC2",
                            severity=Severity.CRITICAL,
                            resource_id=sg_id,
                            resource_name=f"{sg_name} ({sg_id})",
                            description="Security group allows unauthenticated TCP ingress from 0.0.0.0/0 to SSH port 22.",
                            remediation="Restrict SSH access to corporate VPN IP ranges or use AWS Systems Manager Session Manager.",
                            is_compliant=False,
                            evidence="Ingress Rule: 0.0.0.0/0 -> Port 22/tcp (Unrestricted)"
                        ))

                    # Check RDP (3389)
                    if from_port and to_port and from_port <= 3389 <= to_port:
                        findings.append(Finding(
                            control_id="CIS-5.2",
                            control_name="Unrestricted Remote Management Ingress (RDP)",
                            service="VPC/EC2",
                            severity=Severity.CRITICAL,
                            resource_id=sg_id,
                            resource_name=f"{sg_name} ({sg_id})",
                            description="Security group allows unrestricted ingress from 0.0.0.0/0 to Microsoft RDP port 3389.",
                            remediation="Revoke 0.0.0.0/0 RDP rule. Tunnel via AWS Client VPN or Bastion.",
                            is_compliant=False,
                            evidence="Ingress Rule: 0.0.0.0/0 -> Port 3389/tcp (Exposed to Internet)"
                        ))
        except Exception as e:
            pass

        # 2. EBS Volume Encryption Audit
        try:
            volumes = ec2.describe_volumes().get('Volumes', [])
            for v in volumes:
                vid = v['VolumeId']
                enc = v.get('Encrypted', False)
                if not enc:
                    findings.append(Finding(
                        control_id="CIS-2.2.1",
                        control_name="EBS Volume Encryption at Rest",
                        service="EBS",
                        severity=Severity.HIGH,
                        resource_id=vid,
                        resource_name=f"EBS Volume {vid}",
                        description="EBS block storage volume is not encrypted at rest.",
                        remediation="Create snapshot of unencrypted volume, copy snapshot with encryption enabled, and restore.",
                        is_compliant=False,
                        evidence=f"Volume {vid} (Size: {v.get('Size', 0)}GB) Encrypted: False"
                    ))
        except Exception as e:
            pass

        return findings

    def _audit_mock(self, data: Dict[str, Any]) -> List[Finding]:
        findings = []
        ec2_data = data.get("ec2", {})

        # Security Groups
        for sg in ec2_data.get("security_groups", []):
            sg_id = sg["group_id"]
            sg_name = sg["group_name"]

            for rule in sg.get("ingress_rules", []):
                cidr = rule.get("cidr")
                port = rule.get("from_port")

                if cidr == "0.0.0.0/0":
                    if port == 22:
                        findings.append(Finding(
                            control_id="CIS-5.2",
                            control_name="Unrestricted Remote Management Ingress (SSH)",
                            service="VPC/EC2",
                            severity=Severity.CRITICAL,
                            resource_id=sg_id,
                            resource_name=f"{sg_name} ({sg_id})",
                            description="Security group permits worldwide internet ingress to SSH port 22.",
                            remediation="Restrict inbound rules to trusted bastion IP or utilize AWS SSM Session Manager.",
                            is_compliant=False,
                            evidence="0.0.0.0/0 allowed on port 22/tcp (Brute force target)"
                        ))
                    elif port == 3389:
                        findings.append(Finding(
                            control_id="CIS-5.2",
                            control_name="Unrestricted Remote Management Ingress (RDP)",
                            service="VPC/EC2",
                            severity=Severity.CRITICAL,
                            resource_id=sg_id,
                            resource_name=f"{sg_name} ({sg_id})",
                            description="Security group allows worldwide internet ingress to Windows RDP port 3389.",
                            remediation="Remove 0.0.0.0/0 ingress; restrict to corporate gateway CIDRs.",
                            is_compliant=False,
                            evidence="0.0.0.0/0 allowed on port 3389/tcp"
                        ))

        # EBS Volumes
        for v in ec2_data.get("ebs_volumes", []):
            vid = v["volume_id"]
            if not v.get("encrypted", False):
                findings.append(Finding(
                    control_id="CIS-2.2.1",
                    control_name="EBS Volume Encryption at Rest",
                    service="EBS",
                    severity=Severity.HIGH,
                    resource_id=vid,
                    resource_name=f"EBS Volume {vid}",
                    description="Storage volume contains unencrypted data blocks, failing data-at-rest protection standards.",
                    remediation="Enable default EBS encryption across account region and re-encrypt root/data volumes.",
                    is_compliant=False,
                    evidence=f"Volume {vid} size: {v.get('size_gb')}GB; Encrypted: False"
                ))

        return findings
