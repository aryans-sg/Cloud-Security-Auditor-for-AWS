#!/usr/bin/env python3
"""
AWS Cloud Security Auditor
Automated CIS Foundations Benchmark & Posture Assessment Engine
Author: Vishwajit Rawlo (Intern ID: CIS102)
CodTech IT Solutions - Cyber Security Internship
"""

import sys
import argparse
from auditor.config import Finding
from auditor.iam_auditor import IAMAuditor
from auditor.s3_auditor import S3Auditor
from auditor.ec2_auditor import EC2Auditor
from auditor.rds_auditor import RDSAuditor
from auditor.reporter import Reporter
from auditor.mock_data import MOCK_AWS_DATA

def main():
    parser = argparse.ArgumentParser(
        description="AWS Cloud Security Auditor — Evaluates cloud accounts against CIS AWS Foundations Benchmark."
    )
    parser.add_argument(
        "--demo", "--mock",
        action="store_true",
        default=True, # Default to demo so anyone running it locally can execute immediately without AWS keys!
        help="Execute in demonstration / offline mode using simulated enterprise AWS cloud inventory (default: True)"
    )
    parser.add_argument(
        "--live",
        action="store_true",
        help="Connect to live AWS account using active AWS Boto3 credentials"
    )
    parser.add_argument(
        "--region",
        default="ap-south-1",
        help="Target AWS Region for regional services (EC2, RDS) (default: ap-south-1)"
    )
    parser.add_argument(
        "--profile",
        default=None,
        help="AWS CLI named profile to authenticate with"
    )
    parser.add_argument(
        "--html",
        default="aws_security_audit_report.html",
        help="Path to generate executive HTML audit report (default: aws_security_audit_report.html)"
    )
    parser.add_argument(
        "--json-output",
        default="aws_security_audit_report.json",
        help="Path to export structured JSON findings (default: aws_security_audit_report.json)"
    )

    args = parser.parse_args()

    # Determine execution mode
    is_live = args.live
    boto_session = None

    if is_live:
        try:
            import boto3
            boto_session = boto3.Session(profile_name=args.profile, region_name=args.region)
            sts = boto_session.client('sts')
            caller = sts.get_caller_identity()
            account_info = {
                "account_id": caller.get("Account"),
                "account_alias": f"Live Account ({caller.get('Arn')})",
                "region": args.region
            }
            print(f"[*] Successfully authenticated to Live AWS Account: {account_info['account_id']}")
        except Exception as e:
            print(f"[!] Unable to connect to Live AWS account: {e}")
            print("[*] Falling back to Demonstration / Simulation Mode.")
            is_live = False

    if not is_live:
        account_info = {
            "account_id": MOCK_AWS_DATA["account_id"],
            "account_alias": MOCK_AWS_DATA["account_alias"],
            "region": MOCK_AWS_DATA["region"]
        }
        print("[*] Running in Offline Demonstration Mode with simulated enterprise cloud assets...")

    mock_payload = MOCK_AWS_DATA if not is_live else None

    # Instantiate specialized service auditors
    auditors = [
        IAMAuditor(session=boto_session, mock_data=mock_payload),
        S3Auditor(session=boto_session, mock_data=mock_payload),
        EC2Auditor(session=boto_session, mock_data=mock_payload),
        RDSAuditor(session=boto_session, mock_data=mock_payload),
    ]

    all_findings = []
    for auditor in auditors:
        all_findings.extend(auditor.audit())

    # Generate Reports
    reporter = Reporter(findings=all_findings, account_info=account_info)
    reporter.print_terminal_summary()
    reporter.export_json(args.json_output)
    reporter.export_html(args.html)

if __name__ == "__main__":
    main()
