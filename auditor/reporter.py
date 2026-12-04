import json
from typing import List, Dict, Any
from datetime import datetime, timezone
from .config import Finding, Severity

try:
    from colorama import init, Fore, Style
    init(autoreset=True)
    HAS_COLOR = True
except ImportError:
    HAS_COLOR = False

class Reporter:
    def __init__(self, findings: List[Finding], account_info: Dict[str, Any]):
        self.findings = findings
        self.account_info = account_info
        self.timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    def print_terminal_summary(self):
        total = len(self.findings)
        non_compliant = [f for f in self.findings if not f.is_compliant]
        compliant = [f for f in self.findings if f.is_compliant]

        crit_count = sum(1 for f in non_compliant if f.severity == Severity.CRITICAL)
        high_count = sum(1 for f in non_compliant if f.severity == Severity.HIGH)
        med_count = sum(1 for f in non_compliant if f.severity == Severity.MEDIUM)

        # Compliance score (0-100%)
        compliance_pct = round((len(compliant) / total * 100)) if total > 0 else 100

        print("\n" + "=" * 80)
        print(" 🛡️  AWS CLOUD SECURITY AUDITOR — CIS FOUNDATIONS BENCHMARK REPORT")
        print("=" * 80)
        print(f" Account ID   : {self.account_info.get('account_id', 'Unknown')}")
        print(f" Environment  : {self.account_info.get('account_alias', 'AWS Cloud Production')}")
        print(f" Target Region: {self.account_info.get('region', 'All Regions')}")
        print(f" Timestamp    : {self.timestamp}")
        print(f" Posture Score: {compliance_pct}% Compliant | {len(non_compliant)} Security Misconfigurations")
        print("-" * 80)

        # Print Critical & High Findings First
        print("\n🔍 HIGHEST PRIORITY SECURITY FINDINGS:")
        for idx, f in enumerate(non_compliant, 1):
            sev_badge = f"[{f.severity}]"
            if HAS_COLOR:
                if f.severity == Severity.CRITICAL:
                    sev_badge = f"{Fore.RED}{Style.BRIGHT}[CRITICAL]{Style.RESET_ALL}"
                elif f.severity == Severity.HIGH:
                    sev_badge = f"{Fore.YELLOW}{Style.BRIGHT}[HIGH]{Style.RESET_ALL}"
                elif f.severity == Severity.MEDIUM:
                    sev_badge = f"{Fore.CYAN}[MEDIUM]{Style.RESET_ALL}"

            print(f"\n {idx}. {sev_badge} {f.control_id}: {f.control_name} ({f.service})")
            print(f"    Resource    : {f.resource_name}")
            print(f"    Evidence    : {f.evidence}")
            print(f"    Remediation : {f.remediation}")

        print("\n" + "=" * 80)
        print(f" Summary: {crit_count} Critical | {high_count} High | {med_count} Medium | {len(compliant)} Passed Controls")
        print("=" * 80 + "\n")

    def export_json(self, filepath: str = "aws_security_audit_report.json"):
        report = {
            "audit_metadata": {
                "account_id": self.account_info.get("account_id"),
                "account_alias": self.account_info.get("account_alias"),
                "region": self.account_info.get("region"),
                "timestamp": self.timestamp,
                "framework": "CIS AWS Foundations Benchmark v3.0",
                "auditor": "Vishwajit Rawlo (CIS102)"
            },
            "summary_metrics": {
                "total_controls_evaluated": len(self.findings),
                "non_compliant_count": sum(1 for f in self.findings if not f.is_compliant),
                "compliant_count": sum(1 for f in self.findings if f.is_compliant),
                "critical_findings": sum(1 for f in self.findings if not f.is_compliant and f.severity == Severity.CRITICAL),
                "high_findings": sum(1 for f in self.findings if not f.is_compliant and f.severity == Severity.HIGH),
                "medium_findings": sum(1 for f in self.findings if not f.is_compliant and f.severity == Severity.MEDIUM)
            },
            "findings": [
                {
                    "control_id": f.control_id,
                    "control_name": f.control_name,
                    "service": f.service,
                    "severity": f.severity,
                    "resource_id": f.resource_id,
                    "resource_name": f.resource_name,
                    "is_compliant": f.is_compliant,
                    "description": f.description,
                    "evidence": f.evidence,
                    "remediation": f.remediation
                }
                for f in self.findings
            ]
        }

        with open(filepath, "w", encoding="utf-8") as file:
            json.dump(report, file, indent=2)
        print(f"✅ JSON compliance report exported to: {filepath}")

    def export_html(self, filepath: str = "aws_security_audit_report.html"):
        non_compliant = [f for f in self.findings if not f.is_compliant]
        compliant = [f for f in self.findings if f.is_compliant]
        total = len(self.findings)
        compliance_pct = round((len(compliant) / total * 100)) if total > 0 else 100

        rows = ""
        for f in self.findings:
            badge_color = "#ef4444" if f.severity == "CRITICAL" else ("#f97316" if f.severity == "HIGH" else ("#eab308" if f.severity == "MEDIUM" else "#10b981"))
            status_text = "PASS" if f.is_compliant else "FAIL"
            status_color = "#10b981" if f.is_compliant else "#ef4444"

            rows += f"""
            <tr style="border-bottom: 1px solid #1e293b;">
                <td style="padding: 12px; font-weight: bold; color: {badge_color};">{f.severity}</td>
                <td style="padding: 12px; font-family: monospace; color: #93c5fd;">{f.control_id}</td>
                <td style="padding: 12px;"><strong>{f.control_name}</strong><br><small style="color:#64748b;">{f.service}</small></td>
                <td style="padding: 12px; font-family: monospace; color: #cbd5e1;">{f.resource_name}</td>
                <td style="padding: 12px; font-weight: bold; color: {status_color};">{status_text}</td>
                <td style="padding: 12px; font-size: 12px; color: #cbd5e1;">{f.evidence}<br><span style="color:#38bdf8;"><strong>Remediation:</strong> {f.remediation}</span></td>
            </tr>
            """

        html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>AWS Cloud Security Audit Report</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background-color: #020617; color: #f8fafc; margin: 0; padding: 24px; }}
        .container {{ max-width: 1200px; margin: auto; }}
        .header {{ background: #0f172a; padding: 24px; border-radius: 12px; border: 1px solid #1e293b; margin-bottom: 24px; display: flex; justify-content: space-between; align-items: center; }}
        .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 16px; margin-bottom: 24px; }}
        .card {{ background: #0f172a; border: 1px solid #1e293b; padding: 20px; border-radius: 12px; text-align: center; }}
        .card-val {{ font-size: 32px; font-weight: bold; margin-top: 8px; }}
        table {{ width: 100%; border-collapse: collapse; background: #0f172a; border-radius: 12px; overflow: hidden; border: 1px solid #1e293b; }}
        th {{ background: #1e293b; color: #94a3b8; text-transform: uppercase; font-size: 11px; letter-spacing: 0.05em; padding: 12px; text-align: left; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <div>
                <h1 style="margin: 0; font-size: 24px; color: #ffffff;">🛡️ AWS Cloud Security Audit Report</h1>
                <p style="margin: 4px 0 0 0; color: #94a3b8; font-size: 13px;">CIS AWS Foundations Benchmark v3.0 Evaluation • Auditor: Vishwajit Rawlo (CIS102)</p>
            </div>
            <div style="text-align: right; font-size: 12px; color: #94a3b8;">
                Account: <strong>{self.account_info.get('account_id')} ({self.account_info.get('account_alias')})</strong><br>
                Generated: {self.timestamp}
            </div>
        </div>

        <div class="cards">
            <div class="card">
                <div style="font-size: 12px; color: #94a3b8;">Compliance Score</div>
                <div class="card-val" style="color: #10b981;">{compliance_pct}%</div>
            </div>
            <div class="card">
                <div style="font-size: 12px; color: #94a3b8;">Critical Findings</div>
                <div class="card-val" style="color: #ef4444;">{sum(1 for f in non_compliant if f.severity == 'CRITICAL')}</div>
            </div>
            <div class="card">
                <div style="font-size: 12px; color: #94a3b8;">High Findings</div>
                <div class="card-val" style="color: #f97316;">{sum(1 for f in non_compliant if f.severity == 'HIGH')}</div>
            </div>
            <div class="card">
                <div style="font-size: 12px; color: #94a3b8;">Total Audited Controls</div>
                <div class="card-val" style="color: #38bdf8;">{total}</div>
            </div>
        </div>

        <table>
            <thead>
                <tr>
                    <th>Severity</th>
                    <th>CIS Control</th>
                    <th>Security Check & Service</th>
                    <th>Resource Target</th>
                    <th>Status</th>
                    <th>Evidence & Remediation Guidance</th>
                </tr>
            </thead>
            <tbody>
                {rows}
            </tbody>
        </table>
    </div>
</body>
</html>
"""
        with open(filepath, "w", encoding="utf-8") as file:
            file.write(html_content)
        print(f"✅ HTML executive audit report exported to: {filepath}")
