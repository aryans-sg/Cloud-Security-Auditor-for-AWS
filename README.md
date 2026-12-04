# ☁️ Cloud Security Auditor for AWS — CIS Foundations Benchmark Engine

---

### 📋 CODTECH IT SOLUTIONS — INTERNSHIP SUBMISSION DETAILS

* **INTERN ID**: **CIS103**
* **FULL NAME**: **Aryan Mohan Kumar Sharma**
* **DOMAIN**: Cyber Security & Ethical Hacking
* **DURATION / NO. OF WEEKS**: 4 Weeks
* **PROJECT NAME**: **CLOUD SECURITY AUDITOR FOR AWS**
* **MENTOR / GUIDANCE**: CodTech IT Solutions Assessment Board

---

## 📌 Project Overview & Scope

The **Cloud Security Auditor for AWS** is an automated Cloud Security Posture Management (CSPM) assessment tool engineered to audit Amazon Web Services (AWS) cloud environments against the **Center for Internet Security (CIS) AWS Foundations Benchmark v3.0**, the **AWS Well-Architected Security Pillar**, and **ISO/IEC 27001** standards.

Cloud misconfigurations represent the leading cause of enterprise data breaches. Organizations frequently expose critical assets through permissive network security groups, unencrypted storage volumes, missing multi-factor authentication (MFA), and public database instances.

This tool evaluates an AWS cloud environment across 4 core infrastructure dimensions:
1. **Identity & Access Management (IAM)**: Root account MFA, console user MFA, and 90-day access key rotation.
2. **Simple Storage Service (S3)**: S3 Block Public Access configuration and Server-Side Encryption (SSE-S3 / SSE-KMS).
3. **Elastic Compute Cloud (EC2) & VPC Security Groups**: Identification of unrestricted ingress (`0.0.0.0/0`) on administrative ports (SSH `22`, RDP `3389`) and unencrypted EBS block storage volumes.
4. **Relational Database Service (RDS)**: Detection of publicly accessible database instances, storage volume encryption, and automated backup retention windows.

The auditor outputs findings in three formats:
* **Interactive Terminal Summary**: Real-time triage with severity badges and step-by-step remediation advice.
* **Executive HTML Dashboard**: Self-contained visual report with compliance percentage, risk metrics, and audit evidence.
* **Structured JSON Report**: Machine-readable format designed for SIEM, compliance archiving, and Jira ticket integration.

---

## 🏗️ Architecture & Audit Flow

```text
               ┌────────────────────────────────────────┐
               │         CLI Execution Controller       │
               │               (auditor.py)             │
               └───────────────────┬────────────────────┘
                                   │
              ┌────────────────────┴────────────────────┐
              ▼                                         ▼
   [ Live AWS Boto3 Session ]               [ Offline Demonstration Mode ]
   - STS Identity Validation                - Simulated Enterprise Cloud
   - IAM, S3, EC2, RDS APIs                 - Zero AWS Credential Dependency
              │                                         │
              └────────────────────┬────────────────────┘
                                   │
                                   ▼
        ┌──────────────────────────────────────────────────────┐
        │             SPECIALIZED DOMAIN AUDITORS              │
        ├──────────────────────────┬───────────────────────────┤
        │ 🔑 IAM Auditor           │ 🪣 S3 Storage Auditor     │
        │ - Root Account MFA       │ - Block Public Access     │
        │ - Console User MFA       │ - Default SSE Encryption  │
        │ - 90-Day Key Expiry      │ - Logging & Versioning    │
        ├──────────────────────────┼───────────────────────────┤
        │ 🛡️ EC2 & VPC Auditor     │ 🗄️ RDS Database Auditor   │
        │ - Ingress 0.0.0.0/0:22   │ - Public IP DNS Exposure  │
        │ - Ingress 0.0.0.0/0:3389 │ - Storage KMS Encryption  │
        │ - Unencrypted EBS Vols   │ - Automated Backup Policy │
        └──────────────────────────┬───────────────────────────┘
                                   │
                                   ▼
        ┌──────────────────────────────────────────────────────┐
        │            CENTRALIZED MULTI-FORMAT REPORT           │
        ├──────────────────────────┬───────────────────────────┤
        │ 🖥️ Terminal Colored CLI │ 📄 aws_audit_report.json  │
        │ 📊 Executive HTML Report │ 🛡️ Compliance Score (%)   │
        └──────────────────────────────────────────────────────┘
```

---

## 🛡️ CIS Controls Audited & Evaluation Matrix

| CIS Control | Service | Severity | Audit Objective & Verification |
| :---: | :---: | :---: | :--- |
| **CIS-1.5** | **IAM** | **CRITICAL** | Verify multi-factor authentication (MFA) is strictly enforced on root user. |
| **CIS-1.10** | **IAM** | **HIGH** | Detect console-accessible IAM user accounts lacking registered MFA devices. |
| **CIS-1.14** | **IAM** | **MEDIUM** | Identify active programmatic access keys exceeding the 90-day rotation lifespan. |
| **CIS-2.1.1** | **S3** | **HIGH** | Ensure default server-side encryption (SSE-S3 or KMS) is active on S3 buckets. |
| **CIS-2.1.5** | **S3** | **HIGH** | Verify S3 Block Public Access (all 4 flags) is enforced to prevent data leaks. |
| **CIS-5.2** | **VPC/EC2**| **CRITICAL** | Flag security groups permitting unrestricted ingress (`0.0.0.0/0`) to SSH (22). |
| **CIS-5.2** | **VPC/EC2**| **CRITICAL** | Flag security groups permitting unrestricted ingress (`0.0.0.0/0`) to RDP (3389). |
| **CIS-2.2.1** | **EBS** | **HIGH** | Audit attached and unattached EBS block storage volumes for encryption. |
| **CIS-2.3.1** | **RDS** | **CRITICAL** | Alert on relational database instances configured with public internet routing. |
| **CIS-2.3.1** | **RDS** | **HIGH** | Verify underlying RDS database storage volumes are encrypted via AWS KMS. |
| **CIS-2.3.2** | **RDS** | **MEDIUM** | Enforce automated database backup retention windows of $\ge$ 7 days. |

---

## ⚡ How to Run Locally

### 1. Prerequisites
* **Python**: `3.9+`, `3.11+`, or `3.14+` installed

### 2. Quick Demonstration Run (No AWS Account Needed!)
The auditor features a built-in **Demonstration Mode** pre-loaded with simulated enterprise cloud infrastructure, allowing anyone (recruiters, professors, evaluators) to run the tool instantly without AWS credentials:

```bash
# Clone and enter directory
cd cloud-security-auditor-aws

# Install dependencies (optional color formatting)
pip install -r requirements.txt

# Execute demonstration audit
python auditor.py
```

This will instantly evaluate the simulated environment, display colored terminal alerts, and generate:
* `aws_security_audit_report.html` (interactive HTML report)
* `aws_security_audit_report.json` (machine-readable compliance data)

### 3. Run Automated Unit Tests
```bash
python -m unittest tests/test_auditors.py
```
*(Runs 4 automated verification tests evaluating CIS detection logic).*

### 4. Live AWS Cloud Audit (Optional)
To audit an actual AWS account, configure your AWS CLI credentials (`aws configure`) or export environment variables:
```bash
export AWS_ACCESS_KEY_ID="AKIA..."
export AWS_SECRET_ACCESS_KEY="..."
export AWS_DEFAULT_REGION="ap-south-1"

# Run live scan
python auditor.py --live --region ap-south-1
```

---

## 📂 Project Directory Structure

```text
cloud-security-auditor-aws/
├── auditor/
│   ├── __init__.py           # Package initialization
│   ├── config.py             # CIS control definitions & finding data models
│   ├── iam_auditor.py        # Identity, root MFA, & access key rotation audit
│   ├── s3_auditor.py         # S3 Block Public Access & encryption audit
│   ├── ec2_auditor.py        # Security group ingress & EBS encryption audit
│   ├── rds_auditor.py        # Database public accessibility & backup audit
│   ├── mock_data.py          # Simulated enterprise AWS cloud infrastructure
│   └── reporter.py           # Terminal, JSON, and executive HTML report generator
├── tests/
│   └── test_auditors.py      # Automated unit tests
├── auditor.py                # Command-line interface entrypoint
├── requirements.txt          # Python dependencies (boto3, colorama)
├── .gitignore                # Excludes virtual environments and artifacts
└── README.md                 # Project documentation & CodTech submission details
```

---

## 📄 Compliance Standards Alignment

* **CIS AWS Foundations Benchmark v3.0.0**
* **NIST Cybersecurity Framework (CSF) v2.0**: Protect (PR.AC, PR.DS) & Detect (DE.CM)
* **ISO/IEC 27001:2022 Control A.8.20**: Network Security & Cloud Isolation
* **PCI-DSS v4.0 Requirement 2 & 3**: Secure Configurations & Data Protection
