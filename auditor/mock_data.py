"""
Realistic simulated AWS cloud inventory used for offline auditing,
unit testing, and demonstration evaluation.
"""

MOCK_AWS_DATA = {
    "account_id": "849201938102",
    "account_alias": "fintech-cloud-prod",
    "region": "ap-south-1",
    
    # 1. IAM Data
    "iam": {
        "root_mfa_enabled": False, # CIS 1.5 BREACH
        "users": [
            {
                "username": "admin-vishwajit",
                "mfa_active": True,
                "password_enabled": True,
                "access_keys": [
                    {"key_id": "AKIAJEXAMPLE1", "status": "Active", "age_days": 42}
                ],
                "attached_policies": ["AdministratorAccess"]
            },
            {
                "username": "deployer-ci-bot",
                "mfa_active": False,
                "password_enabled": False, # Machine account
                "access_keys": [
                    {"key_id": "AKIAJEXAMPLE2", "status": "Active", "age_days": 145} # CIS 1.14 BREACH (>90d)
                ],
                "attached_policies": ["AmazonS3FullAccess"]
            },
            {
                "username": "contractor-dev",
                "mfa_active": False, # CIS 1.10 BREACH (Console user without MFA)
                "password_enabled": True,
                "access_keys": [],
                "attached_policies": ["ReadOnlyAccess"]
            }
        ]
    },

    # 2. S3 Bucket Inventory
    "s3": [
        {
            "name": "fintech-core-prod-database-backups",
            "block_public_access": True,
            "encrypted": True,
            "encryption_type": "aws:kms",
            "logging_enabled": True,
            "versioning": True
        },
        {
            "name": "company-public-assets-static-cdn",
            "block_public_access": False, # CIS 2.1.5 WARNING
            "encrypted": True,
            "encryption_type": "AES256",
            "logging_enabled": False,
            "versioning": False
        },
        {
            "name": "internal-compliance-audit-logs-2026",
            "block_public_access": True,
            "encrypted": False, # CIS 2.1.1 BREACH (No encryption at rest)
            "encryption_type": None,
            "logging_enabled": False,
            "versioning": True
        }
    ],

    # 3. EC2 & VPC Security Groups
    "ec2": {
        "security_groups": [
            {
                "group_id": "sg-01a4bc89ef0123456",
                "group_name": "bastion-host-dmz-sg",
                "vpc_id": "vpc-091238475a",
                "ingress_rules": [
                    {
                        "protocol": "tcp",
                        "from_port": 22,
                        "to_port": 22,
                        "cidr": "0.0.0.0/0", # CIS 5.2 BREACH (Exposed SSH)
                        "description": "Public SSH Administration"
                    }
                ]
            },
            {
                "group_id": "sg-08bc3210987654321",
                "group_name": "internal-postgres-db-sg",
                "vpc_id": "vpc-091238475a",
                "ingress_rules": [
                    {
                        "protocol": "tcp",
                        "from_port": 5432,
                        "to_port": 5432,
                        "cidr": "10.0.0.0/16", # Compliant: restricted private VPC CIDR
                        "description": "App tier database access"
                    }
                ]
            },
            {
                "group_id": "sg-09948271635489012",
                "group_name": "legacy-win-rdp-sg",
                "vpc_id": "vpc-091238475a",
                "ingress_rules": [
                    {
                        "protocol": "tcp",
                        "from_port": 3389,
                        "to_port": 3389,
                        "cidr": "0.0.0.0/0", # CIS 5.2 BREACH (Exposed RDP)
                        "description": "Legacy Remote Desktop"
                    }
                ]
            }
        ],
        "ebs_volumes": [
            {
                "volume_id": "vol-0a1b2c3d4e5f67890",
                "size_gb": 100,
                "state": "in-use",
                "encrypted": True,
                "kms_key_id": "arn:aws:kms:ap-south-1:849201938102:key/12345678"
            },
            {
                "volume_id": "vol-0fedcba9876543210",
                "size_gb": 500,
                "state": "in-use",
                "encrypted": False, # CIS 2.2.1 BREACH (Unencrypted volume)
                "kms_key_id": None
            }
        ]
    },

    # 4. RDS Relational Database Service
    "rds": [
        {
            "db_instance_id": "fintech-core-pg-primary",
            "engine": "postgres",
            "engine_version": "16.2",
            "storage_encrypted": True,
            "publicly_accessible": False, # Compliant
            "backup_retention_days": 14,
            "multi_az": True
        },
        {
            "db_instance_id": "dev-analytics-reporting-db",
            "engine": "mysql",
            "engine_version": "8.0",
            "storage_encrypted": False, # CIS 2.3.1 BREACH
            "publicly_accessible": True, # CIS 2.3.1 CRITICAL BREACH (Public internet database)
            "backup_retention_days": 0, # CIS 2.3.2 BREACH (Backups disabled)
            "multi_az": False
        }
    ]
}
