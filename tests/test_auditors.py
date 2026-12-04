import unittest
from auditor.config import Severity
from auditor.mock_data import MOCK_AWS_DATA
from auditor.iam_auditor import IAMAuditor
from auditor.s3_auditor import S3Auditor
from auditor.ec2_auditor import EC2Auditor
from auditor.rds_auditor import RDSAuditor

class TestCloudSecurityAuditor(unittest.TestCase):
    def setUp(self):
        self.data = MOCK_AWS_DATA

    def test_iam_auditor_detects_root_mfa(self):
        auditor = IAMAuditor(mock_data=self.data)
        findings = auditor.audit()
        root_mfa = next((f for f in findings if f.control_id == "CIS-1.5"), None)
        self.assertIsNotNone(root_mfa)
        self.assertEqual(root_mfa.severity, Severity.CRITICAL)
        self.assertFalse(root_mfa.is_compliant)

    def test_s3_auditor_detects_unencrypted_bucket(self):
        auditor = S3Auditor(mock_data=self.data)
        findings = auditor.audit()
        unencrypted = [f for f in findings if f.control_id == "CIS-2.1.1" and not f.is_compliant]
        self.assertTrue(len(unencrypted) > 0)
        self.assertEqual(unencrypted[0].severity, Severity.HIGH)

    def test_ec2_auditor_detects_exposed_ssh(self):
        auditor = EC2Auditor(mock_data=self.data)
        findings = auditor.audit()
        exposed_ssh = [f for f in findings if f.control_id == "CIS-5.2" and "SSH" in f.control_name]
        self.assertTrue(len(exposed_ssh) > 0)
        self.assertEqual(exposed_ssh[0].severity, Severity.CRITICAL)

    def test_rds_auditor_detects_public_database(self):
        auditor = RDSAuditor(mock_data=self.data)
        findings = auditor.audit()
        public_db = [f for f in findings if f.control_id == "CIS-2.3.1" and "Public" in f.control_name]
        self.assertTrue(len(public_db) > 0)
        self.assertEqual(public_db[0].severity, Severity.CRITICAL)

if __name__ == "__main__":
    unittest.main()
