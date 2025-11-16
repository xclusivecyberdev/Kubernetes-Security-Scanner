"""
Unit tests for Kubernetes Security Scanner
"""

import pytest
from unittest.mock import Mock, patch
from k8s_security_scanner.scanner import K8sSecurityScanner


class TestK8sSecurityScanner:
    """Test cases for K8sSecurityScanner"""

    @patch('k8s_security_scanner.scanner.config.load_kube_config')
    @patch('k8s_security_scanner.scanner.client')
    def test_scanner_initialization(self, mock_client, mock_config):
        """Test scanner initialization"""
        scanner = K8sSecurityScanner()
        assert scanner is not None
        assert scanner.core_v1 is not None
        assert scanner.apps_v1 is not None
        assert scanner.rbac_v1 is not None

    @patch('k8s_security_scanner.scanner.config.load_kube_config')
    @patch('k8s_security_scanner.scanner.client')
    def test_scanner_with_kubeconfig(self, mock_client, mock_config):
        """Test scanner with custom kubeconfig"""
        scanner = K8sSecurityScanner(kubeconfig="/path/to/config")
        mock_config.assert_called()

    @patch('k8s_security_scanner.scanner.config.load_kube_config')
    @patch('k8s_security_scanner.scanner.client')
    def test_get_cluster_info(self, mock_client, mock_config):
        """Test cluster info retrieval"""
        # Mock version API
        mock_version = Mock()
        mock_version.git_version = "v1.25.0"
        mock_version.platform = "linux/amd64"

        mock_client.VersionApi.return_value.get_code.return_value = mock_version

        # Mock node list
        mock_node = Mock()
        mock_node.metadata.name = "node-1"
        mock_node.status.node_info.kubelet_version = "v1.25.0"
        mock_node.status.node_info.os_image = "Ubuntu 22.04"
        mock_node.status.node_info.container_runtime_version = "containerd://1.6.0"

        mock_nodes = Mock()
        mock_nodes.items = [mock_node]

        mock_client.CoreV1Api.return_value.list_node.return_value = mock_nodes

        scanner = K8sSecurityScanner()
        info = scanner._get_cluster_info()

        assert info["version"] == "v1.25.0"
        assert info["platform"] == "linux/amd64"
        assert info["node_count"] == 1

    @patch('k8s_security_scanner.scanner.config.load_kube_config')
    @patch('k8s_security_scanner.scanner.client')
    def test_generate_summary(self, mock_client, mock_config):
        """Test summary generation"""
        scanner = K8sSecurityScanner()

        scanner.results = {
            "cluster_config": {
                "findings": [
                    {"severity": "critical"},
                    {"severity": "high"},
                    {"severity": "medium"}
                ]
            },
            "rbac": {
                "findings": [
                    {"severity": "high"},
                    {"severity": "low"}
                ]
            },
            "nsa_cisa_compliance": {
                "total_checks": 20,
                "passed_checks": 15
            }
        }

        summary = scanner._generate_summary()

        assert summary["total_issues"] == 5
        assert summary["critical"] == 1
        assert summary["high"] == 2
        assert summary["medium"] == 1
        assert summary["low"] == 1
        assert summary["compliance_score"] == 75.0


class TestClusterConfigAnalyzer:
    """Test cases for ClusterConfigAnalyzer"""

    @patch('k8s_security_scanner.scanner.config.load_kube_config')
    @patch('k8s_security_scanner.scanner.client')
    def test_check_api_server(self, mock_client, mock_config):
        """Test API server configuration check"""
        from k8s_security_scanner.modules.cluster_config import ClusterConfigAnalyzer

        scanner = Mock()
        scanner.core_v1 = Mock()

        # Mock API server pod
        mock_pod = Mock()
        mock_pod.metadata.name = "kube-apiserver-master"
        mock_pod.spec.containers = [Mock()]
        mock_pod.spec.containers[0].command = ["kube-apiserver"]
        mock_pod.spec.containers[0].args = ["--anonymous-auth=true"]

        mock_pods = Mock()
        mock_pods.items = [mock_pod]

        scanner.core_v1.list_namespaced_pod.return_value = mock_pods

        analyzer = ClusterConfigAnalyzer(scanner)
        findings = analyzer._check_api_server()

        assert len(findings) > 0
        assert any("anonymous" in f["title"].lower() for f in findings)


class TestRBACAnalyzer:
    """Test cases for RBACAnalyzer"""

    @patch('k8s_security_scanner.scanner.config.load_kube_config')
    @patch('k8s_security_scanner.scanner.client')
    def test_check_cluster_roles(self, mock_client, mock_config):
        """Test ClusterRole analysis"""
        from k8s_security_scanner.modules.rbac_analyzer import RBACAnalyzer

        scanner = Mock()
        scanner.rbac_v1 = Mock()
        scanner.core_v1 = Mock()

        # Mock ClusterRole with wildcard permissions
        mock_role = Mock()
        mock_role.metadata.name = "test-role"
        mock_role.rules = [Mock()]
        mock_role.rules[0].verbs = ["*"]
        mock_role.rules[0].resources = ["pods"]

        mock_roles = Mock()
        mock_roles.items = [mock_role]

        scanner.rbac_v1.list_cluster_role.return_value = mock_roles

        analyzer = RBACAnalyzer(scanner)
        findings = analyzer._check_cluster_roles()

        assert len(findings) > 0
        assert any("wildcard" in f["title"].lower() for f in findings)


class TestPodSecurityAnalyzer:
    """Test cases for PodSecurityAnalyzer"""

    @patch('k8s_security_scanner.scanner.config.load_kube_config')
    @patch('k8s_security_scanner.scanner.client')
    def test_check_privileged_containers(self, mock_client, mock_config):
        """Test privileged container detection"""
        from k8s_security_scanner.modules.pod_security import PodSecurityAnalyzer

        scanner = Mock()
        scanner.core_v1 = Mock()

        # Mock namespace
        mock_ns = Mock()
        mock_ns.metadata.name = "test"
        mock_namespaces = Mock()
        mock_namespaces.items = [mock_ns]
        scanner.core_v1.list_namespace.return_value = mock_namespaces

        # Mock pod with privileged container
        mock_pod = Mock()
        mock_pod.metadata.name = "test-pod"
        mock_pod.spec.containers = [Mock()]
        mock_pod.spec.containers[0].name = "test-container"
        mock_pod.spec.containers[0].security_context = Mock()
        mock_pod.spec.containers[0].security_context.privileged = True
        mock_pod.spec.host_pid = False
        mock_pod.spec.host_network = False
        mock_pod.spec.host_ipc = False

        mock_pods = Mock()
        mock_pods.items = [mock_pod]
        scanner.core_v1.list_namespaced_pod.return_value = mock_pods

        analyzer = PodSecurityAnalyzer(scanner)
        analyzer.apps_v1 = Mock()
        analyzer.policy_v1 = Mock()

        findings = analyzer._check_pod_security_contexts("test")

        assert len(findings) > 0
        assert any("privileged" in f["title"].lower() for f in findings)


class TestRemediationEngine:
    """Test cases for RemediationEngine"""

    def test_generate_default_deny_network_policy(self):
        """Test network policy generation"""
        from k8s_security_scanner.modules.remediation import RemediationEngine

        engine = RemediationEngine()
        manifest = engine._generate_default_deny_network_policy("test-namespace")

        assert "apiVersion: networking.k8s.io/v1" in manifest
        assert "kind: NetworkPolicy" in manifest
        assert "test-namespace" in manifest

    def test_generate_secure_pod_security_context(self):
        """Test secure security context generation"""
        from k8s_security_scanner.modules.remediation import RemediationEngine

        engine = RemediationEngine()
        manifest = engine._generate_secure_pod_security_context()

        assert "runAsNonRoot: true" in manifest
        assert "readOnlyRootFilesystem: true" in manifest
        assert "allowPrivilegeEscalation: false" in manifest


class TestReportGenerator:
    """Test cases for ReportGenerator"""

    def test_json_report_generation(self, tmp_path):
        """Test JSON report generation"""
        from k8s_security_scanner.reporting.report_generator import ReportGenerator

        generator = ReportGenerator()
        results = {
            "summary": {
                "total_issues": 10,
                "critical": 2,
                "high": 3,
                "medium": 3,
                "low": 2
            }
        }

        output_file = tmp_path / "test-report.json"
        generator._generate_json(results, str(output_file))

        assert output_file.exists()

        import json
        with open(output_file) as f:
            report = json.load(f)
            assert "results" in report
            assert "generated_at" in report


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
