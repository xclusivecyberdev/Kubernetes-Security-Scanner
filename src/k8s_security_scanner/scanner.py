"""
Main Kubernetes Security Scanner
"""

import logging
from typing import Dict, List, Optional
from kubernetes import client, config
from kubernetes.client.rest import ApiException

from .modules.cluster_config import ClusterConfigAnalyzer
from .modules.rbac_analyzer import RBACAnalyzer
from .modules.pod_security import PodSecurityAnalyzer
from .modules.network_policy import NetworkPolicyAnalyzer
from .modules.secrets_audit import SecretsAuditor
from .modules.admission_controller import AdmissionControllerTester
from .modules.nsa_cisa_compliance import NSACISAComplianceChecker
from .modules.vulnerability_scanner import VulnerabilityScanner
from .modules.remediation import RemediationEngine
from .reporting.report_generator import ReportGenerator

logger = logging.getLogger(__name__)


class K8sSecurityScanner:
    """
    Comprehensive Kubernetes Security Assessment Tool
    """

    def __init__(self, kubeconfig: Optional[str] = None, context: Optional[str] = None):
        """
        Initialize the scanner

        Args:
            kubeconfig: Path to kubeconfig file (optional)
            context: Kubernetes context to use (optional)
        """
        self.kubeconfig = kubeconfig
        self.context = context
        self._load_kubernetes_config()

        # Initialize Kubernetes API clients
        self.core_v1 = client.CoreV1Api()
        self.apps_v1 = client.AppsV1Api()
        self.rbac_v1 = client.RbacAuthorizationV1Api()
        self.networking_v1 = client.NetworkingV1Api()
        self.policy_v1 = client.PolicyV1Api()
        self.admissionregistration_v1 = client.AdmissionregistrationV1Api()
        self.version_api = client.VersionApi()

        # Initialize analyzers
        self.cluster_analyzer = ClusterConfigAnalyzer(self)
        self.rbac_analyzer = RBACAnalyzer(self)
        self.pod_security_analyzer = PodSecurityAnalyzer(self)
        self.network_policy_analyzer = NetworkPolicyAnalyzer(self)
        self.secrets_auditor = SecretsAuditor(self)
        self.admission_controller_tester = AdmissionControllerTester(self)
        self.nsa_cisa_checker = NSACISAComplianceChecker(self)
        self.vulnerability_scanner = VulnerabilityScanner(self)
        self.remediation_engine = RemediationEngine()
        self.report_generator = ReportGenerator()

        self.results = {}

    def _load_kubernetes_config(self):
        """Load Kubernetes configuration"""
        try:
            if self.kubeconfig:
                config.load_kube_config(config_file=self.kubeconfig, context=self.context)
            else:
                try:
                    config.load_incluster_config()
                    logger.info("Loaded in-cluster configuration")
                except config.ConfigException:
                    config.load_kube_config(context=self.context)
                    logger.info("Loaded kubeconfig configuration")
        except Exception as e:
            logger.error(f"Failed to load Kubernetes configuration: {e}")
            raise

    def run_full_scan(self, namespaces: Optional[List[str]] = None) -> Dict:
        """
        Run comprehensive security scan

        Args:
            namespaces: List of namespaces to scan (None for all)

        Returns:
            Dictionary containing all scan results
        """
        logger.info("Starting comprehensive Kubernetes security scan")

        self.results = {
            "cluster_info": self._get_cluster_info(),
            "cluster_config": {},
            "rbac": {},
            "pod_security": {},
            "network_policies": {},
            "secrets": {},
            "admission_controllers": {},
            "nsa_cisa_compliance": {},
            "vulnerabilities": {},
            "remediations": [],
            "summary": {}
        }

        # Run all analyzers
        try:
            logger.info("Analyzing cluster configuration...")
            self.results["cluster_config"] = self.cluster_analyzer.analyze()

            logger.info("Analyzing RBAC policies...")
            self.results["rbac"] = self.rbac_analyzer.analyze(namespaces)

            logger.info("Analyzing pod security...")
            self.results["pod_security"] = self.pod_security_analyzer.analyze(namespaces)

            logger.info("Analyzing network policies...")
            self.results["network_policies"] = self.network_policy_analyzer.analyze(namespaces)

            logger.info("Auditing secrets management...")
            self.results["secrets"] = self.secrets_auditor.audit(namespaces)

            logger.info("Testing admission controllers...")
            self.results["admission_controllers"] = self.admission_controller_tester.test()

            logger.info("Checking NSA/CISA compliance...")
            self.results["nsa_cisa_compliance"] = self.nsa_cisa_checker.check_compliance()

            logger.info("Scanning for vulnerabilities...")
            self.results["vulnerabilities"] = self.vulnerability_scanner.scan(namespaces)

            logger.info("Generating remediation suggestions...")
            self.results["remediations"] = self.remediation_engine.generate_remediations(self.results)

            logger.info("Generating summary...")
            self.results["summary"] = self._generate_summary()

        except ApiException as e:
            logger.error(f"Kubernetes API error: {e}")
            raise
        except Exception as e:
            logger.error(f"Scan error: {e}")
            raise

        logger.info("Security scan completed")
        return self.results

    def _get_cluster_info(self) -> Dict:
        """Get basic cluster information"""
        try:
            version = self.version_api.get_code()
            nodes = self.core_v1.list_node()

            return {
                "version": version.git_version,
                "platform": version.platform,
                "node_count": len(nodes.items),
                "nodes": [
                    {
                        "name": node.metadata.name,
                        "version": node.status.node_info.kubelet_version,
                        "os": node.status.node_info.os_image,
                        "container_runtime": node.status.node_info.container_runtime_version
                    }
                    for node in nodes.items
                ]
            }
        except Exception as e:
            logger.error(f"Failed to get cluster info: {e}")
            return {"error": str(e)}

    def _generate_summary(self) -> Dict:
        """Generate summary of findings"""
        summary = {
            "total_issues": 0,
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0,
            "compliance_score": 0
        }

        # Count issues from all modules
        for module_name, module_results in self.results.items():
            if isinstance(module_results, dict) and "findings" in module_results:
                for finding in module_results["findings"]:
                    severity = finding.get("severity", "info").lower()
                    summary["total_issues"] += 1
                    if severity in summary:
                        summary[severity] += 1

        # Calculate compliance score
        total_checks = self.results.get("nsa_cisa_compliance", {}).get("total_checks", 0)
        passed_checks = self.results.get("nsa_cisa_compliance", {}).get("passed_checks", 0)

        if total_checks > 0:
            summary["compliance_score"] = round((passed_checks / total_checks) * 100, 2)

        return summary

    def generate_report(self, output_format: str = "html", output_file: str = "report.html"):
        """
        Generate security assessment report

        Args:
            output_format: Report format (html, json, csv)
            output_file: Output file path
        """
        logger.info(f"Generating {output_format} report: {output_file}")
        self.report_generator.generate(self.results, output_format, output_file)

    def run_module(self, module_name: str, namespaces: Optional[List[str]] = None) -> Dict:
        """
        Run a specific security module

        Args:
            module_name: Name of the module to run
            namespaces: Namespaces to scan

        Returns:
            Module results
        """
        modules = {
            "cluster_config": lambda: self.cluster_analyzer.analyze(),
            "rbac": lambda: self.rbac_analyzer.analyze(namespaces),
            "pod_security": lambda: self.pod_security_analyzer.analyze(namespaces),
            "network_policies": lambda: self.network_policy_analyzer.analyze(namespaces),
            "secrets": lambda: self.secrets_auditor.audit(namespaces),
            "admission_controllers": lambda: self.admission_controller_tester.test(),
            "nsa_cisa_compliance": lambda: self.nsa_cisa_checker.check_compliance(),
            "vulnerabilities": lambda: self.vulnerability_scanner.scan(namespaces),
        }

        if module_name not in modules:
            raise ValueError(f"Unknown module: {module_name}")

        return modules[module_name]()
