"""
Cluster Configuration Analyzer
Analyzes Kubernetes cluster configuration for security issues
"""

import logging
from typing import Dict, List, Any

logger = logging.getLogger(__name__)


class ClusterConfigAnalyzer:
    """Analyzes cluster-level configuration security"""

    def __init__(self, scanner):
        self.scanner = scanner
        self.core_v1 = scanner.core_v1
        self.apps_v1 = scanner.apps_v1

    def analyze(self) -> Dict:
        """
        Analyze cluster configuration

        Returns:
            Dictionary containing configuration findings
        """
        findings = []

        # Check API server configuration
        findings.extend(self._check_api_server())

        # Check etcd configuration
        findings.extend(self._check_etcd())

        # Check kubelet configuration
        findings.extend(self._check_kubelet())

        # Check control plane components
        findings.extend(self._check_control_plane())

        # Check node security
        findings.extend(self._check_nodes())

        return {
            "findings": findings,
            "total_findings": len(findings),
            "critical": len([f for f in findings if f["severity"] == "critical"]),
            "high": len([f for f in findings if f["severity"] == "high"]),
            "medium": len([f for f in findings if f["severity"] == "medium"]),
            "low": len([f for f in findings if f["severity"] == "low"]),
        }

    def _check_api_server(self) -> List[Dict]:
        """Check API server security configuration"""
        findings = []

        try:
            # Check for kube-system namespace pods (control plane components)
            pods = self.core_v1.list_namespaced_pod("kube-system")

            api_server_pods = [p for p in pods.items if "kube-apiserver" in p.metadata.name]

            for pod in api_server_pods:
                if pod.spec.containers:
                    container = pod.spec.containers[0]
                    args = container.command + (container.args or []) if container.command else (container.args or [])

                    # Check for anonymous auth
                    if "--anonymous-auth=true" in args:
                        findings.append({
                            "severity": "high",
                            "category": "API Server",
                            "title": "Anonymous authentication enabled",
                            "description": "API server has anonymous authentication enabled",
                            "resource": f"Pod: {pod.metadata.name}",
                            "remediation": "Set --anonymous-auth=false in API server configuration"
                        })

                    # Check for insecure port
                    if any("--insecure-port" in arg and "=0" not in arg for arg in args):
                        findings.append({
                            "severity": "critical",
                            "category": "API Server",
                            "title": "Insecure port enabled",
                            "description": "API server insecure port is enabled",
                            "resource": f"Pod: {pod.metadata.name}",
                            "remediation": "Set --insecure-port=0 in API server configuration"
                        })

                    # Check for audit logging
                    if not any("--audit-log-path" in arg for arg in args):
                        findings.append({
                            "severity": "medium",
                            "category": "API Server",
                            "title": "Audit logging not configured",
                            "description": "API server audit logging is not enabled",
                            "resource": f"Pod: {pod.metadata.name}",
                            "remediation": "Configure --audit-log-path and --audit-policy-file"
                        })

                    # Check for authorization modes
                    auth_mode_args = [arg for arg in args if "--authorization-mode" in arg]
                    if auth_mode_args:
                        auth_modes = auth_mode_args[0].split("=")[1] if "=" in auth_mode_args[0] else ""
                        if "AlwaysAllow" in auth_modes:
                            findings.append({
                                "severity": "critical",
                                "category": "API Server",
                                "title": "AlwaysAllow authorization mode enabled",
                                "description": "API server uses AlwaysAllow authorization mode",
                                "resource": f"Pod: {pod.metadata.name}",
                                "remediation": "Remove AlwaysAllow and use RBAC,Node authorization modes"
                            })

                    # Check for admission controllers
                    admission_plugins = [arg for arg in args if "--enable-admission-plugins" in arg]
                    if admission_plugins:
                        plugins = admission_plugins[0].split("=")[1] if "=" in admission_plugins[0] else ""

                        if "PodSecurityPolicy" not in plugins and "PodSecurity" not in plugins:
                            findings.append({
                                "severity": "high",
                                "category": "API Server",
                                "title": "Pod security admission not enabled",
                                "description": "Neither PodSecurityPolicy nor PodSecurity admission controller is enabled",
                                "resource": f"Pod: {pod.metadata.name}",
                                "remediation": "Enable PodSecurity admission controller"
                            })

        except Exception as e:
            logger.warning(f"Could not check API server configuration: {e}")

        return findings

    def _check_etcd(self) -> List[Dict]:
        """Check etcd security configuration"""
        findings = []

        try:
            pods = self.core_v1.list_namespaced_pod("kube-system")
            etcd_pods = [p for p in pods.items if "etcd" in p.metadata.name]

            for pod in etcd_pods:
                if pod.spec.containers:
                    container = pod.spec.containers[0]
                    args = container.command + (container.args or []) if container.command else (container.args or [])

                    # Check for client cert auth
                    if not any("--client-cert-auth" in arg for arg in args):
                        findings.append({
                            "severity": "critical",
                            "category": "etcd",
                            "title": "etcd client certificate authentication not enabled",
                            "description": "etcd does not require client certificate authentication",
                            "resource": f"Pod: {pod.metadata.name}",
                            "remediation": "Set --client-cert-auth=true in etcd configuration"
                        })

                    # Check for peer client cert auth
                    if not any("--peer-client-cert-auth" in arg for arg in args):
                        findings.append({
                            "severity": "high",
                            "category": "etcd",
                            "title": "etcd peer client certificate authentication not enabled",
                            "description": "etcd peer communication does not require client certificates",
                            "resource": f"Pod: {pod.metadata.name}",
                            "remediation": "Set --peer-client-cert-auth=true in etcd configuration"
                        })

        except Exception as e:
            logger.warning(f"Could not check etcd configuration: {e}")

        return findings

    def _check_kubelet(self) -> List[Dict]:
        """Check kubelet configuration on nodes"""
        findings = []

        try:
            nodes = self.core_v1.list_node()

            for node in nodes.items:
                # Check node labels and taints for security
                if node.metadata.labels:
                    # Check if node has any security-related labels
                    if not any(key.startswith("security") or key.startswith("node-restriction")
                              for key in node.metadata.labels.keys()):
                        findings.append({
                            "severity": "low",
                            "category": "Kubelet",
                            "title": "Node missing security labels",
                            "description": f"Node {node.metadata.name} lacks security-related labels",
                            "resource": f"Node: {node.metadata.name}",
                            "remediation": "Add security labels to nodes for better pod scheduling control"
                        })

        except Exception as e:
            logger.warning(f"Could not check kubelet configuration: {e}")

        return findings

    def _check_control_plane(self) -> List[Dict]:
        """Check control plane component security"""
        findings = []

        try:
            # Check scheduler
            pods = self.core_v1.list_namespaced_pod("kube-system")
            scheduler_pods = [p for p in pods.items if "kube-scheduler" in p.metadata.name]

            for pod in scheduler_pods:
                if pod.spec.containers:
                    container = pod.spec.containers[0]
                    args = container.command + (container.args or []) if container.command else (container.args or [])

                    # Check for profiling
                    if not any("--profiling=false" in arg for arg in args):
                        findings.append({
                            "severity": "low",
                            "category": "Control Plane",
                            "title": "Scheduler profiling enabled",
                            "description": "kube-scheduler has profiling enabled",
                            "resource": f"Pod: {pod.metadata.name}",
                            "remediation": "Set --profiling=false in scheduler configuration"
                        })

            # Check controller manager
            controller_pods = [p for p in pods.items if "kube-controller-manager" in p.metadata.name]

            for pod in controller_pods:
                if pod.spec.containers:
                    container = pod.spec.containers[0]
                    args = container.command + (container.args or []) if container.command else (container.args or [])

                    # Check for service account private key
                    if not any("--service-account-private-key-file" in arg for arg in args):
                        findings.append({
                            "severity": "high",
                            "category": "Control Plane",
                            "title": "Service account private key not configured",
                            "description": "Controller manager service account private key not set",
                            "resource": f"Pod: {pod.metadata.name}",
                            "remediation": "Configure --service-account-private-key-file"
                        })

        except Exception as e:
            logger.warning(f"Could not check control plane configuration: {e}")

        return findings

    def _check_nodes(self) -> List[Dict]:
        """Check node security configuration"""
        findings = []

        try:
            nodes = self.core_v1.list_node()

            for node in nodes.items:
                # Check node status
                for condition in node.status.conditions:
                    if condition.type == "Ready" and condition.status != "True":
                        findings.append({
                            "severity": "medium",
                            "category": "Nodes",
                            "title": "Node not ready",
                            "description": f"Node {node.metadata.name} is not in Ready state",
                            "resource": f"Node: {node.metadata.name}",
                            "remediation": "Investigate and fix node issues"
                        })

                # Check for outdated kubelet version
                kubelet_version = node.status.node_info.kubelet_version
                if kubelet_version:
                    # Extract major.minor version
                    version_parts = kubelet_version.lstrip('v').split('.')
                    if len(version_parts) >= 2:
                        try:
                            major = int(version_parts[0])
                            minor = int(version_parts[1])
                            # Check if version is older than 1.25 (example threshold)
                            if major == 1 and minor < 25:
                                findings.append({
                                    "severity": "medium",
                                    "category": "Nodes",
                                    "title": "Outdated kubelet version",
                                    "description": f"Node {node.metadata.name} running kubelet {kubelet_version}",
                                    "resource": f"Node: {node.metadata.name}",
                                    "remediation": "Upgrade kubelet to latest stable version"
                                })
                        except ValueError:
                            pass

        except Exception as e:
            logger.warning(f"Could not check node configuration: {e}")

        return findings
