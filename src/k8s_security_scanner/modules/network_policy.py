"""
Network Policy Analyzer
Analyzes network policies for security issues
"""

import logging
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)


class NetworkPolicyAnalyzer:
    """Analyzes network policy configurations"""

    def __init__(self, scanner):
        self.scanner = scanner
        self.networking_v1 = scanner.networking_v1
        self.core_v1 = scanner.core_v1

    def analyze(self, namespaces: Optional[List[str]] = None) -> Dict:
        """
        Analyze network policies

        Args:
            namespaces: List of namespaces to analyze (None for all)

        Returns:
            Dictionary containing network policy findings
        """
        findings = []

        # Get all namespaces if not specified
        if namespaces is None:
            ns_list = self.core_v1.list_namespace()
            namespaces = [ns.metadata.name for ns in ns_list.items]

        # Check network policies per namespace
        for namespace in namespaces:
            findings.extend(self._check_namespace_isolation(namespace))
            findings.extend(self._check_network_policies(namespace))
            findings.extend(self._check_egress_policies(namespace))

        return {
            "findings": findings,
            "total_findings": len(findings),
            "critical": len([f for f in findings if f["severity"] == "critical"]),
            "high": len([f for f in findings if f["severity"] == "high"]),
            "medium": len([f for f in findings if f["severity"] == "medium"]),
            "low": len([f for f in findings if f["severity"] == "low"]),
        }

    def _check_namespace_isolation(self, namespace: str) -> List[Dict]:
        """Check if namespace has network isolation"""
        findings = []

        try:
            # Skip system namespaces
            if namespace in ["kube-system", "kube-public", "kube-node-lease"]:
                return findings

            network_policies = self.networking_v1.list_namespaced_network_policy(namespace)

            if len(network_policies.items) == 0:
                # Check if there are any pods in the namespace
                pods = self.core_v1.list_namespaced_pod(namespace)
                if len(pods.items) > 0:
                    findings.append({
                        "severity": "high",
                        "category": "Network Policy",
                        "title": "Namespace without network policies",
                        "description": f"Namespace '{namespace}' has pods but no network policies",
                        "resource": f"Namespace: {namespace}",
                        "remediation": "Implement default deny network policy and specific allow policies"
                    })

        except Exception as e:
            logger.warning(f"Could not check namespace isolation for {namespace}: {e}")

        return findings

    def _check_network_policies(self, namespace: str) -> List[Dict]:
        """Check network policy configurations"""
        findings = []

        try:
            network_policies = self.networking_v1.list_namespaced_network_policy(namespace)

            # Check for default deny policy
            has_default_deny_ingress = False
            has_default_deny_egress = False

            for policy in network_policies.items:
                # Check for default deny all ingress
                if (policy.spec.pod_selector and
                    not policy.spec.pod_selector.match_labels and
                    policy.spec.policy_types and
                    "Ingress" in policy.spec.policy_types and
                    not policy.spec.ingress):
                    has_default_deny_ingress = True

                # Check for default deny all egress
                if (policy.spec.pod_selector and
                    not policy.spec.pod_selector.match_labels and
                    policy.spec.policy_types and
                    "Egress" in policy.spec.policy_types and
                    not policy.spec.egress):
                    has_default_deny_egress = True

                # Check for overly permissive ingress rules
                if policy.spec.ingress:
                    for ingress_rule in policy.spec.ingress:
                        if ingress_rule.from_:
                            for from_rule in ingress_rule.from_:
                                # Check for allow from all namespaces
                                if from_rule.namespace_selector and not from_rule.namespace_selector.match_labels:
                                    findings.append({
                                        "severity": "medium",
                                        "category": "Network Policy",
                                        "title": "Network policy allows traffic from all namespaces",
                                        "description": f"Policy '{policy.metadata.name}' allows ingress from all namespaces",
                                        "resource": f"NetworkPolicy: {namespace}/{policy.metadata.name}",
                                        "remediation": "Restrict ingress to specific namespaces using labels"
                                    })

                                # Check for CIDR ranges that allow all
                                if from_rule.ip_block and from_rule.ip_block.cidr:
                                    if from_rule.ip_block.cidr in ["0.0.0.0/0", "::/0"]:
                                        findings.append({
                                            "severity": "high",
                                            "category": "Network Policy",
                                            "title": "Network policy allows traffic from any IP",
                                            "description": f"Policy '{policy.metadata.name}' allows ingress from any IP address",
                                            "resource": f"NetworkPolicy: {namespace}/{policy.metadata.name}",
                                            "remediation": "Restrict CIDR ranges to specific known networks"
                                        })

            # Report if default deny policies are missing
            if not has_default_deny_ingress and namespace not in ["kube-system", "kube-public"]:
                pods = self.core_v1.list_namespaced_pod(namespace)
                if len(pods.items) > 0:
                    findings.append({
                        "severity": "high",
                        "category": "Network Policy",
                        "title": "No default deny ingress policy",
                        "description": f"Namespace '{namespace}' lacks default deny ingress policy",
                        "resource": f"Namespace: {namespace}",
                        "remediation": "Create default deny ingress NetworkPolicy"
                    })

            if not has_default_deny_egress and namespace not in ["kube-system", "kube-public"]:
                pods = self.core_v1.list_namespaced_pod(namespace)
                if len(pods.items) > 0:
                    findings.append({
                        "severity": "medium",
                        "category": "Network Policy",
                        "title": "No default deny egress policy",
                        "description": f"Namespace '{namespace}' lacks default deny egress policy",
                        "resource": f"Namespace: {namespace}",
                        "remediation": "Create default deny egress NetworkPolicy"
                    })

        except Exception as e:
            logger.warning(f"Could not check network policies in namespace {namespace}: {e}")

        return findings

    def _check_egress_policies(self, namespace: str) -> List[Dict]:
        """Check egress policy configurations"""
        findings = []

        try:
            network_policies = self.networking_v1.list_namespaced_network_policy(namespace)

            for policy in network_policies.items:
                if policy.spec.egress:
                    for egress_rule in policy.spec.egress:
                        if egress_rule.to:
                            for to_rule in egress_rule.to:
                                # Check for egress to all external IPs
                                if to_rule.ip_block and to_rule.ip_block.cidr:
                                    if to_rule.ip_block.cidr in ["0.0.0.0/0", "::/0"]:
                                        # Check if there are exceptions
                                        if not to_rule.ip_block._except:
                                            findings.append({
                                                "severity": "medium",
                                                "category": "Network Policy",
                                                "title": "Network policy allows egress to any IP",
                                                "description": f"Policy '{policy.metadata.name}' allows egress to any IP address",
                                                "resource": f"NetworkPolicy: {namespace}/{policy.metadata.name}",
                                                "remediation": "Restrict egress to specific IP ranges or use DNS-based policies"
                                            })

                        # Check for ports
                        if egress_rule.ports:
                            for port in egress_rule.ports:
                                # Warn about common dangerous ports
                                if port.port:
                                    dangerous_ports = [22, 23, 3389, 5432, 3306, 27017, 6379]
                                    if port.port in dangerous_ports:
                                        findings.append({
                                            "severity": "low",
                                            "category": "Network Policy",
                                            "title": f"Egress allowed to sensitive port {port.port}",
                                            "description": f"Policy '{policy.metadata.name}' allows egress to port {port.port}",
                                            "resource": f"NetworkPolicy: {namespace}/{policy.metadata.name}",
                                            "remediation": "Review if egress to this port is necessary"
                                        })

        except Exception as e:
            logger.warning(f"Could not check egress policies in namespace {namespace}: {e}")

        return findings
