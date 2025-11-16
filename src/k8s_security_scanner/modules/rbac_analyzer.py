"""
RBAC Policy Analyzer
Analyzes Role-Based Access Control policies for security issues
"""

import logging
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)


class RBACAnalyzer:
    """Analyzes RBAC policies for security issues"""

    DANGEROUS_VERBS = ["*", "create", "update", "patch", "delete", "deletecollection"]
    DANGEROUS_RESOURCES = ["secrets", "pods", "deployments", "daemonsets", "statefulsets",
                           "roles", "rolebindings", "clusterroles", "clusterrolebindings",
                           "serviceaccounts", "persistentvolumes"]
    PRIVILEGED_GROUPS = ["system:masters", "cluster-admin"]

    def __init__(self, scanner):
        self.scanner = scanner
        self.rbac_v1 = scanner.rbac_v1
        self.core_v1 = scanner.core_v1

    def analyze(self, namespaces: Optional[List[str]] = None) -> Dict:
        """
        Analyze RBAC policies

        Args:
            namespaces: List of namespaces to analyze (None for all)

        Returns:
            Dictionary containing RBAC findings
        """
        findings = []

        # Get all namespaces if not specified
        if namespaces is None:
            ns_list = self.core_v1.list_namespace()
            namespaces = [ns.metadata.name for ns in ns_list.items]

        # Check ClusterRoles
        findings.extend(self._check_cluster_roles())

        # Check ClusterRoleBindings
        findings.extend(self._check_cluster_role_bindings())

        # Check Roles per namespace
        for namespace in namespaces:
            findings.extend(self._check_roles(namespace))
            findings.extend(self._check_role_bindings(namespace))

        # Check service accounts
        for namespace in namespaces:
            findings.extend(self._check_service_accounts(namespace))

        return {
            "findings": findings,
            "total_findings": len(findings),
            "critical": len([f for f in findings if f["severity"] == "critical"]),
            "high": len([f for f in findings if f["severity"] == "high"]),
            "medium": len([f for f in findings if f["severity"] == "medium"]),
            "low": len([f for f in findings if f["severity"] == "low"]),
        }

    def _check_cluster_roles(self) -> List[Dict]:
        """Check ClusterRole definitions for overly permissive permissions"""
        findings = []

        try:
            cluster_roles = self.rbac_v1.list_cluster_role()

            for role in cluster_roles.items:
                # Skip system roles
                if role.metadata.name.startswith("system:"):
                    continue

                if not role.rules:
                    continue

                for rule in role.rules:
                    # Check for wildcard permissions
                    if "*" in (rule.verbs or []):
                        findings.append({
                            "severity": "critical",
                            "category": "RBAC",
                            "title": "ClusterRole with wildcard verb permissions",
                            "description": f"ClusterRole '{role.metadata.name}' has wildcard (*) verb permissions",
                            "resource": f"ClusterRole: {role.metadata.name}",
                            "remediation": "Replace wildcard permissions with specific verbs"
                        })

                    if "*" in (rule.resources or []):
                        findings.append({
                            "severity": "critical",
                            "category": "RBAC",
                            "title": "ClusterRole with wildcard resource permissions",
                            "description": f"ClusterRole '{role.metadata.name}' has wildcard (*) resource permissions",
                            "resource": f"ClusterRole: {role.metadata.name}",
                            "remediation": "Replace wildcard permissions with specific resources"
                        })

                    # Check for dangerous resource + verb combinations
                    resources = rule.resources or []
                    verbs = rule.verbs or []

                    if "secrets" in resources and any(v in verbs for v in ["get", "list", "watch", "*"]):
                        findings.append({
                            "severity": "high",
                            "category": "RBAC",
                            "title": "ClusterRole with secrets read access",
                            "description": f"ClusterRole '{role.metadata.name}' can read secrets cluster-wide",
                            "resource": f"ClusterRole: {role.metadata.name}",
                            "remediation": "Limit secrets access to specific namespaces using Roles"
                        })

                    if "pods/exec" in resources or "pods/attach" in resources:
                        findings.append({
                            "severity": "high",
                            "category": "RBAC",
                            "title": "ClusterRole with pod exec/attach permissions",
                            "description": f"ClusterRole '{role.metadata.name}' can exec/attach to pods",
                            "resource": f"ClusterRole: {role.metadata.name}",
                            "remediation": "Remove pod exec/attach permissions or limit to specific namespaces"
                        })

                    # Check for escalation privileges
                    if "escalate" in verbs or "bind" in verbs:
                        findings.append({
                            "severity": "critical",
                            "category": "RBAC",
                            "title": "ClusterRole with privilege escalation permissions",
                            "description": f"ClusterRole '{role.metadata.name}' has escalate/bind permissions",
                            "resource": f"ClusterRole: {role.metadata.name}",
                            "remediation": "Remove escalate and bind permissions unless absolutely necessary"
                        })

        except Exception as e:
            logger.warning(f"Could not check ClusterRoles: {e}")

        return findings

    def _check_cluster_role_bindings(self) -> List[Dict]:
        """Check ClusterRoleBinding definitions"""
        findings = []

        try:
            bindings = self.rbac_v1.list_cluster_role_binding()

            for binding in bindings.items:
                # Skip system bindings
                if binding.metadata.name.startswith("system:"):
                    continue

                role_name = binding.role_ref.name

                # Check for cluster-admin binding
                if role_name == "cluster-admin":
                    subjects = binding.subjects or []
                    for subject in subjects:
                        if subject.kind == "ServiceAccount":
                            findings.append({
                                "severity": "critical",
                                "category": "RBAC",
                                "title": "ServiceAccount with cluster-admin access",
                                "description": f"ServiceAccount '{subject.name}' has cluster-admin permissions",
                                "resource": f"ClusterRoleBinding: {binding.metadata.name}",
                                "remediation": "Remove cluster-admin binding or use more restrictive role"
                            })

                        if subject.kind == "Group" and subject.name == "system:authenticated":
                            findings.append({
                                "severity": "critical",
                                "category": "RBAC",
                                "title": "All authenticated users have cluster-admin",
                                "description": "All authenticated users have cluster-admin permissions",
                                "resource": f"ClusterRoleBinding: {binding.metadata.name}",
                                "remediation": "Remove this binding immediately"
                            })

                        if subject.kind == "Group" and subject.name == "system:unauthenticated":
                            findings.append({
                                "severity": "critical",
                                "category": "RBAC",
                                "title": "Unauthenticated users have cluster-admin",
                                "description": "Unauthenticated users have cluster-admin permissions",
                                "resource": f"ClusterRoleBinding: {binding.metadata.name}",
                                "remediation": "Remove this binding immediately"
                            })

        except Exception as e:
            logger.warning(f"Could not check ClusterRoleBindings: {e}")

        return findings

    def _check_roles(self, namespace: str) -> List[Dict]:
        """Check Role definitions in a namespace"""
        findings = []

        try:
            roles = self.rbac_v1.list_namespaced_role(namespace)

            for role in roles.items:
                if not role.rules:
                    continue

                for rule in role.rules:
                    # Check for wildcard permissions
                    if "*" in (rule.verbs or []) and "*" in (rule.resources or []):
                        findings.append({
                            "severity": "high",
                            "category": "RBAC",
                            "title": "Role with full wildcard permissions",
                            "description": f"Role '{role.metadata.name}' in namespace '{namespace}' has full wildcard permissions",
                            "resource": f"Role: {namespace}/{role.metadata.name}",
                            "remediation": "Replace wildcard permissions with specific verbs and resources"
                        })

        except Exception as e:
            logger.warning(f"Could not check Roles in namespace {namespace}: {e}")

        return findings

    def _check_role_bindings(self, namespace: str) -> List[Dict]:
        """Check RoleBinding definitions in a namespace"""
        findings = []

        try:
            bindings = self.rbac_v1.list_namespaced_role_binding(namespace)

            for binding in bindings.items:
                subjects = binding.subjects or []

                # Check for default service account bindings
                for subject in subjects:
                    if subject.kind == "ServiceAccount" and subject.name == "default":
                        findings.append({
                            "severity": "medium",
                            "category": "RBAC",
                            "title": "Default ServiceAccount has role binding",
                            "description": f"Default ServiceAccount in namespace '{namespace}' has permissions",
                            "resource": f"RoleBinding: {namespace}/{binding.metadata.name}",
                            "remediation": "Use dedicated ServiceAccounts instead of default"
                        })

        except Exception as e:
            logger.warning(f"Could not check RoleBindings in namespace {namespace}: {e}")

        return findings

    def _check_service_accounts(self, namespace: str) -> List[Dict]:
        """Check ServiceAccount configurations"""
        findings = []

        try:
            service_accounts = self.core_v1.list_namespaced_service_account(namespace)

            for sa in service_accounts.items:
                # Check if automountServiceAccountToken is enabled
                if sa.automount_service_account_token is None or sa.automount_service_account_token:
                    # Check if SA is actually used
                    pods = self.core_v1.list_namespaced_pod(
                        namespace,
                        field_selector=f"spec.serviceAccountName={sa.metadata.name}"
                    )

                    if len(pods.items) == 0 and sa.metadata.name != "default":
                        findings.append({
                            "severity": "low",
                            "category": "RBAC",
                            "title": "Unused ServiceAccount with auto-mount enabled",
                            "description": f"ServiceAccount '{sa.metadata.name}' in '{namespace}' has auto-mount enabled but is not used",
                            "resource": f"ServiceAccount: {namespace}/{sa.metadata.name}",
                            "remediation": "Set automountServiceAccountToken: false or delete unused ServiceAccount"
                        })

        except Exception as e:
            logger.warning(f"Could not check ServiceAccounts in namespace {namespace}: {e}")

        return findings
