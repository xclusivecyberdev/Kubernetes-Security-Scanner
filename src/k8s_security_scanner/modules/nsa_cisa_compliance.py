"""
NSA/CISA Kubernetes Hardening Guide Compliance Checker
Checks compliance with NSA and CISA Kubernetes hardening recommendations
Reference: https://media.defense.gov/2022/Aug/29/2003066362/-1/-1/0/CTR_KUBERNETES_HARDENING_GUIDANCE_1.2_20220829.PDF
"""

import logging
from typing import Dict, List

logger = logging.getLogger(__name__)


class NSACISAComplianceChecker:
    """
    Checks compliance with NSA/CISA Kubernetes Hardening Guide
    """

    def __init__(self, scanner):
        self.scanner = scanner
        self.core_v1 = scanner.core_v1
        self.rbac_v1 = scanner.rbac_v1
        self.networking_v1 = scanner.networking_v1
        self.apps_v1 = scanner.apps_v1

    def check_compliance(self) -> Dict:
        """
        Check NSA/CISA compliance

        Returns:
            Dictionary containing compliance check results
        """
        checks = []

        # Kubernetes Pod Security
        checks.extend(self._check_pod_security())

        # Network Separation and Hardening
        checks.extend(self._check_network_hardening())

        # Authentication and Authorization
        checks.extend(self._check_auth_and_authz())

        # Logging and Auditing
        checks.extend(self._check_logging_audit())

        # Upgrading and Application Security
        checks.extend(self._check_upgrades_and_app_security())

        # Calculate compliance metrics
        passed = len([c for c in checks if c["status"] == "pass"])
        failed = len([c for c in checks if c["status"] == "fail"])
        warning = len([c for c in checks if c["status"] == "warning"])
        total = len(checks)

        compliance_score = (passed / total * 100) if total > 0 else 0

        return {
            "checks": checks,
            "total_checks": total,
            "passed_checks": passed,
            "failed_checks": failed,
            "warning_checks": warning,
            "compliance_score": round(compliance_score, 2),
            "findings": [
                {
                    "severity": "high" if c["status"] == "fail" else "medium",
                    "category": "NSA/CISA Compliance",
                    "title": c["name"],
                    "description": c["description"],
                    "resource": c.get("resource", "Cluster"),
                    "remediation": c["remediation"]
                }
                for c in checks if c["status"] != "pass"
            ]
        }

    def _check_pod_security(self) -> List[Dict]:
        """Check pod security compliance"""
        checks = []

        try:
            # Check 1: Non-root containers
            check = {
                "name": "NSA-1.1: Containers run as non-root",
                "category": "Pod Security",
                "description": "Containers should not run as root user",
                "remediation": "Set securityContext.runAsNonRoot: true for all containers",
                "status": "pass"
            }

            namespaces = self.core_v1.list_namespace()
            for ns in namespaces.items:
                if ns.metadata.name in ["kube-system", "kube-public", "kube-node-lease"]:
                    continue

                pods = self.core_v1.list_namespaced_pod(ns.metadata.name)
                for pod in pods.items:
                    for container in pod.spec.containers:
                        if container.security_context:
                            if container.security_context.run_as_non_root is False:
                                check["status"] = "fail"
                                check["resource"] = f"Pod: {ns.metadata.name}/{pod.metadata.name}"
                                break
                        else:
                            check["status"] = "warning"

            checks.append(check)

            # Check 2: Immutable root filesystem
            check = {
                "name": "NSA-1.2: Use immutable root filesystems",
                "category": "Pod Security",
                "description": "Container root filesystems should be read-only",
                "remediation": "Set securityContext.readOnlyRootFilesystem: true",
                "status": "pass"
            }

            for ns in namespaces.items:
                if ns.metadata.name in ["kube-system", "kube-public", "kube-node-lease"]:
                    continue

                pods = self.core_v1.list_namespaced_pod(ns.metadata.name)
                for pod in pods.items:
                    for container in pod.spec.containers:
                        if not container.security_context or not container.security_context.read_only_root_filesystem:
                            check["status"] = "fail"
                            check["resource"] = f"Pod: {ns.metadata.name}/{pod.metadata.name}"
                            break

            checks.append(check)

            # Check 3: Prevent privilege escalation
            check = {
                "name": "NSA-1.3: Prevent privilege escalation",
                "category": "Pod Security",
                "description": "Containers should not allow privilege escalation",
                "remediation": "Set securityContext.allowPrivilegeEscalation: false",
                "status": "pass"
            }

            for ns in namespaces.items:
                if ns.metadata.name in ["kube-system", "kube-public", "kube-node-lease"]:
                    continue

                pods = self.core_v1.list_namespaced_pod(ns.metadata.name)
                for pod in pods.items:
                    for container in pod.spec.containers:
                        if container.security_context:
                            if container.security_context.allow_privilege_escalation is None or \
                               container.security_context.allow_privilege_escalation:
                                check["status"] = "fail"
                                check["resource"] = f"Pod: {ns.metadata.name}/{pod.metadata.name}"
                                break

            checks.append(check)

            # Check 4: Drop dangerous capabilities
            check = {
                "name": "NSA-1.4: Drop dangerous Linux capabilities",
                "category": "Pod Security",
                "description": "Containers should drop all capabilities and only add required ones",
                "remediation": "Set securityContext.capabilities.drop: [ALL]",
                "status": "pass"
            }

            for ns in namespaces.items:
                if ns.metadata.name in ["kube-system", "kube-public", "kube-node-lease"]:
                    continue

                pods = self.core_v1.list_namespaced_pod(ns.metadata.name)
                for pod in pods.items:
                    for container in pod.spec.containers:
                        if container.security_context and container.security_context.capabilities:
                            if not container.security_context.capabilities.drop or \
                               "ALL" not in container.security_context.capabilities.drop:
                                check["status"] = "fail"
                                check["resource"] = f"Pod: {ns.metadata.name}/{pod.metadata.name}"
                                break
                        else:
                            check["status"] = "warning"

            checks.append(check)

            # Check 5: No privileged containers
            check = {
                "name": "NSA-1.5: Avoid privileged containers",
                "category": "Pod Security",
                "description": "No containers should run in privileged mode",
                "remediation": "Remove privileged: true from container security context",
                "status": "pass"
            }

            for ns in namespaces.items:
                pods = self.core_v1.list_namespaced_pod(ns.metadata.name)
                for pod in pods.items:
                    for container in pod.spec.containers:
                        if container.security_context and container.security_context.privileged:
                            check["status"] = "fail"
                            check["resource"] = f"Pod: {ns.metadata.name}/{pod.metadata.name}"
                            break

            checks.append(check)

        except Exception as e:
            logger.warning(f"Could not complete pod security checks: {e}")

        return checks

    def _check_network_hardening(self) -> List[Dict]:
        """Check network hardening compliance"""
        checks = []

        try:
            # Check 6: Network policies exist
            check = {
                "name": "NSA-2.1: Implement network segmentation",
                "category": "Network Security",
                "description": "All namespaces should have network policies",
                "remediation": "Create NetworkPolicies for all namespaces",
                "status": "pass"
            }

            namespaces = self.core_v1.list_namespace()
            for ns in namespaces.items:
                if ns.metadata.name in ["kube-system", "kube-public", "kube-node-lease"]:
                    continue

                # Check if namespace has pods
                pods = self.core_v1.list_namespaced_pod(ns.metadata.name)
                if len(pods.items) > 0:
                    # Check for network policies
                    netpols = self.networking_v1.list_namespaced_network_policy(ns.metadata.name)
                    if len(netpols.items) == 0:
                        check["status"] = "fail"
                        check["resource"] = f"Namespace: {ns.metadata.name}"
                        break

            checks.append(check)

            # Check 7: Default deny network policies
            check = {
                "name": "NSA-2.2: Use default deny network policies",
                "category": "Network Security",
                "description": "Namespaces should have default deny ingress/egress policies",
                "remediation": "Create default deny NetworkPolicies",
                "status": "warning"
            }

            for ns in namespaces.items:
                if ns.metadata.name in ["kube-system", "kube-public", "kube-node-lease"]:
                    continue

                pods = self.core_v1.list_namespaced_pod(ns.metadata.name)
                if len(pods.items) > 0:
                    netpols = self.networking_v1.list_namespaced_network_policy(ns.metadata.name)

                    has_default_deny_ingress = False
                    has_default_deny_egress = False

                    for netpol in netpols.items:
                        if (netpol.spec.pod_selector and
                            not netpol.spec.pod_selector.match_labels and
                            netpol.spec.policy_types):

                            if "Ingress" in netpol.spec.policy_types and not netpol.spec.ingress:
                                has_default_deny_ingress = True
                            if "Egress" in netpol.spec.policy_types and not netpol.spec.egress:
                                has_default_deny_egress = True

                    if has_default_deny_ingress and has_default_deny_egress:
                        check["status"] = "pass"
                    elif not has_default_deny_ingress or not has_default_deny_egress:
                        check["status"] = "fail"
                        check["resource"] = f"Namespace: {ns.metadata.name}"

            checks.append(check)

            # Check 8: Encryption in transit
            check = {
                "name": "NSA-2.3: Use encryption for data in transit",
                "category": "Network Security",
                "description": "Services should use TLS/mTLS for communication",
                "remediation": "Implement service mesh or enforce TLS for all services",
                "status": "warning"
            }
            # This is hard to detect automatically, so we mark as warning
            checks.append(check)

        except Exception as e:
            logger.warning(f"Could not complete network hardening checks: {e}")

        return checks

    def _check_auth_and_authz(self) -> List[Dict]:
        """Check authentication and authorization compliance"""
        checks = []

        try:
            # Check 9: RBAC enabled
            check = {
                "name": "NSA-3.1: Use Role-Based Access Control",
                "category": "Authentication & Authorization",
                "description": "RBAC should be enabled and properly configured",
                "remediation": "Enable RBAC authorization mode",
                "status": "pass"  # RBAC is enabled if we can query it
            }
            checks.append(check)

            # Check 10: Minimize wildcard RBAC
            check = {
                "name": "NSA-3.2: Minimize wildcard use in RBAC",
                "category": "Authentication & Authorization",
                "description": "Avoid wildcard permissions in RBAC roles",
                "remediation": "Replace wildcard (*) with specific verbs and resources",
                "status": "pass"
            }

            cluster_roles = self.rbac_v1.list_cluster_role()
            for role in cluster_roles.items:
                if role.metadata.name.startswith("system:"):
                    continue

                if role.rules:
                    for rule in role.rules:
                        if "*" in (rule.verbs or []) or "*" in (rule.resources or []):
                            check["status"] = "fail"
                            check["resource"] = f"ClusterRole: {role.metadata.name}"
                            break

            checks.append(check)

            # Check 11: Limit access to secrets
            check = {
                "name": "NSA-3.3: Limit access to secrets",
                "category": "Authentication & Authorization",
                "description": "Restrict RBAC permissions to read secrets",
                "remediation": "Limit secrets access to specific namespaces and service accounts",
                "status": "pass"
            }

            for role in cluster_roles.items:
                if role.metadata.name.startswith("system:"):
                    continue

                if role.rules:
                    for rule in role.rules:
                        if "secrets" in (rule.resources or []):
                            if any(v in (rule.verbs or []) for v in ["*", "get", "list", "watch"]):
                                check["status"] = "fail"
                                check["resource"] = f"ClusterRole: {role.metadata.name}"
                                break

            checks.append(check)

            # Check 12: Disable service account token auto-mounting
            check = {
                "name": "NSA-3.4: Disable automatic service account token mounting",
                "category": "Authentication & Authorization",
                "description": "Service account tokens should not be auto-mounted unless needed",
                "remediation": "Set automountServiceAccountToken: false",
                "status": "warning"
            }

            namespaces = self.core_v1.list_namespace()
            for ns in namespaces.items:
                if ns.metadata.name in ["kube-system", "kube-public", "kube-node-lease"]:
                    continue

                sas = self.core_v1.list_namespaced_service_account(ns.metadata.name)
                for sa in sas.items:
                    if sa.automount_service_account_token is None or sa.automount_service_account_token:
                        check["status"] = "fail"
                        check["resource"] = f"ServiceAccount: {ns.metadata.name}/{sa.metadata.name}"
                        break

            checks.append(check)

        except Exception as e:
            logger.warning(f"Could not complete auth/authz checks: {e}")

        return checks

    def _check_logging_audit(self) -> List[Dict]:
        """Check logging and auditing compliance"""
        checks = []

        try:
            # Check 13: Audit logging enabled
            check = {
                "name": "NSA-4.1: Enable audit logging",
                "category": "Logging & Auditing",
                "description": "Kubernetes audit logging should be enabled",
                "remediation": "Configure API server with --audit-log-path and --audit-policy-file",
                "status": "warning"
            }

            # Try to check API server configuration
            pods = self.core_v1.list_namespaced_pod("kube-system")
            api_server_pods = [p for p in pods.items if "kube-apiserver" in p.metadata.name]

            if api_server_pods:
                for pod in api_server_pods:
                    if pod.spec.containers:
                        container = pod.spec.containers[0]
                        args = container.command + (container.args or []) if container.command else (container.args or [])

                        if any("--audit-log-path" in arg for arg in args):
                            check["status"] = "pass"
                        else:
                            check["status"] = "fail"
                            check["resource"] = "API Server"

            checks.append(check)

            # Check 14: Log retention
            check = {
                "name": "NSA-4.2: Configure log retention",
                "category": "Logging & Auditing",
                "description": "Logs should be retained for sufficient duration",
                "remediation": "Configure log retention policies for at least 30-90 days",
                "status": "warning"
            }
            # Hard to check automatically
            checks.append(check)

        except Exception as e:
            logger.warning(f"Could not complete logging/audit checks: {e}")

        return checks

    def _check_upgrades_and_app_security(self) -> List[Dict]:
        """Check upgrade and application security compliance"""
        checks = []

        try:
            # Check 15: Use specific image tags
            check = {
                "name": "NSA-5.1: Use specific container image tags",
                "category": "Application Security",
                "description": "Containers should use specific image tags, not 'latest'",
                "remediation": "Specify exact image versions instead of 'latest' tag",
                "status": "pass"
            }

            namespaces = self.core_v1.list_namespace()
            for ns in namespaces.items:
                if ns.metadata.name in ["kube-system", "kube-public", "kube-node-lease"]:
                    continue

                pods = self.core_v1.list_namespaced_pod(ns.metadata.name)
                for pod in pods.items:
                    for container in pod.spec.containers:
                        if container.image:
                            if ":latest" in container.image or ":" not in container.image:
                                check["status"] = "fail"
                                check["resource"] = f"Pod: {ns.metadata.name}/{pod.metadata.name}"
                                break

            checks.append(check)

            # Check 16: Scan images for vulnerabilities
            check = {
                "name": "NSA-5.2: Scan images for vulnerabilities",
                "category": "Application Security",
                "description": "Container images should be scanned for vulnerabilities",
                "remediation": "Implement image scanning in CI/CD pipeline",
                "status": "warning"
            }
            # Requires external scanning - mark as warning
            checks.append(check)

            # Check 17: Resource limits set
            check = {
                "name": "NSA-5.3: Set resource limits",
                "category": "Application Security",
                "description": "All containers should have resource limits defined",
                "remediation": "Set resources.limits for CPU and memory",
                "status": "pass"
            }

            for ns in namespaces.items:
                if ns.metadata.name in ["kube-system", "kube-public", "kube-node-lease"]:
                    continue

                pods = self.core_v1.list_namespaced_pod(ns.metadata.name)
                for pod in pods.items:
                    for container in pod.spec.containers:
                        if not container.resources or not container.resources.limits:
                            check["status"] = "fail"
                            check["resource"] = f"Pod: {ns.metadata.name}/{pod.metadata.name}"
                            break

            checks.append(check)

        except Exception as e:
            logger.warning(f"Could not complete upgrade/app security checks: {e}")

        return checks
