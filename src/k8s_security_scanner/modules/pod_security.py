"""
Pod Security Analyzer
Analyzes pod security configurations and policies
"""

import logging
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)


class PodSecurityAnalyzer:
    """Analyzes pod security configurations"""

    def __init__(self, scanner):
        self.scanner = scanner
        self.core_v1 = scanner.core_v1
        self.apps_v1 = scanner.apps_v1
        self.policy_v1 = scanner.policy_v1

    def analyze(self, namespaces: Optional[List[str]] = None) -> Dict:
        """
        Analyze pod security

        Args:
            namespaces: List of namespaces to analyze (None for all)

        Returns:
            Dictionary containing pod security findings
        """
        findings = []

        # Get all namespaces if not specified
        if namespaces is None:
            ns_list = self.core_v1.list_namespace()
            namespaces = [ns.metadata.name for ns in ns_list.items]

        # Check pod security standards on namespaces
        findings.extend(self._check_pod_security_standards(namespaces))

        # Check pod security contexts
        for namespace in namespaces:
            findings.extend(self._check_pod_security_contexts(namespace))

        # Check workload security
        for namespace in namespaces:
            findings.extend(self._check_deployments(namespace))
            findings.extend(self._check_daemonsets(namespace))
            findings.extend(self._check_statefulsets(namespace))

        # Check Pod Disruption Budgets
        for namespace in namespaces:
            findings.extend(self._check_pod_disruption_budgets(namespace))

        return {
            "findings": findings,
            "total_findings": len(findings),
            "critical": len([f for f in findings if f["severity"] == "critical"]),
            "high": len([f for f in findings if f["severity"] == "high"]),
            "medium": len([f for f in findings if f["severity"] == "medium"]),
            "low": len([f for f in findings if f["severity"] == "low"]),
        }

    def _check_pod_security_standards(self, namespaces: List[str]) -> List[Dict]:
        """Check Pod Security Standards labels on namespaces"""
        findings = []

        try:
            for namespace in namespaces:
                ns = self.core_v1.read_namespace(namespace)
                labels = ns.metadata.labels or {}

                # Check for Pod Security Standards labels
                enforce_label = labels.get("pod-security.kubernetes.io/enforce")
                audit_label = labels.get("pod-security.kubernetes.io/audit")
                warn_label = labels.get("pod-security.kubernetes.io/warn")

                if not enforce_label and namespace not in ["kube-system", "kube-public", "kube-node-lease"]:
                    findings.append({
                        "severity": "high",
                        "category": "Pod Security",
                        "title": "Pod Security Standards not enforced",
                        "description": f"Namespace '{namespace}' does not enforce Pod Security Standards",
                        "resource": f"Namespace: {namespace}",
                        "remediation": "Add label: pod-security.kubernetes.io/enforce=restricted (or baseline)"
                    })
                elif enforce_label == "privileged":
                    findings.append({
                        "severity": "medium",
                        "category": "Pod Security",
                        "title": "Namespace allows privileged pods",
                        "description": f"Namespace '{namespace}' uses 'privileged' Pod Security Standard",
                        "resource": f"Namespace: {namespace}",
                        "remediation": "Consider using 'baseline' or 'restricted' standard"
                    })

        except Exception as e:
            logger.warning(f"Could not check Pod Security Standards: {e}")

        return findings

    def _check_pod_security_contexts(self, namespace: str) -> List[Dict]:
        """Check pod security contexts"""
        findings = []

        try:
            pods = self.core_v1.list_namespaced_pod(namespace)

            for pod in pods.items:
                pod_name = pod.metadata.name
                security_context = pod.spec.security_context

                # Check pod-level security context
                if security_context:
                    if security_context.run_as_non_root is False:
                        findings.append({
                            "severity": "high",
                            "category": "Pod Security",
                            "title": "Pod allows running as root",
                            "description": f"Pod '{pod_name}' in '{namespace}' can run as root",
                            "resource": f"Pod: {namespace}/{pod_name}",
                            "remediation": "Set securityContext.runAsNonRoot: true"
                        })

                    if security_context.run_as_user == 0:
                        findings.append({
                            "severity": "high",
                            "category": "Pod Security",
                            "title": "Pod runs as root user (UID 0)",
                            "description": f"Pod '{pod_name}' in '{namespace}' runs as UID 0",
                            "resource": f"Pod: {namespace}/{pod_name}",
                            "remediation": "Set securityContext.runAsUser to non-zero UID"
                        })

                # Check container-level security contexts
                for container in pod.spec.containers:
                    container_name = container.name
                    container_security = container.security_context

                    if not container_security:
                        findings.append({
                            "severity": "medium",
                            "category": "Pod Security",
                            "title": "Container missing security context",
                            "description": f"Container '{container_name}' in pod '{pod_name}' has no security context",
                            "resource": f"Pod: {namespace}/{pod_name}, Container: {container_name}",
                            "remediation": "Add securityContext to container specification"
                        })
                        continue

                    # Check for privileged containers
                    if container_security.privileged:
                        findings.append({
                            "severity": "critical",
                            "category": "Pod Security",
                            "title": "Privileged container detected",
                            "description": f"Container '{container_name}' in pod '{pod_name}' runs in privileged mode",
                            "resource": f"Pod: {namespace}/{pod_name}, Container: {container_name}",
                            "remediation": "Remove privileged: true from container security context"
                        })

                    # Check for hostPID
                    if pod.spec.host_pid:
                        findings.append({
                            "severity": "critical",
                            "category": "Pod Security",
                            "title": "Container uses host PID namespace",
                            "description": f"Pod '{pod_name}' uses host PID namespace",
                            "resource": f"Pod: {namespace}/{pod_name}",
                            "remediation": "Remove hostPID: true from pod specification"
                        })

                    # Check for hostNetwork
                    if pod.spec.host_network:
                        findings.append({
                            "severity": "high",
                            "category": "Pod Security",
                            "title": "Container uses host network",
                            "description": f"Pod '{pod_name}' uses host network namespace",
                            "resource": f"Pod: {namespace}/{pod_name}",
                            "remediation": "Remove hostNetwork: true from pod specification"
                        })

                    # Check for hostIPC
                    if pod.spec.host_ipc:
                        findings.append({
                            "severity": "high",
                            "category": "Pod Security",
                            "title": "Container uses host IPC namespace",
                            "description": f"Pod '{pod_name}' uses host IPC namespace",
                            "resource": f"Pod: {namespace}/{pod_name}",
                            "remediation": "Remove hostIPC: true from pod specification"
                        })

                    # Check capabilities
                    if container_security.capabilities:
                        if container_security.capabilities.add:
                            dangerous_caps = ["SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE"]
                            for cap in container_security.capabilities.add:
                                if cap in dangerous_caps or cap == "ALL":
                                    findings.append({
                                        "severity": "critical",
                                        "category": "Pod Security",
                                        "title": f"Dangerous capability added: {cap}",
                                        "description": f"Container '{container_name}' has dangerous capability {cap}",
                                        "resource": f"Pod: {namespace}/{pod_name}, Container: {container_name}",
                                        "remediation": f"Remove {cap} capability or use more restrictive capabilities"
                                    })

                        if not container_security.capabilities.drop or "ALL" not in container_security.capabilities.drop:
                            findings.append({
                                "severity": "medium",
                                "category": "Pod Security",
                                "title": "Container doesn't drop all capabilities",
                                "description": f"Container '{container_name}' should drop ALL capabilities first",
                                "resource": f"Pod: {namespace}/{pod_name}, Container: {container_name}",
                                "remediation": "Add 'drop: [ALL]' to capabilities"
                            })

                    # Check for read-only root filesystem
                    if not container_security.read_only_root_filesystem:
                        findings.append({
                            "severity": "medium",
                            "category": "Pod Security",
                            "title": "Container filesystem not read-only",
                            "description": f"Container '{container_name}' has writable root filesystem",
                            "resource": f"Pod: {namespace}/{pod_name}, Container: {container_name}",
                            "remediation": "Set readOnlyRootFilesystem: true"
                        })

                    # Check for allowPrivilegeEscalation
                    if container_security.allow_privilege_escalation is None or container_security.allow_privilege_escalation:
                        findings.append({
                            "severity": "high",
                            "category": "Pod Security",
                            "title": "Privilege escalation allowed",
                            "description": f"Container '{container_name}' allows privilege escalation",
                            "resource": f"Pod: {namespace}/{pod_name}, Container: {container_name}",
                            "remediation": "Set allowPrivilegeEscalation: false"
                        })

        except Exception as e:
            logger.warning(f"Could not check pod security contexts in namespace {namespace}: {e}")

        return findings

    def _check_deployments(self, namespace: str) -> List[Dict]:
        """Check Deployment security configurations"""
        findings = []

        try:
            deployments = self.apps_v1.list_namespaced_deployment(namespace)

            for deployment in deployments.items:
                name = deployment.metadata.name
                spec = deployment.spec.template.spec

                # Check for missing resource limits
                for container in spec.containers:
                    if not container.resources or not container.resources.limits:
                        findings.append({
                            "severity": "medium",
                            "category": "Pod Security",
                            "title": "Container missing resource limits",
                            "description": f"Container '{container.name}' in deployment '{name}' has no resource limits",
                            "resource": f"Deployment: {namespace}/{name}",
                            "remediation": "Add resources.limits for CPU and memory"
                        })

                    if not container.resources or not container.resources.requests:
                        findings.append({
                            "severity": "low",
                            "category": "Pod Security",
                            "title": "Container missing resource requests",
                            "description": f"Container '{container.name}' in deployment '{name}' has no resource requests",
                            "resource": f"Deployment: {namespace}/{name}",
                            "remediation": "Add resources.requests for CPU and memory"
                        })

                    # Check for latest tag
                    if container.image and (":latest" in container.image or ":" not in container.image):
                        findings.append({
                            "severity": "medium",
                            "category": "Pod Security",
                            "title": "Container uses 'latest' tag",
                            "description": f"Container '{container.name}' uses unspecific image tag",
                            "resource": f"Deployment: {namespace}/{name}",
                            "remediation": "Use specific image tags instead of 'latest'"
                        })

        except Exception as e:
            logger.warning(f"Could not check deployments in namespace {namespace}: {e}")

        return findings

    def _check_daemonsets(self, namespace: str) -> List[Dict]:
        """Check DaemonSet security configurations"""
        findings = []

        try:
            daemonsets = self.apps_v1.list_namespaced_daemon_set(namespace)

            for ds in daemonsets.items:
                name = ds.metadata.name

                # DaemonSets often need elevated privileges, but should be reviewed
                if ds.spec.template.spec.host_network:
                    findings.append({
                        "severity": "low",
                        "category": "Pod Security",
                        "title": "DaemonSet uses host network",
                        "description": f"DaemonSet '{name}' uses host network (review if necessary)",
                        "resource": f"DaemonSet: {namespace}/{name}",
                        "remediation": "Verify that host network access is required"
                    })

        except Exception as e:
            logger.warning(f"Could not check daemonsets in namespace {namespace}: {e}")

        return findings

    def _check_statefulsets(self, namespace: str) -> List[Dict]:
        """Check StatefulSet security configurations"""
        findings = []

        try:
            statefulsets = self.apps_v1.list_namespaced_stateful_set(namespace)

            for ss in statefulsets.items:
                name = ss.metadata.name
                spec = ss.spec.template.spec

                # Check for persistent volume security
                if spec.volumes:
                    for volume in spec.volumes:
                        if volume.host_path:
                            findings.append({
                                "severity": "high",
                                "category": "Pod Security",
                                "title": "StatefulSet uses hostPath volume",
                                "description": f"StatefulSet '{name}' uses hostPath volume",
                                "resource": f"StatefulSet: {namespace}/{name}",
                                "remediation": "Use PersistentVolumeClaims instead of hostPath"
                            })

        except Exception as e:
            logger.warning(f"Could not check statefulsets in namespace {namespace}: {e}")

        return findings

    def _check_pod_disruption_budgets(self, namespace: str) -> List[Dict]:
        """Check Pod Disruption Budgets"""
        findings = []

        try:
            # Get all deployments and statefulsets
            deployments = self.apps_v1.list_namespaced_deployment(namespace)
            statefulsets = self.apps_v1.list_namespaced_stateful_set(namespace)

            # Get all PDBs
            pdbs = self.policy_v1.list_namespaced_pod_disruption_budget(namespace)
            pdb_selectors = [pdb.spec.selector for pdb in pdbs.items if pdb.spec.selector]

            # Check if critical deployments have PDBs
            for deployment in deployments.items:
                if deployment.spec.replicas and deployment.spec.replicas > 1:
                    has_pdb = any(
                        self._selector_matches(deployment.spec.selector, pdb_selector)
                        for pdb_selector in pdb_selectors
                    )

                    if not has_pdb:
                        findings.append({
                            "severity": "low",
                            "category": "Pod Security",
                            "title": "Multi-replica deployment without PDB",
                            "description": f"Deployment '{deployment.metadata.name}' has no Pod Disruption Budget",
                            "resource": f"Deployment: {namespace}/{deployment.metadata.name}",
                            "remediation": "Create a PodDisruptionBudget for high-availability workloads"
                        })

        except Exception as e:
            logger.warning(f"Could not check pod disruption budgets in namespace {namespace}: {e}")

        return findings

    def _selector_matches(self, selector1, selector2) -> bool:
        """Check if two label selectors match"""
        if not selector1 or not selector2:
            return False

        labels1 = selector1.match_labels or {}
        labels2 = selector2.match_labels or {}

        return all(item in labels1.items() for item in labels2.items())
