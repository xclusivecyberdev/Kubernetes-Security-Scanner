"""
Remediation Engine
Generates automated remediation suggestions and YAML manifests
"""

import logging
from typing import Dict, List
import yaml

logger = logging.getLogger(__name__)


class RemediationEngine:
    """Generates remediation suggestions and manifests"""

    def __init__(self):
        self.remediations = []

    def generate_remediations(self, scan_results: Dict) -> List[Dict]:
        """
        Generate remediation suggestions based on scan results

        Args:
            scan_results: Complete scan results from all modules

        Returns:
            List of remediation suggestions with manifests
        """
        remediations = []

        # Process findings from all modules
        for module_name, module_results in scan_results.items():
            if isinstance(module_results, dict) and "findings" in module_results:
                for finding in module_results["findings"]:
                    remediation = self._generate_remediation_for_finding(finding)
                    if remediation:
                        remediations.append(remediation)

        # Generate summary remediations
        remediations.extend(self._generate_summary_remediations(scan_results))

        return remediations

    def _generate_remediation_for_finding(self, finding: Dict) -> Dict:
        """Generate specific remediation for a finding"""
        remediation = {
            "finding": finding.get("title", ""),
            "severity": finding.get("severity", ""),
            "category": finding.get("category", ""),
            "resource": finding.get("resource", ""),
            "remediation_steps": finding.get("remediation", ""),
            "automation": None,
            "manifest": None
        }

        # Generate specific remediations based on finding type
        title = finding.get("title", "").lower()

        if "network policy" in title and "namespace without" in title:
            remediation["manifest"] = self._generate_default_deny_network_policy(
                self._extract_namespace_from_resource(finding.get("resource", ""))
            )
            remediation["automation"] = "kubectl apply -f default-deny-networkpolicy.yaml"

        elif "pod security" in title and "not enforced" in title:
            remediation["manifest"] = self._generate_pod_security_labels(
                self._extract_namespace_from_resource(finding.get("resource", ""))
            )
            remediation["automation"] = "kubectl label namespace <namespace> pod-security.kubernetes.io/enforce=restricted"

        elif "privileged container" in title:
            remediation["manifest"] = self._generate_secure_pod_security_context()
            remediation["automation"] = "Update pod spec with secure security context"

        elif "rbac" in title.lower() and "wildcard" in title:
            remediation["manifest"] = self._generate_rbac_example()
            remediation["automation"] = "Replace wildcard permissions with specific verbs and resources"

        elif "resource limits" in title:
            remediation["manifest"] = self._generate_resource_limits_example()
            remediation["automation"] = "Add resource limits to container spec"

        return remediation

    def _generate_summary_remediations(self, scan_results: Dict) -> List[Dict]:
        """Generate high-level remediation recommendations"""
        remediations = []

        summary = scan_results.get("summary", {})
        critical_count = summary.get("critical", 0)
        high_count = summary.get("high", 0)

        if critical_count > 0 or high_count > 0:
            remediations.append({
                "finding": "High-priority security issues detected",
                "severity": "critical",
                "category": "Summary",
                "resource": "Cluster",
                "remediation_steps": f"Found {critical_count} critical and {high_count} high severity issues. Address these immediately.",
                "automation": None,
                "manifest": self._generate_comprehensive_security_manifest()
            })

        return remediations

    def _generate_default_deny_network_policy(self, namespace: str) -> str:
        """Generate default deny network policy YAML"""
        policy = {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {
                "name": "default-deny-all",
                "namespace": namespace or "default"
            },
            "spec": {
                "podSelector": {},
                "policyTypes": ["Ingress", "Egress"]
            }
        }
        return yaml.dump(policy, default_flow_style=False)

    def _generate_pod_security_labels(self, namespace: str) -> str:
        """Generate command to add pod security labels"""
        return f"""# Add Pod Security Standards labels to namespace
kubectl label namespace {namespace or 'default'} \\
  pod-security.kubernetes.io/enforce=restricted \\
  pod-security.kubernetes.io/audit=restricted \\
  pod-security.kubernetes.io/warn=restricted
"""

    def _generate_secure_pod_security_context(self) -> str:
        """Generate example secure pod security context"""
        context = {
            "securityContext": {
                "runAsNonRoot": True,
                "runAsUser": 1000,
                "fsGroup": 1000,
                "seccompProfile": {
                    "type": "RuntimeDefault"
                }
            },
            "containers": [{
                "name": "example",
                "image": "example:1.0",
                "securityContext": {
                    "allowPrivilegeEscalation": False,
                    "readOnlyRootFilesystem": True,
                    "runAsNonRoot": True,
                    "runAsUser": 1000,
                    "capabilities": {
                        "drop": ["ALL"]
                    }
                },
                "resources": {
                    "limits": {
                        "cpu": "100m",
                        "memory": "128Mi"
                    },
                    "requests": {
                        "cpu": "50m",
                        "memory": "64Mi"
                    }
                }
            }]
        }
        return yaml.dump(context, default_flow_style=False)

    def _generate_rbac_example(self) -> str:
        """Generate example RBAC role without wildcards"""
        role = {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "Role",
            "metadata": {
                "name": "pod-reader",
                "namespace": "default"
            },
            "rules": [{
                "apiGroups": [""],
                "resources": ["pods"],
                "verbs": ["get", "list", "watch"]
            }]
        }
        return yaml.dump(role, default_flow_style=False)

    def _generate_resource_limits_example(self) -> str:
        """Generate example resource limits"""
        resources = {
            "resources": {
                "limits": {
                    "cpu": "200m",
                    "memory": "256Mi"
                },
                "requests": {
                    "cpu": "100m",
                    "memory": "128Mi"
                }
            }
        }
        return yaml.dump(resources, default_flow_style=False)

    def _generate_comprehensive_security_manifest(self) -> str:
        """Generate comprehensive security best practices manifest"""
        return """# Comprehensive Kubernetes Security Best Practices

## 1. Pod Security Standards
# Label all namespaces with appropriate Pod Security Standards
kubectl label namespace <namespace> \\
  pod-security.kubernetes.io/enforce=restricted \\
  pod-security.kubernetes.io/audit=restricted \\
  pod-security.kubernetes.io/warn=restricted

## 2. Network Policies
# Apply default deny network policies
kubectl apply -f - <<EOF
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
spec:
  podSelector: {}
  policyTypes:
  - Ingress
  - Egress
EOF

## 3. RBAC Best Practices
# Use specific permissions instead of wildcards
# Example: Read-only access to pods
kubectl apply -f - <<EOF
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: pod-reader
rules:
- apiGroups: [""]
  resources: ["pods"]
  verbs: ["get", "list", "watch"]
EOF

## 4. Resource Quotas
# Set namespace resource quotas
kubectl apply -f - <<EOF
apiVersion: v1
kind: ResourceQuota
metadata:
  name: compute-quota
spec:
  hard:
    requests.cpu: "10"
    requests.memory: 20Gi
    limits.cpu: "20"
    limits.memory: 40Gi
EOF

## 5. Limit Ranges
# Set default limits for containers
kubectl apply -f - <<EOF
apiVersion: v1
kind: LimitRange
metadata:
  name: default-limits
spec:
  limits:
  - default:
      cpu: 200m
      memory: 256Mi
    defaultRequest:
      cpu: 100m
      memory: 128Mi
    type: Container
EOF

## 6. Security Scanning
# Integrate Trivy for image scanning
# Install: https://aquasecurity.github.io/trivy/
trivy image --severity HIGH,CRITICAL <image>

## 7. Secrets Management
# Use external secrets management
# Consider: HashiCorp Vault, AWS Secrets Manager, Azure Key Vault
# Install External Secrets Operator: https://external-secrets.io/

## 8. Audit Logging
# Ensure API server audit logging is enabled
# Add to API server flags:
# --audit-log-path=/var/log/kubernetes/audit.log
# --audit-policy-file=/etc/kubernetes/audit-policy.yaml
# --audit-log-maxage=30
# --audit-log-maxbackup=10
# --audit-log-maxsize=100
"""

    def _extract_namespace_from_resource(self, resource: str) -> str:
        """Extract namespace from resource string"""
        if "Namespace:" in resource:
            return resource.split("Namespace:")[-1].strip()
        if "/" in resource:
            parts = resource.split("/")
            if len(parts) >= 2:
                # Format is usually "Type: namespace/name"
                return parts[0].split(":")[-1].strip()
        return "default"

    def export_remediation_plan(self, remediations: List[Dict], output_file: str = "remediation-plan.md"):
        """Export remediation plan to markdown file"""
        with open(output_file, 'w') as f:
            f.write("# Kubernetes Security Remediation Plan\n\n")
            f.write(f"Generated: {__import__('datetime').datetime.now().isoformat()}\n\n")

            # Group by severity
            for severity in ["critical", "high", "medium", "low"]:
                severity_items = [r for r in remediations if r.get("severity") == severity]
                if severity_items:
                    f.write(f"## {severity.upper()} Priority Issues\n\n")
                    for idx, item in enumerate(severity_items, 1):
                        f.write(f"### {idx}. {item.get('finding', 'N/A')}\n\n")
                        f.write(f"**Resource:** {item.get('resource', 'N/A')}\n\n")
                        f.write(f"**Remediation:** {item.get('remediation_steps', 'N/A')}\n\n")

                        if item.get("automation"):
                            f.write(f"**Automation Command:**\n```bash\n{item['automation']}\n```\n\n")

                        if item.get("manifest"):
                            f.write(f"**Manifest:**\n```yaml\n{item['manifest']}\n```\n\n")

                        f.write("---\n\n")

        logger.info(f"Remediation plan exported to {output_file}")
