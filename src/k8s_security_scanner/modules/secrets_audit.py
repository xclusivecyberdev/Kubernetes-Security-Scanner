"""
Secrets Management Auditor
Audits secrets management practices
"""

import base64
import logging
import re
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)


class SecretsAuditor:
    """Audits secrets management and security"""

    def __init__(self, scanner):
        self.scanner = scanner
        self.core_v1 = scanner.core_v1

    def audit(self, namespaces: Optional[List[str]] = None) -> Dict:
        """
        Audit secrets management

        Args:
            namespaces: List of namespaces to audit (None for all)

        Returns:
            Dictionary containing secrets audit findings
        """
        findings = []

        # Get all namespaces if not specified
        if namespaces is None:
            ns_list = self.core_v1.list_namespace()
            namespaces = [ns.metadata.name for ns in ns_list.items]

        # Check secrets in each namespace
        for namespace in namespaces:
            findings.extend(self._check_secrets(namespace))
            findings.extend(self._check_configmaps(namespace))
            findings.extend(self._check_environment_variables(namespace))

        return {
            "findings": findings,
            "total_findings": len(findings),
            "critical": len([f for f in findings if f["severity"] == "critical"]),
            "high": len([f for f in findings if f["severity"] == "high"]),
            "medium": len([f for f in findings if f["severity"] == "medium"]),
            "low": len([f for f in findings if f["severity"] == "low"]),
        }

    def _check_secrets(self, namespace: str) -> List[Dict]:
        """Check secret configurations"""
        findings = []

        try:
            secrets = self.core_v1.list_namespaced_secret(namespace)

            for secret in secrets.items:
                name = secret.metadata.name

                # Skip service account tokens
                if secret.type == "kubernetes.io/service-account-token":
                    continue

                # Check if secret is used
                is_used = self._is_secret_used(namespace, name)

                if not is_used:
                    findings.append({
                        "severity": "low",
                        "category": "Secrets",
                        "title": "Unused secret detected",
                        "description": f"Secret '{name}' in namespace '{namespace}' is not used by any pod",
                        "resource": f"Secret: {namespace}/{name}",
                        "remediation": "Remove unused secrets to reduce attack surface"
                    })

                # Check secret data for common issues
                if secret.data:
                    for key, value in secret.data.items():
                        # Decode base64 data
                        try:
                            decoded_value = base64.b64decode(value).decode('utf-8')

                            # Check for weak passwords (simple heuristics)
                            if any(weak in key.lower() for weak in ["password", "passwd", "pwd"]):
                                if len(decoded_value) < 12:
                                    findings.append({
                                        "severity": "medium",
                                        "category": "Secrets",
                                        "title": "Potentially weak password in secret",
                                        "description": f"Secret '{name}' key '{key}' contains a short password",
                                        "resource": f"Secret: {namespace}/{name}",
                                        "remediation": "Use strong passwords (12+ characters, mixed case, numbers, symbols)"
                                    })

                            # Check for exposed API keys or tokens (basic pattern matching)
                            if self._looks_like_api_key(decoded_value) and len(decoded_value) < 32:
                                findings.append({
                                    "severity": "medium",
                                    "category": "Secrets",
                                    "title": "Potentially weak API key",
                                    "description": f"Secret '{name}' key '{key}' may contain a weak API key",
                                    "resource": f"Secret: {namespace}/{name}",
                                    "remediation": "Use strong API keys with sufficient entropy"
                                })

                        except Exception:
                            # Skip if not valid base64 or UTF-8
                            pass

        except Exception as e:
            logger.warning(f"Could not check secrets in namespace {namespace}: {e}")

        return findings

    def _check_configmaps(self, namespace: str) -> List[Dict]:
        """Check ConfigMaps for sensitive data"""
        findings = []

        try:
            configmaps = self.core_v1.list_namespaced_config_map(namespace)

            # Patterns that might indicate secrets
            sensitive_patterns = [
                r'password\s*[:=]\s*\S+',
                r'api[_-]?key\s*[:=]\s*\S+',
                r'secret\s*[:=]\s*\S+',
                r'token\s*[:=]\s*\S+',
                r'private[_-]?key\s*[:=]',
                r'aws[_-]?access[_-]?key',
                r'-----BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY-----',
            ]

            for cm in configmaps.items:
                name = cm.metadata.name

                if cm.data:
                    for key, value in cm.data.items():
                        # Check for potential secrets in ConfigMap
                        for pattern in sensitive_patterns:
                            if re.search(pattern, value, re.IGNORECASE):
                                findings.append({
                                    "severity": "high",
                                    "category": "Secrets",
                                    "title": "Potential secret in ConfigMap",
                                    "description": f"ConfigMap '{name}' key '{key}' may contain sensitive data",
                                    "resource": f"ConfigMap: {namespace}/{name}",
                                    "remediation": "Move sensitive data to Secret resources"
                                })
                                break  # Only report once per key

        except Exception as e:
            logger.warning(f"Could not check ConfigMaps in namespace {namespace}: {e}")

        return findings

    def _check_environment_variables(self, namespace: str) -> List[Dict]:
        """Check for secrets in environment variables"""
        findings = []

        try:
            pods = self.core_v1.list_namespaced_pod(namespace)

            for pod in pods.items:
                pod_name = pod.metadata.name

                for container in pod.spec.containers:
                    container_name = container.name

                    if container.env:
                        for env_var in container.env:
                            # Check for hardcoded secrets in env vars
                            if env_var.value:
                                # Check if it looks like a secret but is hardcoded
                                if any(keyword in env_var.name.lower()
                                      for keyword in ["password", "secret", "token", "key", "apikey"]):
                                    findings.append({
                                        "severity": "critical",
                                        "category": "Secrets",
                                        "title": "Hardcoded secret in environment variable",
                                        "description": f"Container '{container_name}' has hardcoded secret in env var '{env_var.name}'",
                                        "resource": f"Pod: {namespace}/{pod_name}",
                                        "remediation": "Use secretKeyRef to reference secrets instead of hardcoding"
                                    })

        except Exception as e:
            logger.warning(f"Could not check environment variables in namespace {namespace}: {e}")

        return findings

    def _is_secret_used(self, namespace: str, secret_name: str) -> bool:
        """Check if a secret is used by any pod"""
        try:
            pods = self.core_v1.list_namespaced_pod(namespace)

            for pod in pods.items:
                # Check volumes
                if pod.spec.volumes:
                    for volume in pod.spec.volumes:
                        if volume.secret and volume.secret.secret_name == secret_name:
                            return True

                # Check env vars
                for container in pod.spec.containers:
                    if container.env:
                        for env_var in container.env:
                            if (env_var.value_from and
                                env_var.value_from.secret_key_ref and
                                env_var.value_from.secret_key_ref.name == secret_name):
                                return True

                    if container.env_from:
                        for env_from in container.env_from:
                            if env_from.secret_ref and env_from.secret_ref.name == secret_name:
                                return True

            return False

        except Exception:
            return True  # Assume it's used if we can't check

    def _looks_like_api_key(self, value: str) -> bool:
        """Check if a string looks like an API key"""
        # Simple heuristics - all alphanumeric, no spaces, reasonable length
        return bool(re.match(r'^[A-Za-z0-9_-]+$', value) and 16 <= len(value) <= 128)
