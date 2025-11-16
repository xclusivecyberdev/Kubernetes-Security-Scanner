"""
Admission Controller Tester
Tests and validates admission controller configurations
"""

import logging
from typing import Dict, List

logger = logging.getLogger(__name__)


class AdmissionControllerTester:
    """Tests admission controller configurations"""

    RECOMMENDED_ADMISSION_CONTROLLERS = [
        "NamespaceLifecycle",
        "LimitRanger",
        "ServiceAccount",
        "TaintNodesByCondition",
        "Priority",
        "DefaultTolerationSeconds",
        "DefaultStorageClass",
        "StorageObjectInUseProtection",
        "PersistentVolumeClaimResize",
        "RuntimeClass",
        "CertificateApproval",
        "CertificateSigning",
        "CertificateSubjectRestriction",
        "DefaultIngressClass",
        "MutatingAdmissionWebhook",
        "ValidatingAdmissionWebhook",
        "ResourceQuota",
        "PodSecurity",  # Replaces PodSecurityPolicy
    ]

    DEPRECATED_ADMISSION_CONTROLLERS = [
        "PodSecurityPolicy",  # Deprecated in 1.21, removed in 1.25
    ]

    def __init__(self, scanner):
        self.scanner = scanner
        self.admissionregistration_v1 = scanner.admissionregistration_v1
        self.core_v1 = scanner.core_v1

    def test(self) -> Dict:
        """
        Test admission controllers

        Returns:
            Dictionary containing admission controller findings
        """
        findings = []

        # Check validating webhooks
        findings.extend(self._check_validating_webhooks())

        # Check mutating webhooks
        findings.extend(self._check_mutating_webhooks())

        # Check for OPA Gatekeeper
        findings.extend(self._check_gatekeeper())

        return {
            "findings": findings,
            "total_findings": len(findings),
            "critical": len([f for f in findings if f["severity"] == "critical"]),
            "high": len([f for f in findings if f["severity"] == "high"]),
            "medium": len([f for f in findings if f["severity"] == "medium"]),
            "low": len([f for f in findings if f["severity"] == "low"]),
        }

    def _check_validating_webhooks(self) -> List[Dict]:
        """Check validating webhook configurations"""
        findings = []

        try:
            webhooks = self.admissionregistration_v1.list_validating_webhook_configuration()

            if len(webhooks.items) == 0:
                findings.append({
                    "severity": "medium",
                    "category": "Admission Controllers",
                    "title": "No validating webhooks configured",
                    "description": "Cluster has no validating admission webhooks",
                    "resource": "Cluster",
                    "remediation": "Consider implementing validating webhooks for policy enforcement"
                })

            for webhook_config in webhooks.items:
                name = webhook_config.metadata.name

                if webhook_config.webhooks:
                    for webhook in webhook_config.webhooks:
                        # Check failure policy
                        if webhook.failure_policy == "Ignore":
                            findings.append({
                                "severity": "medium",
                                "category": "Admission Controllers",
                                "title": "Webhook failure policy set to Ignore",
                                "description": f"Webhook '{webhook.name}' will be bypassed if it fails",
                                "resource": f"ValidatingWebhookConfiguration: {name}",
                                "remediation": "Consider using Fail policy for critical webhooks"
                            })

                        # Check side effects
                        if webhook.side_effects not in ["None", "NoneOnDryRun"]:
                            findings.append({
                                "severity": "low",
                                "category": "Admission Controllers",
                                "title": "Webhook may have side effects",
                                "description": f"Webhook '{webhook.name}' declared side effects: {webhook.side_effects}",
                                "resource": f"ValidatingWebhookConfiguration: {name}",
                                "remediation": "Ensure webhooks are designed to be side-effect free"
                            })

                        # Check timeout
                        if webhook.timeout_seconds and webhook.timeout_seconds > 10:
                            findings.append({
                                "severity": "low",
                                "category": "Admission Controllers",
                                "title": "Long webhook timeout",
                                "description": f"Webhook '{webhook.name}' has timeout of {webhook.timeout_seconds}s",
                                "resource": f"ValidatingWebhookConfiguration: {name}",
                                "remediation": "Consider reducing timeout to avoid API server delays"
                            })

                        # Check if webhook is accessible via HTTPS
                        if webhook.client_config:
                            if webhook.client_config.url and not webhook.client_config.url.startswith("https://"):
                                findings.append({
                                    "severity": "high",
                                    "category": "Admission Controllers",
                                    "title": "Webhook not using HTTPS",
                                    "description": f"Webhook '{webhook.name}' URL does not use HTTPS",
                                    "resource": f"ValidatingWebhookConfiguration: {name}",
                                    "remediation": "Use HTTPS for webhook communications"
                                })

        except Exception as e:
            logger.warning(f"Could not check validating webhooks: {e}")

        return findings

    def _check_mutating_webhooks(self) -> List[Dict]:
        """Check mutating webhook configurations"""
        findings = []

        try:
            webhooks = self.admissionregistration_v1.list_mutating_webhook_configuration()

            for webhook_config in webhooks.items:
                name = webhook_config.metadata.name

                if webhook_config.webhooks:
                    for webhook in webhook_config.webhooks:
                        # Check failure policy
                        if webhook.failure_policy == "Ignore":
                            findings.append({
                                "severity": "medium",
                                "category": "Admission Controllers",
                                "title": "Mutating webhook failure policy set to Ignore",
                                "description": f"Webhook '{webhook.name}' mutations will be skipped if it fails",
                                "resource": f"MutatingWebhookConfiguration: {name}",
                                "remediation": "Consider using Fail policy for critical webhooks"
                            })

                        # Check reinvocation policy
                        if webhook.reinvocation_policy == "IfNeeded":
                            findings.append({
                                "severity": "low",
                                "category": "Admission Controllers",
                                "title": "Webhook may be reinvoked",
                                "description": f"Webhook '{webhook.name}' has reinvocationPolicy: IfNeeded",
                                "resource": f"MutatingWebhookConfiguration: {name}",
                                "remediation": "Ensure webhook is idempotent if reinvocation is needed"
                            })

        except Exception as e:
            logger.warning(f"Could not check mutating webhooks: {e}")

        return findings

    def _check_gatekeeper(self) -> List[Dict]:
        """Check for OPA Gatekeeper installation and policies"""
        findings = []

        try:
            # Check if Gatekeeper is installed
            namespaces = self.core_v1.list_namespace()
            gatekeeper_ns = None

            for ns in namespaces.items:
                if ns.metadata.name == "gatekeeper-system":
                    gatekeeper_ns = ns.metadata.name
                    break

            if not gatekeeper_ns:
                findings.append({
                    "severity": "low",
                    "category": "Admission Controllers",
                    "title": "OPA Gatekeeper not installed",
                    "description": "OPA Gatekeeper is not installed in the cluster",
                    "resource": "Cluster",
                    "remediation": "Consider installing OPA Gatekeeper for policy-based admission control"
                })
            else:
                # Check if Gatekeeper pods are running
                pods = self.core_v1.list_namespaced_pod(gatekeeper_ns)
                running_pods = [p for p in pods.items if p.status.phase == "Running"]

                if len(running_pods) == 0:
                    findings.append({
                        "severity": "high",
                        "category": "Admission Controllers",
                        "title": "OPA Gatekeeper pods not running",
                        "description": "OPA Gatekeeper is installed but no pods are running",
                        "resource": f"Namespace: {gatekeeper_ns}",
                        "remediation": "Investigate and fix Gatekeeper deployment issues"
                    })

        except Exception as e:
            logger.warning(f"Could not check Gatekeeper: {e}")

        return findings
