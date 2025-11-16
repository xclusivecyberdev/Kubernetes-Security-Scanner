"""
Command Line Interface for K8s Security Scanner
"""

import click
import logging
import sys
from pathlib import Path
from colorama import init, Fore, Style

from .scanner import K8sSecurityScanner

# Initialize colorama for cross-platform colored output
init(autoreset=True)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


@click.group()
@click.version_option(version="1.0.0")
def cli():
    """
    Kubernetes Security Scanner - Comprehensive security assessment tool
    """
    pass


@cli.command()
@click.option('--kubeconfig', '-k', help='Path to kubeconfig file')
@click.option('--context', '-c', help='Kubernetes context to use')
@click.option('--namespace', '-n', multiple=True, help='Namespaces to scan (can be specified multiple times)')
@click.option('--output', '-o', default='report.html', help='Output file path')
@click.option('--format', '-f', type=click.Choice(['html', 'json', 'csv', 'markdown']), default='html', help='Output format')
@click.option('--verbose', '-v', is_flag=True, help='Verbose output')
def scan(kubeconfig, context, namespace, output, format, verbose):
    """
    Run comprehensive security scan
    """
    if verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    try:
        print(f"{Fore.CYAN}{'='*60}")
        print(f"{Fore.CYAN}Kubernetes Security Scanner v1.0.0")
        print(f"{Fore.CYAN}{'='*60}{Style.RESET_ALL}\n")

        # Initialize scanner
        print(f"{Fore.YELLOW}Initializing scanner...{Style.RESET_ALL}")
        scanner = K8sSecurityScanner(kubeconfig=kubeconfig, context=context)

        # Convert namespace tuple to list
        namespaces = list(namespace) if namespace else None

        # Run scan
        print(f"{Fore.YELLOW}Starting comprehensive security scan...{Style.RESET_ALL}")
        if namespaces:
            print(f"{Fore.YELLOW}Scanning namespaces: {', '.join(namespaces)}{Style.RESET_ALL}\n")
        else:
            print(f"{Fore.YELLOW}Scanning all namespaces{Style.RESET_ALL}\n")

        results = scanner.run_full_scan(namespaces=namespaces)

        # Display summary
        summary = results.get("summary", {})
        print(f"\n{Fore.GREEN}{'='*60}")
        print(f"{Fore.GREEN}Scan Summary")
        print(f"{Fore.GREEN}{'='*60}{Style.RESET_ALL}")
        print(f"Total Issues: {summary.get('total_issues', 0)}")
        print(f"{Fore.RED}Critical: {summary.get('critical', 0)}{Style.RESET_ALL}")
        print(f"{Fore.MAGENTA}High: {summary.get('high', 0)}{Style.RESET_ALL}")
        print(f"{Fore.YELLOW}Medium: {summary.get('medium', 0)}{Style.RESET_ALL}")
        print(f"{Fore.BLUE}Low: {summary.get('low', 0)}{Style.RESET_ALL}")
        print(f"Compliance Score: {summary.get('compliance_score', 0)}%\n")

        # Generate report
        print(f"{Fore.YELLOW}Generating {format} report...{Style.RESET_ALL}")
        scanner.generate_report(output_format=format, output_file=output)

        print(f"{Fore.GREEN}✓ Report generated: {output}{Style.RESET_ALL}")

        # Generate remediation plan
        remediation_file = f"remediation-plan.md"
        print(f"{Fore.YELLOW}Generating remediation plan...{Style.RESET_ALL}")
        scanner.remediation_engine.export_remediation_plan(results.get("remediations", []), remediation_file)
        print(f"{Fore.GREEN}✓ Remediation plan: {remediation_file}{Style.RESET_ALL}")

        # Exit with error code if critical/high issues found
        if summary.get('critical', 0) > 0 or summary.get('high', 0) > 0:
            print(f"\n{Fore.RED}⚠ Critical or high severity issues found!{Style.RESET_ALL}")
            sys.exit(1)
        else:
            print(f"\n{Fore.GREEN}✓ Scan completed successfully{Style.RESET_ALL}")
            sys.exit(0)

    except Exception as e:
        print(f"\n{Fore.RED}✗ Error: {e}{Style.RESET_ALL}")
        if verbose:
            logger.exception("Scan failed")
        sys.exit(1)


@cli.command()
@click.option('--kubeconfig', '-k', help='Path to kubeconfig file')
@click.option('--context', '-c', help='Kubernetes context to use')
@click.option('--module', '-m', required=True,
              type=click.Choice([
                  'cluster_config',
                  'rbac',
                  'pod_security',
                  'network_policies',
                  'secrets',
                  'admission_controllers',
                  'nsa_cisa_compliance',
                  'vulnerabilities'
              ]),
              help='Module to run')
@click.option('--namespace', '-n', multiple=True, help='Namespaces to scan')
@click.option('--verbose', '-v', is_flag=True, help='Verbose output')
def module(kubeconfig, context, module, namespace, verbose):
    """
    Run a specific security module
    """
    if verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    try:
        print(f"{Fore.CYAN}Running module: {module}{Style.RESET_ALL}\n")

        scanner = K8sSecurityScanner(kubeconfig=kubeconfig, context=context)
        namespaces = list(namespace) if namespace else None

        results = scanner.run_module(module, namespaces=namespaces)

        # Display results
        print(f"{Fore.GREEN}Results:{Style.RESET_ALL}")
        print(f"Total findings: {results.get('total_findings', 0)}")
        print(f"{Fore.RED}Critical: {results.get('critical', 0)}{Style.RESET_ALL}")
        print(f"{Fore.MAGENTA}High: {results.get('high', 0)}{Style.RESET_ALL}")
        print(f"{Fore.YELLOW}Medium: {results.get('medium', 0)}{Style.RESET_ALL}")
        print(f"{Fore.BLUE}Low: {results.get('low', 0)}{Style.RESET_ALL}")

        # Show findings
        if results.get('findings'):
            print(f"\n{Fore.YELLOW}Findings:{Style.RESET_ALL}")
            for i, finding in enumerate(results['findings'][:10], 1):
                severity_color = {
                    'critical': Fore.RED,
                    'high': Fore.MAGENTA,
                    'medium': Fore.YELLOW,
                    'low': Fore.BLUE
                }.get(finding.get('severity', 'low'), Fore.WHITE)

                print(f"\n{i}. [{severity_color}{finding.get('severity', 'N/A').upper()}{Style.RESET_ALL}] "
                      f"{finding.get('title', 'N/A')}")
                print(f"   Resource: {finding.get('resource', 'N/A')}")
                print(f"   Remediation: {finding.get('remediation', 'N/A')}")

    except Exception as e:
        print(f"\n{Fore.RED}✗ Error: {e}{Style.RESET_ALL}")
        if verbose:
            logger.exception("Module execution failed")
        sys.exit(1)


@cli.command()
def info():
    """
    Display information about the scanner
    """
    print(f"""
{Fore.CYAN}{'='*60}
Kubernetes Security Scanner v1.0.0
{'='*60}{Style.RESET_ALL}

{Fore.GREEN}Features:{Style.RESET_ALL}
  • Cluster Configuration Analysis
  • RBAC Policy Review
  • Pod Security Policy Checking
  • Network Policy Validation
  • Secrets Management Audit
  • Admission Controller Testing
  • NSA/CISA Kubernetes Hardening Compliance
  • Vulnerability Scanning
  • Automated Remediation Suggestions

{Fore.GREEN}Output Formats:{Style.RESET_ALL}
  • HTML (interactive dashboard)
  • JSON (machine-readable)
  • CSV (spreadsheet-compatible)
  • Markdown (documentation)

{Fore.GREEN}Usage:{Style.RESET_ALL}
  k8s-security-scan scan              # Full scan
  k8s-security-scan module -m rbac    # Specific module
  k8s-security-scan --help            # Show help

{Fore.GREEN}Documentation:{Style.RESET_ALL}
  https://github.com/xclusivecyberdev/Kubernetes-Security-Scanner

{Fore.YELLOW}Report issues:{Style.RESET_ALL}
  https://github.com/xclusivecyberdev/Kubernetes-Security-Scanner/issues
""")


@cli.command()
@click.option('--output', '-o', default='example-configs', help='Output directory')
def generate_examples():
    """
    Generate example security configurations
    """
    output_dir = Path(output)
    output_dir.mkdir(exist_ok=True)

    examples = {
        "network-policy-default-deny.yaml": """apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
  namespace: default
spec:
  podSelector: {}
  policyTypes:
  - Ingress
  - Egress
""",
        "pod-security-restricted.yaml": """apiVersion: v1
kind: Pod
metadata:
  name: secure-pod
  namespace: default
spec:
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
    fsGroup: 1000
    seccompProfile:
      type: RuntimeDefault
  containers:
  - name: app
    image: nginx:1.21
    securityContext:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      runAsNonRoot: true
      runAsUser: 1000
      capabilities:
        drop:
        - ALL
    resources:
      limits:
        cpu: 100m
        memory: 128Mi
      requests:
        cpu: 50m
        memory: 64Mi
    volumeMounts:
    - name: cache
      mountPath: /var/cache/nginx
    - name: run
      mountPath: /var/run
  volumes:
  - name: cache
    emptyDir: {}
  - name: run
    emptyDir: {}
""",
        "rbac-least-privilege.yaml": """apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: pod-reader
  namespace: default
rules:
- apiGroups: [""]
  resources: ["pods"]
  verbs: ["get", "list", "watch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: read-pods
  namespace: default
subjects:
- kind: ServiceAccount
  name: my-service-account
  namespace: default
roleRef:
  kind: Role
  name: pod-reader
  apiGroup: rbac.authorization.k8s.io
""",
        "namespace-pod-security-labels.yaml": """apiVersion: v1
kind: Namespace
metadata:
  name: secure-namespace
  labels:
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/audit: restricted
    pod-security.kubernetes.io/warn: restricted
"""
    }

    for filename, content in examples.items():
        filepath = output_dir / filename
        filepath.write_text(content)
        print(f"{Fore.GREEN}✓ Generated: {filepath}{Style.RESET_ALL}")

    print(f"\n{Fore.CYAN}Example configurations generated in: {output_dir}{Style.RESET_ALL}")


def main():
    """Main entry point"""
    cli()


if __name__ == '__main__':
    main()
