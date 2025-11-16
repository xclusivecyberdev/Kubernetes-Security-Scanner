# 🛡️ Kubernetes Security Scanner

A comprehensive security assessment tool for Kubernetes clusters that helps identify vulnerabilities, misconfigurations, and compliance issues based on industry best practices and NSA/CISA hardening guidelines.

[![Python Version](https://img.shields.io/badge/python-3.8%2B-blue.svg)](https://www.python.org/downloads/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Kubernetes](https://img.shields.io/badge/kubernetes-1.25%2B-blue.svg)](https://kubernetes.io/)

## ✨ Features

### Security Analysis Modules

- **🔧 Cluster Configuration Analysis**
  - API server security settings
  - etcd configuration review
  - Kubelet security assessment
  - Control plane component analysis

- **👥 RBAC Policy Review**
  - Overly permissive role detection
  - Service account security
  - Cluster role binding analysis
  - Privilege escalation risks

- **🔒 Pod Security Policy Checking**
  - Pod Security Standards compliance
  - Security context validation
  - Resource limits enforcement
  - Container privilege analysis

- **🌐 Network Policy Validation**
  - Network segmentation review
  - Default deny policy checking
  - Ingress/egress rule analysis
  - Namespace isolation verification

- **🔐 Secrets Management Audit**
  - Secret usage and exposure detection
  - ConfigMap sensitive data scanning
  - Environment variable security
  - Hardcoded credentials detection

- **🚪 Admission Controller Testing**
  - Webhook configuration validation
  - OPA Gatekeeper assessment
  - Policy enforcement verification

- **📋 NSA/CISA Compliance Checking**
  - Full compliance with NSA/CISA Kubernetes Hardening Guide
  - 17+ security control checks
  - Automated compliance scoring
  - Gap analysis and recommendations

- **🔍 Vulnerability Scanning**
  - Container image vulnerability detection
  - Outdated base image identification
  - Integration with Trivy, Grype, and other scanners

- **🔧 Automated Remediation**
  - Auto-generated YAML manifests
  - Step-by-step remediation guides
  - Best practice configurations
  - Compliance templates

### Reporting & Integration

- **📊 Multiple Report Formats**
  - Interactive HTML dashboards
  - JSON for automation
  - CSV for spreadsheets
  - Markdown for documentation

- **🔄 CI/CD Integration**
  - GitHub Actions workflows
  - GitLab CI/CD pipelines
  - Jenkins pipeline examples
  - Azure DevOps integration

## 🚀 Quick Start

### Installation

```bash
# Install from PyPI (when published)
pip install k8s-security-scanner

# Or install from source
git clone https://github.com/xclusivecyberdev/Kubernetes-Security-Scanner.git
cd Kubernetes-Security-Scanner
pip install -e .
```

### Basic Usage

```bash
# Run a comprehensive security scan
k8s-security-scan scan

# Scan specific namespaces
k8s-security-scan scan -n production -n staging

# Generate JSON report
k8s-security-scan scan --format json --output security-report.json

# Run a specific module
k8s-security-scan module -m rbac

# Generate example configurations
k8s-security-scan generate-examples
```

### Using with Custom Kubeconfig

```bash
# Specify kubeconfig file
k8s-security-scan scan --kubeconfig /path/to/kubeconfig

# Use specific context
k8s-security-scan scan --context production-cluster
```

## 📖 Documentation

### Command Line Options

```
Usage: k8s-security-scan [OPTIONS] COMMAND [ARGS]...

Commands:
  scan              Run comprehensive security scan
  module            Run a specific security module
  info              Display scanner information
  generate-examples Generate example security configurations

Options:
  --version         Show version and exit
  --help            Show help message and exit
```

### Scan Command Options

```
Usage: k8s-security-scan scan [OPTIONS]

Options:
  -k, --kubeconfig PATH     Path to kubeconfig file
  -c, --context TEXT        Kubernetes context to use
  -n, --namespace TEXT      Namespaces to scan (can be repeated)
  -o, --output PATH         Output file path (default: report.html)
  -f, --format [html|json|csv|markdown]
                            Output format (default: html)
  -v, --verbose            Enable verbose logging
```

### Available Modules

| Module | Description |
|--------|-------------|
| `cluster_config` | Cluster configuration analysis |
| `rbac` | RBAC policy review |
| `pod_security` | Pod security policy checking |
| `network_policies` | Network policy validation |
| `secrets` | Secrets management audit |
| `admission_controllers` | Admission controller testing |
| `nsa_cisa_compliance` | NSA/CISA compliance checking |
| `vulnerabilities` | Vulnerability scanning |

## 🔍 Example Output

### Console Output

```
============================================================
Kubernetes Security Scanner v1.0.0
============================================================

Initializing scanner...
Starting comprehensive security scan...

============================================================
Scan Summary
============================================================
Total Issues: 42
Critical: 3
High: 8
Medium: 18
Low: 13
Compliance Score: 67.5%

✓ Report generated: security-report.html
✓ Remediation plan: remediation-plan.md
```

### HTML Report

The HTML report provides:
- Executive summary with metrics
- Compliance score visualization
- Detailed findings by severity
- NSA/CISA compliance checklist
- Category-based analysis
- Interactive dashboard

### Remediation Plan

Automatically generated markdown file containing:
- Prioritized remediation steps
- YAML manifest examples
- kubectl commands for fixes
- Best practice configurations

## 🔄 CI/CD Integration

### GitHub Actions

```yaml
name: K8s Security Scan

on: [push, pull_request]

jobs:
  security-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run K8s Security Scan
        run: |
          pip install k8s-security-scanner
          k8s-security-scan scan --format json

      - name: Upload results
        uses: actions/upload-artifact@v3
        with:
          name: security-report
          path: security-report.json
```

See `ci-cd/` directory for complete examples for:
- GitHub Actions
- GitLab CI/CD
- Jenkins
- Azure DevOps

## 📋 NSA/CISA Kubernetes Hardening Guide Compliance

This tool implements all recommendations from the [NSA/CISA Kubernetes Hardening Guide](https://media.defense.gov/2022/Aug/29/2003066362/-1/-1/0/CTR_KUBERNETES_HARDENING_GUIDANCE_1.2_20220829.PDF):

### Pod Security
- ✅ Non-root containers
- ✅ Immutable root filesystems
- ✅ Prevent privilege escalation
- ✅ Drop dangerous capabilities
- ✅ Avoid privileged containers

### Network Security
- ✅ Network segmentation with policies
- ✅ Default deny network policies
- ✅ Encryption in transit

### Authentication & Authorization
- ✅ RBAC enforcement
- ✅ Minimize wildcard RBAC use
- ✅ Limit access to secrets
- ✅ Service account token controls

### Logging & Auditing
- ✅ Audit logging configuration
- ✅ Log retention policies

### Application Security
- ✅ Specific image tags
- ✅ Image vulnerability scanning
- ✅ Resource limits

## 🛠️ Advanced Usage

### Python API

```python
from k8s_security_scanner import K8sSecurityScanner

# Initialize scanner
scanner = K8sSecurityScanner(kubeconfig="/path/to/kubeconfig")

# Run full scan
results = scanner.run_full_scan(namespaces=["production"])

# Generate report
scanner.generate_report(output_format="html", output_file="report.html")

# Access specific results
rbac_findings = results["rbac"]["findings"]
compliance_score = results["summary"]["compliance_score"]
```

### Custom Configuration

Create a `scanner-config.yaml`:

```yaml
scan:
  namespaces:
    - production
    - staging
  exclude_namespaces:
    - kube-system
  modules:
    - rbac
    - pod_security
    - network_policies

reporting:
  formats:
    - html
    - json
  output_dir: ./reports

thresholds:
  max_critical: 0
  max_high: 5
  min_compliance_score: 80
```

## 🧪 Testing

```bash
# Run unit tests
python -m pytest tests/

# Run with coverage
python -m pytest --cov=k8s_security_scanner tests/

# Run integration tests (requires cluster)
python -m pytest tests/integration/
```

## 🤝 Contributing

Contributions are welcome! Please read our [Contributing Guide](CONTRIBUTING.md) for details.

### Development Setup

```bash
# Clone repository
git clone https://github.com/xclusivecyberdev/Kubernetes-Security-Scanner.git
cd Kubernetes-Security-Scanner

# Create virtual environment
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install development dependencies
pip install -r requirements.txt
pip install -e .

# Run tests
pytest
```

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## 🙏 Acknowledgments

- [NSA/CISA Kubernetes Hardening Guide](https://media.defense.gov/2022/Aug/29/2003066362/-1/-1/0/CTR_KUBERNETES_HARDENING_GUIDANCE_1.2_20220829.PDF)
- [CIS Kubernetes Benchmark](https://www.cisecurity.org/benchmark/kubernetes)
- [Kubernetes Python Client](https://github.com/kubernetes-client/python)
- [Trivy](https://github.com/aquasecurity/trivy)
- [OPA Gatekeeper](https://github.com/open-policy-agent/gatekeeper)

## 📞 Support

- **Issues**: [GitHub Issues](https://github.com/xclusivecyberdev/Kubernetes-Security-Scanner/issues)
- **Discussions**: [GitHub Discussions](https://github.com/xclusivecyberdev/Kubernetes-Security-Scanner/discussions)
- **Security**: Report security vulnerabilities to security@example.com

## 🗺️ Roadmap

- [ ] Integration with more vulnerability scanners (Anchore, Snyk)
- [ ] Kubernetes operator for continuous scanning
- [ ] Policy-as-Code integration (OPA, Kyverno)
- [ ] Multi-cluster support
- [ ] Historical trend analysis
- [ ] Custom policy engine
- [ ] WebUI for report viewing
- [ ] Kubernetes event monitoring
- [ ] Runtime security analysis
- [ ] Integration with SIEM systems

## ⭐ Star History

If you find this tool useful, please consider giving it a star!

---

**Made with ❤️ for the Kubernetes security community**
