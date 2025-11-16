# Contributing to Kubernetes Security Scanner

Thank you for your interest in contributing to the Kubernetes Security Scanner! This document provides guidelines and instructions for contributing.

## Code of Conduct

Please be respectful and constructive in all interactions within this project.

## How to Contribute

### Reporting Bugs

1. Check if the bug has already been reported in [Issues](https://github.com/xclusivecyberdev/Kubernetes-Security-Scanner/issues)
2. If not, create a new issue with:
   - Clear title and description
   - Steps to reproduce
   - Expected vs actual behavior
   - Environment details (K8s version, Python version, etc.)
   - Relevant logs or error messages

### Suggesting Features

1. Check existing [Issues](https://github.com/xclusivecyberdev/Kubernetes-Security-Scanner/issues) for similar suggestions
2. Create a new issue describing:
   - The problem you're trying to solve
   - Your proposed solution
   - Alternative approaches considered
   - Examples of usage

### Pull Requests

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Make your changes
4. Add tests for new functionality
5. Run the test suite
6. Update documentation
7. Commit your changes (`git commit -m 'Add amazing feature'`)
8. Push to the branch (`git push origin feature/amazing-feature`)
9. Open a Pull Request

## Development Setup

### Prerequisites

- Python 3.8 or higher
- kubectl configured with a test cluster
- Git

### Setup Instructions

```bash
# Clone your fork
git clone https://github.com/YOUR_USERNAME/Kubernetes-Security-Scanner.git
cd Kubernetes-Security-Scanner

# Create virtual environment
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install development dependencies
pip install -r requirements.txt
pip install -e .

# Install additional dev tools
pip install pytest pytest-cov black flake8 mypy
```

## Development Workflow

### Running Tests

```bash
# Run all tests
pytest

# Run with coverage
pytest --cov=k8s_security_scanner

# Run specific test file
pytest tests/test_scanner.py

# Run with verbose output
pytest -v
```

### Code Style

We use `black` for code formatting and `flake8` for linting:

```bash
# Format code
black src/

# Check linting
flake8 src/

# Type checking
mypy src/
```

### Testing Your Changes

```bash
# Install in development mode
pip install -e .

# Run the scanner
k8s-security-scan scan --help

# Test against a cluster
k8s-security-scan scan -n default
```

## Project Structure

```
Kubernetes-Security-Scanner/
├── src/
│   └── k8s_security_scanner/
│       ├── __init__.py
│       ├── scanner.py              # Main scanner
│       ├── cli.py                  # CLI interface
│       ├── modules/                # Security analysis modules
│       │   ├── cluster_config.py
│       │   ├── rbac_analyzer.py
│       │   ├── pod_security.py
│       │   └── ...
│       └── reporting/              # Report generation
│           └── report_generator.py
├── tests/                          # Unit tests
├── examples/                       # Example configurations
├── ci-cd/                          # CI/CD integration examples
├── docs/                           # Documentation
└── setup.py
```

## Adding New Security Checks

### 1. Create Module (if needed)

```python
# src/k8s_security_scanner/modules/new_module.py
class NewSecurityAnalyzer:
    def __init__(self, scanner):
        self.scanner = scanner

    def analyze(self):
        findings = []
        # Your analysis logic
        return {
            "findings": findings,
            "total_findings": len(findings)
        }
```

### 2. Integrate in Scanner

```python
# In scanner.py
from .modules.new_module import NewSecurityAnalyzer

# In __init__:
self.new_analyzer = NewSecurityAnalyzer(self)

# In run_full_scan:
results["new_module"] = self.new_analyzer.analyze()
```

### 3. Add Tests

```python
# tests/test_new_module.py
def test_new_analyzer():
    analyzer = NewSecurityAnalyzer(mock_scanner)
    results = analyzer.analyze()
    assert "findings" in results
```

### 4. Update Documentation

Update README.md with information about the new module.

## Commit Message Guidelines

Follow the [Conventional Commits](https://www.conventionalcommits.org/) specification:

```
<type>[optional scope]: <description>

[optional body]

[optional footer(s)]
```

Types:
- `feat`: New feature
- `fix`: Bug fix
- `docs`: Documentation changes
- `test`: Adding tests
- `refactor`: Code refactoring
- `style`: Code style changes
- `chore`: Maintenance tasks

Examples:
```
feat(rbac): add cluster role binding analysis
fix(scanner): handle missing namespace gracefully
docs: update installation instructions
test: add tests for network policy analyzer
```

## Pull Request Guidelines

1. **Title**: Clear and descriptive
2. **Description**:
   - What changes were made
   - Why the changes were needed
   - How to test the changes
3. **Tests**: Include tests for new features
4. **Documentation**: Update relevant documentation
5. **Commits**: Clean, logical commit history
6. **Size**: Keep PRs focused and reasonably sized

## Review Process

1. Automated checks must pass (tests, linting)
2. At least one maintainer approval required
3. Address review comments
4. Squash commits if requested
5. Maintain a clean commit history

## Release Process

Releases are handled by maintainers:

1. Version bump in `setup.py` and `__init__.py`
2. Update CHANGELOG.md
3. Create release tag
4. Publish to PyPI
5. Create GitHub release

## Questions?

- Open an [Issue](https://github.com/xclusivecyberdev/Kubernetes-Security-Scanner/issues)
- Start a [Discussion](https://github.com/xclusivecyberdev/Kubernetes-Security-Scanner/discussions)

## License

By contributing, you agree that your contributions will be licensed under the MIT License.
