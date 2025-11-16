# Makefile for Kubernetes Security Scanner

.PHONY: help install dev-install test coverage lint format clean run

help:
	@echo "Kubernetes Security Scanner - Makefile Commands"
	@echo ""
	@echo "Available commands:"
	@echo "  make install      - Install package"
	@echo "  make dev-install  - Install in development mode with dev dependencies"
	@echo "  make test         - Run tests"
	@echo "  make coverage     - Run tests with coverage report"
	@echo "  make lint         - Run linting checks"
	@echo "  make format       - Format code with black"
	@echo "  make clean        - Clean build artifacts"
	@echo "  make run          - Run security scan"
	@echo "  make docs         - Generate documentation"

install:
	pip install -r requirements.txt
	pip install .

dev-install:
	pip install -r requirements.txt
	pip install -e .
	pip install pytest pytest-cov black flake8 mypy

test:
	pytest tests/ -v

coverage:
	pytest tests/ --cov=k8s_security_scanner --cov-report=html --cov-report=term

lint:
	flake8 src/k8s_security_scanner --max-line-length=120 --exclude=__pycache__
	mypy src/k8s_security_scanner --ignore-missing-imports

format:
	black src/k8s_security_scanner tests/

clean:
	find . -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name "*.egg-info" -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name "*.pyc" -delete
	find . -type f -name "*.pyo" -delete
	rm -rf build/ dist/ .pytest_cache/ .coverage htmlcov/ .mypy_cache/

run:
	k8s-security-scan scan --verbose

run-module:
	k8s-security-scan module -m $(MODULE) --verbose

scan-namespace:
	k8s-security-scan scan -n $(NAMESPACE) --verbose

generate-report:
	k8s-security-scan scan --format $(FORMAT) --output report.$(FORMAT)

build:
	python setup.py sdist bdist_wheel

publish: build
	twine upload dist/*

docs:
	@echo "Generating documentation..."
	@echo "Documentation available in README.md"

docker-build:
	docker build -t k8s-security-scanner:latest .

docker-run:
	docker run --rm -v ~/.kube:/root/.kube k8s-security-scanner:latest scan

# Development helpers
check: lint test
	@echo "All checks passed!"

ci: clean install test lint
	@echo "CI checks complete!"
