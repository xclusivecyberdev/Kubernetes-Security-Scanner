FROM python:3.10-slim

LABEL maintainer="K8s Security Team"
LABEL description="Kubernetes Security Scanner - Comprehensive security assessment tool"

# Install system dependencies
RUN apt-get update && apt-get install -y \
    curl \
    git \
    && rm -rf /var/lib/apt/lists/*

# Install kubectl
RUN curl -LO "https://dl.k8s.io/release/$(curl -L -s https://dl.k8s.io/release/stable.txt)/bin/linux/amd64/kubectl" \
    && chmod +x kubectl \
    && mv kubectl /usr/local/bin/

# Set working directory
WORKDIR /app

# Copy requirements and install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY src/ /app/src/
COPY setup.py /app/
COPY README.md /app/

# Install the application
RUN pip install --no-cache-dir .

# Create directory for reports
RUN mkdir -p /reports

# Set environment variables
ENV PYTHONUNBUFFERED=1
ENV REPORT_DIR=/reports

# Default command
ENTRYPOINT ["k8s-security-scan"]
CMD ["--help"]

# Usage:
# Build: docker build -t k8s-security-scanner .
# Run: docker run --rm -v ~/.kube:/root/.kube -v $(pwd)/reports:/reports k8s-security-scanner scan
