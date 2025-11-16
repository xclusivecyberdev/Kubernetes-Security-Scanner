#!/usr/bin/env groovy

/*
 * Jenkins Pipeline for Kubernetes Security Scanning
 *
 * Prerequisites:
 * - Python 3.8+ installed on Jenkins agent
 * - kubectl configured with cluster access
 * - Credentials: KUBECONFIG stored as secret file
 */

pipeline {
    agent {
        label 'docker'
    }

    parameters {
        choice(
            name: 'SCAN_SCOPE',
            choices: ['full', 'rbac', 'pod_security', 'network_policies'],
            description: 'Scope of security scan'
        )
        string(
            name: 'NAMESPACES',
            defaultValue: '',
            description: 'Comma-separated list of namespaces (empty for all)'
        )
        booleanParam(
            name: 'FAIL_ON_HIGH',
            defaultValue: true,
            description: 'Fail pipeline if high/critical issues found'
        )
    }

    environment {
        PYTHON_VERSION = '3.10'
        REPORT_DIR = 'security-reports'
        KUBECONFIG = credentials('k8s-kubeconfig')
    }

    stages {
        stage('Setup') {
            steps {
                script {
                    echo "Setting up environment..."
                    sh '''
                        python3 -m venv venv
                        . venv/bin/activate
                        pip install --upgrade pip
                        pip install k8s-security-scanner
                    '''
                }
            }
        }

        stage('Configure Kubernetes') {
            steps {
                script {
                    echo "Configuring kubectl..."
                    sh '''
                        mkdir -p ~/.kube
                        cp $KUBECONFIG ~/.kube/config
                        chmod 600 ~/.kube/config
                        kubectl version --client
                        kubectl cluster-info
                    '''
                }
            }
        }

        stage('Security Scan') {
            steps {
                script {
                    echo "Running Kubernetes security scan..."
                    sh """
                        . venv/bin/activate
                        mkdir -p ${REPORT_DIR}

                        # Build scan command
                        SCAN_CMD="k8s-security-scan scan --verbose"

                        # Add namespace filter if specified
                        if [ -n "${params.NAMESPACES}" ]; then
                            IFS=',' read -ra NS_ARRAY <<< "${params.NAMESPACES}"
                            for ns in "\${NS_ARRAY[@]}"; do
                                SCAN_CMD="\$SCAN_CMD --namespace \$ns"
                            done
                        fi

                        # Generate reports in multiple formats
                        \$SCAN_CMD --output ${REPORT_DIR}/report.html --format html || true
                        \$SCAN_CMD --output ${REPORT_DIR}/report.json --format json || true
                        \$SCAN_CMD --output ${REPORT_DIR}/report.csv --format csv || true

                        # Copy remediation plan
                        cp remediation-plan.md ${REPORT_DIR}/ || true
                    """
                }
            }
        }

        stage('Parse Results') {
            steps {
                script {
                    echo "Parsing scan results..."
                    def results = sh(
                        script: """
                            . venv/bin/activate
                            python3 << 'EOF'
import json
import sys

with open('${REPORT_DIR}/report.json') as f:
    data = json.load(f)
    summary = data['results']['summary']

    print(f"CRITICAL={summary.get('critical', 0)}")
    print(f"HIGH={summary.get('high', 0)}")
    print(f"MEDIUM={summary.get('medium', 0)}")
    print(f"LOW={summary.get('low', 0)}")
    print(f"COMPLIANCE_SCORE={summary.get('compliance_score', 0)}")
EOF
                        """,
                        returnStdout: true
                    ).trim()

                    // Parse results
                    def props = results.split('\n').collectEntries {
                        def pair = it.split('=')
                        [(pair[0]): pair[1]]
                    }

                    env.CRITICAL_COUNT = props['CRITICAL']
                    env.HIGH_COUNT = props['HIGH']
                    env.MEDIUM_COUNT = props['MEDIUM']
                    env.LOW_COUNT = props['LOW']
                    env.COMPLIANCE_SCORE = props['COMPLIANCE_SCORE']

                    echo "Critical: ${env.CRITICAL_COUNT}"
                    echo "High: ${env.HIGH_COUNT}"
                    echo "Medium: ${env.MEDIUM_COUNT}"
                    echo "Low: ${env.LOW_COUNT}"
                    echo "Compliance Score: ${env.COMPLIANCE_SCORE}%"
                }
            }
        }

        stage('Publish Reports') {
            steps {
                script {
                    echo "Publishing reports..."

                    // Publish HTML report
                    publishHTML([
                        allowMissing: false,
                        alwaysLinkToLastBuild: true,
                        keepAll: true,
                        reportDir: env.REPORT_DIR,
                        reportFiles: 'report.html',
                        reportName: 'K8s Security Report',
                        reportTitles: 'Kubernetes Security Assessment'
                    ])

                    // Archive artifacts
                    archiveArtifacts artifacts: "${env.REPORT_DIR}/**/*", fingerprint: true
                }
            }
        }

        stage('Quality Gate') {
            when {
                expression { params.FAIL_ON_HIGH == true }
            }
            steps {
                script {
                    def critical = env.CRITICAL_COUNT as Integer
                    def high = env.HIGH_COUNT as Integer

                    if (critical > 0 || high > 0) {
                        error("Security scan failed: ${critical} critical and ${high} high severity issues found!")
                    } else {
                        echo "✓ No critical or high severity issues found"
                    }
                }
            }
        }

        stage('Notify') {
            steps {
                script {
                    def color = 'danger'
                    def message = "Security scan completed"

                    if (env.CRITICAL_COUNT.toInteger() == 0 && env.HIGH_COUNT.toInteger() == 0) {
                        color = 'good'
                        message = "✓ Security scan passed"
                    }

                    // Send notification (example with Slack)
                    // slackSend(
                    //     color: color,
                    //     message: "${message}\nCritical: ${env.CRITICAL_COUNT}, High: ${env.HIGH_COUNT}\nCompliance Score: ${env.COMPLIANCE_SCORE}%\n${env.BUILD_URL}"
                    // )

                    echo "${message}"
                }
            }
        }
    }

    post {
        always {
            script {
                echo "Cleaning up..."
                sh 'rm -rf venv'
            }
        }

        success {
            echo "✓ Pipeline completed successfully"
        }

        failure {
            echo "✗ Pipeline failed - check security reports"
        }
    }
}
