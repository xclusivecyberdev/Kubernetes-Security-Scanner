"""
Report Generator
Generates security assessment reports in various formats
"""

import json
import logging
from datetime import datetime
from typing import Dict
from pathlib import Path
from tabulate import tabulate
import csv

logger = logging.getLogger(__name__)


class ReportGenerator:
    """Generates security assessment reports"""

    def __init__(self):
        self.report_time = datetime.now()

    def generate(self, results: Dict, output_format: str, output_file: str):
        """
        Generate report in specified format

        Args:
            results: Scan results
            output_format: Format (html, json, csv, markdown)
            output_file: Output file path
        """
        if output_format == "html":
            self._generate_html(results, output_file)
        elif output_format == "json":
            self._generate_json(results, output_file)
        elif output_format == "csv":
            self._generate_csv(results, output_file)
        elif output_format == "markdown":
            self._generate_markdown(results, output_file)
        else:
            raise ValueError(f"Unsupported format: {output_format}")

        logger.info(f"Report generated: {output_file}")

    def _generate_html(self, results: Dict, output_file: str):
        """Generate HTML report"""
        html_template = """<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Kubernetes Security Assessment Report</title>
    <style>
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            margin: 0;
            padding: 20px;
            background-color: #f5f5f5;
        }}
        .container {{
            max-width: 1200px;
            margin: 0 auto;
            background-color: white;
            padding: 30px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }}
        h1 {{
            color: #2c3e50;
            border-bottom: 3px solid #3498db;
            padding-bottom: 10px;
        }}
        h2 {{
            color: #34495e;
            margin-top: 30px;
            border-left: 4px solid #3498db;
            padding-left: 10px;
        }}
        h3 {{
            color: #555;
            margin-top: 20px;
        }}
        .summary {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin: 20px 0;
        }}
        .metric {{
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 20px;
            border-radius: 8px;
            text-align: center;
        }}
        .metric.critical {{
            background: linear-gradient(135deg, #f093fb 0%, #f5576c 100%);
        }}
        .metric.high {{
            background: linear-gradient(135deg, #fa709a 0%, #fee140 100%);
        }}
        .metric.medium {{
            background: linear-gradient(135deg, #ffecd2 0%, #fcb69f 100%);
            color: #333;
        }}
        .metric.low {{
            background: linear-gradient(135deg, #a8edea 0%, #fed6e3 100%);
            color: #333;
        }}
        .metric.score {{
            background: linear-gradient(135deg, #4facfe 0%, #00f2fe 100%);
        }}
        .metric-value {{
            font-size: 2.5em;
            font-weight: bold;
            margin: 10px 0;
        }}
        .metric-label {{
            font-size: 0.9em;
            opacity: 0.9;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
            margin: 20px 0;
        }}
        th, td {{
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid #ddd;
        }}
        th {{
            background-color: #3498db;
            color: white;
            font-weight: bold;
        }}
        tr:hover {{
            background-color: #f5f5f5;
        }}
        .severity {{
            padding: 4px 8px;
            border-radius: 4px;
            font-weight: bold;
            font-size: 0.85em;
            display: inline-block;
        }}
        .severity-critical {{
            background-color: #e74c3c;
            color: white;
        }}
        .severity-high {{
            background-color: #e67e22;
            color: white;
        }}
        .severity-medium {{
            background-color: #f39c12;
            color: white;
        }}
        .severity-low {{
            background-color: #95a5a6;
            color: white;
        }}
        .cluster-info {{
            background-color: #ecf0f1;
            padding: 15px;
            border-radius: 8px;
            margin: 20px 0;
        }}
        .compliance-bar {{
            background-color: #ecf0f1;
            height: 30px;
            border-radius: 15px;
            overflow: hidden;
            margin: 10px 0;
        }}
        .compliance-fill {{
            height: 100%;
            background: linear-gradient(90deg, #11998e 0%, #38ef7d 100%);
            display: flex;
            align-items: center;
            justify-content: center;
            color: white;
            font-weight: bold;
        }}
        .timestamp {{
            color: #7f8c8d;
            font-size: 0.9em;
            margin-top: 20px;
            text-align: right;
        }}
        .footer {{
            margin-top: 40px;
            padding-top: 20px;
            border-top: 1px solid #ddd;
            text-align: center;
            color: #7f8c8d;
        }}
    </style>
</head>
<body>
    <div class="container">
        <h1>🛡️ Kubernetes Security Assessment Report</h1>

        <div class="timestamp">Generated: {timestamp}</div>

        <h2>📊 Executive Summary</h2>
        <div class="summary">
            <div class="metric critical">
                <div class="metric-label">Critical Issues</div>
                <div class="metric-value">{critical}</div>
            </div>
            <div class="metric high">
                <div class="metric-label">High Issues</div>
                <div class="metric-value">{high}</div>
            </div>
            <div class="metric medium">
                <div class="metric-label">Medium Issues</div>
                <div class="metric-value">{medium}</div>
            </div>
            <div class="metric low">
                <div class="metric-label">Low Issues</div>
                <div class="metric-value">{low}</div>
            </div>
            <div class="metric score">
                <div class="metric-label">Compliance Score</div>
                <div class="metric-value">{compliance_score}%</div>
            </div>
        </div>

        <h2>🎯 Compliance Score</h2>
        <div class="compliance-bar">
            <div class="compliance-fill" style="width: {compliance_score}%">
                {compliance_score}% NSA/CISA Compliant
            </div>
        </div>

        <h2>🔍 Cluster Information</h2>
        <div class="cluster-info">
            <strong>Kubernetes Version:</strong> {k8s_version}<br>
            <strong>Node Count:</strong> {node_count}<br>
            <strong>Platform:</strong> {platform}
        </div>

        <h2>🚨 Security Findings</h2>
        {findings_table}

        <h2>📋 NSA/CISA Compliance Checks</h2>
        {compliance_table}

        <h2>🔧 Remediation Summary</h2>
        <p>Total remediation items: {remediation_count}</p>

        <h2>📈 Findings by Category</h2>
        {category_table}

        <div class="footer">
            <p>Kubernetes Security Scanner v1.0.0</p>
            <p>For detailed remediation steps, see the accompanying remediation plan</p>
        </div>
    </div>
</body>
</html>
"""

        # Collect all findings
        all_findings = []
        for module_name, module_results in results.items():
            if isinstance(module_results, dict) and "findings" in module_results:
                all_findings.extend(module_results["findings"])

        # Generate findings table
        findings_rows = []
        for finding in all_findings[:50]:  # Limit to top 50 for HTML
            findings_rows.append(f"""
                <tr>
                    <td><span class="severity severity-{finding.get('severity', 'low')}">{finding.get('severity', 'N/A').upper()}</span></td>
                    <td>{finding.get('category', 'N/A')}</td>
                    <td>{finding.get('title', 'N/A')}</td>
                    <td>{finding.get('resource', 'N/A')}</td>
                </tr>
            """)

        findings_table = f"""
        <table>
            <tr>
                <th>Severity</th>
                <th>Category</th>
                <th>Finding</th>
                <th>Resource</th>
            </tr>
            {''.join(findings_rows)}
        </table>
        """

        # Generate compliance table
        compliance_checks = results.get("nsa_cisa_compliance", {}).get("checks", [])
        compliance_rows = []
        for check in compliance_checks[:20]:  # Top 20 checks
            status_emoji = "✅" if check["status"] == "pass" else "❌" if check["status"] == "fail" else "⚠️"
            compliance_rows.append(f"""
                <tr>
                    <td>{status_emoji}</td>
                    <td>{check.get('name', 'N/A')}</td>
                    <td>{check.get('category', 'N/A')}</td>
                    <td>{check.get('status', 'N/A').upper()}</td>
                </tr>
            """)

        compliance_table = f"""
        <table>
            <tr>
                <th>Status</th>
                <th>Check</th>
                <th>Category</th>
                <th>Result</th>
            </tr>
            {''.join(compliance_rows)}
        </table>
        """

        # Generate category summary
        category_counts = {}
        for finding in all_findings:
            cat = finding.get('category', 'Unknown')
            category_counts[cat] = category_counts.get(cat, 0) + 1

        category_rows = []
        for category, count in sorted(category_counts.items(), key=lambda x: x[1], reverse=True):
            category_rows.append(f"""
                <tr>
                    <td>{category}</td>
                    <td>{count}</td>
                </tr>
            """)

        category_table = f"""
        <table>
            <tr>
                <th>Category</th>
                <th>Finding Count</th>
            </tr>
            {''.join(category_rows)}
        </table>
        """

        # Fill template
        cluster_info = results.get("cluster_info", {})
        summary = results.get("summary", {})

        html_content = html_template.format(
            timestamp=self.report_time.strftime("%Y-%m-%d %H:%M:%S"),
            critical=summary.get("critical", 0),
            high=summary.get("high", 0),
            medium=summary.get("medium", 0),
            low=summary.get("low", 0),
            compliance_score=summary.get("compliance_score", 0),
            k8s_version=cluster_info.get("version", "Unknown"),
            node_count=cluster_info.get("node_count", 0),
            platform=cluster_info.get("platform", "Unknown"),
            findings_table=findings_table,
            compliance_table=compliance_table,
            category_table=category_table,
            remediation_count=len(results.get("remediations", []))
        )

        Path(output_file).write_text(html_content, encoding='utf-8')

    def _generate_json(self, results: Dict, output_file: str):
        """Generate JSON report"""
        report = {
            "generated_at": self.report_time.isoformat(),
            "scanner_version": "1.0.0",
            "results": results
        }

        with open(output_file, 'w') as f:
            json.dump(report, f, indent=2, default=str)

    def _generate_csv(self, results: Dict, output_file: str):
        """Generate CSV report of findings"""
        all_findings = []
        for module_name, module_results in results.items():
            if isinstance(module_results, dict) and "findings" in module_results:
                for finding in module_results["findings"]:
                    finding["module"] = module_name
                    all_findings.append(finding)

        if not all_findings:
            logger.warning("No findings to export to CSV")
            return

        with open(output_file, 'w', newline='') as f:
            fieldnames = ["severity", "category", "title", "description", "resource", "remediation", "module"]
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()

            for finding in all_findings:
                writer.writerow({
                    "severity": finding.get("severity", ""),
                    "category": finding.get("category", ""),
                    "title": finding.get("title", ""),
                    "description": finding.get("description", ""),
                    "resource": finding.get("resource", ""),
                    "remediation": finding.get("remediation", ""),
                    "module": finding.get("module", "")
                })

    def _generate_markdown(self, results: Dict, output_file: str):
        """Generate Markdown report"""
        md_content = f"""# Kubernetes Security Assessment Report

**Generated:** {self.report_time.strftime("%Y-%m-%d %H:%M:%S")}
**Scanner Version:** 1.0.0

## Executive Summary

"""
        summary = results.get("summary", {})
        md_content += f"""
| Metric | Count |
|--------|-------|
| Critical Issues | {summary.get('critical', 0)} |
| High Issues | {summary.get('high', 0)} |
| Medium Issues | {summary.get('medium', 0)} |
| Low Issues | {summary.get('low', 0)} |
| Total Issues | {summary.get('total_issues', 0)} |
| Compliance Score | {summary.get('compliance_score', 0)}% |

## Cluster Information

"""
        cluster_info = results.get("cluster_info", {})
        md_content += f"""
- **Kubernetes Version:** {cluster_info.get('version', 'Unknown')}
- **Platform:** {cluster_info.get('platform', 'Unknown')}
- **Node Count:** {cluster_info.get('node_count', 0)}

## Security Findings

"""

        # Group findings by severity
        all_findings = []
        for module_name, module_results in results.items():
            if isinstance(module_results, dict) and "findings" in module_results:
                all_findings.extend(module_results["findings"])

        for severity in ["critical", "high", "medium", "low"]:
            severity_findings = [f for f in all_findings if f.get("severity") == severity]
            if severity_findings:
                md_content += f"\n### {severity.upper()} Severity ({len(severity_findings)} findings)\n\n"
                for finding in severity_findings:
                    md_content += f"""
#### {finding.get('title', 'N/A')}

- **Category:** {finding.get('category', 'N/A')}
- **Resource:** {finding.get('resource', 'N/A')}
- **Description:** {finding.get('description', 'N/A')}
- **Remediation:** {finding.get('remediation', 'N/A')}

---
"""

        # NSA/CISA Compliance
        md_content += "\n## NSA/CISA Compliance\n\n"
        compliance = results.get("nsa_cisa_compliance", {})
        md_content += f"""
- **Total Checks:** {compliance.get('total_checks', 0)}
- **Passed:** {compliance.get('passed_checks', 0)}
- **Failed:** {compliance.get('failed_checks', 0)}
- **Warnings:** {compliance.get('warning_checks', 0)}
- **Compliance Score:** {compliance.get('compliance_score', 0)}%

"""

        Path(output_file).write_text(md_content, encoding='utf-8')
