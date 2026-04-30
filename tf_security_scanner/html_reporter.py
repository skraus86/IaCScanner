"""
HTML Report Generator
Generates beautiful HTML reports for vulnerability findings
"""

import html
from datetime import datetime
from typing import List, Dict, Any
from .models import Vulnerability


class HtmlReporter:
    """Generates HTML reports for vulnerability findings"""
    
    def __init__(self):
        self.report_title = "Terraform Security Scan Report"
    
    def generate_report(self, vulnerabilities: List[Vulnerability], scan_path: str = "") -> str:
        """Generate a complete HTML report"""
        
        # Calculate statistics
        stats = self._calculate_stats(vulnerabilities)
        
        # Generate HTML
        html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{self.report_title}</title>
    {self._get_styles()}
</head>
<body>
    <div class="container">
        {self._generate_header(scan_path)}
        {self._generate_summary(stats)}
        {self._generate_severity_chart(stats)}
        {self._generate_vulnerabilities_section(vulnerabilities)}
        {self._generate_footer()}
    </div>
    {self._get_scripts()}
</body>
</html>"""
        
        return html_content
    
    def save_report(self, vulnerabilities: List[Vulnerability], file_path: str, scan_path: str = ""):
        """Save HTML report to file"""
        html_content = self.generate_report(vulnerabilities, scan_path)
        with open(file_path, 'w', encoding='utf-8') as f:
            f.write(html_content)
    
    def _calculate_stats(self, vulnerabilities: List[Vulnerability]) -> Dict[str, Any]:
        """Calculate statistics from vulnerabilities"""
        stats = {
            "total": len(vulnerabilities),
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "by_rule": {},
            "by_resource": {},
            "by_file": {}
        }
        
        for vuln in vulnerabilities:
            severity = vuln.severity.lower()
            if severity in stats:
                stats[severity] += 1
            
            # Count by rule
            if vuln.rule_id not in stats["by_rule"]:
                stats["by_rule"][vuln.rule_id] = {"count": 0, "title": vuln.title}
            stats["by_rule"][vuln.rule_id]["count"] += 1
            
            # Count by resource type
            if vuln.resource_type not in stats["by_resource"]:
                stats["by_resource"][vuln.resource_type] = 0
            stats["by_resource"][vuln.resource_type] += 1
            
            # Count by file
            if vuln.file_path not in stats["by_file"]:
                stats["by_file"][vuln.file_path] = 0
            stats["by_file"][vuln.file_path] += 1
        
        return stats
    
    def _get_styles(self) -> str:
        """Get CSS styles for the report"""
        return """
    <style>
        :root {
            --critical-color: #dc2626;
            --high-color: #ea580c;
            --medium-color: #ca8a04;
            --low-color: #2563eb;
            --success-color: #16a34a;
            --bg-color: #f8fafc;
            --card-bg: #ffffff;
            --text-color: #1e293b;
            --text-muted: #64748b;
            --border-color: #e2e8f0;
        }
        
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }
        
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif;
            background-color: var(--bg-color);
            color: var(--text-color);
            line-height: 1.6;
        }
        
        .container {
            max-width: 1200px;
            margin: 0 auto;
            padding: 2rem;
        }
        
        /* Header */
        .header {
            background: linear-gradient(135deg, #1e40af 0%, #7c3aed 100%);
            color: white;
            padding: 2rem;
            border-radius: 12px;
            margin-bottom: 2rem;
            box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.1);
        }
        
        .header h1 {
            font-size: 2rem;
            margin-bottom: 0.5rem;
        }
        
        .header .meta {
            opacity: 0.9;
            font-size: 0.9rem;
        }
        
        /* Summary Cards */
        .summary-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 1rem;
            margin-bottom: 2rem;
        }
        
        .summary-card {
            background: var(--card-bg);
            border-radius: 12px;
            padding: 1.5rem;
            box-shadow: 0 1px 3px rgba(0, 0, 0, 0.1);
            border-left: 4px solid;
        }
        
        .summary-card.total { border-left-color: #6366f1; }
        .summary-card.critical { border-left-color: var(--critical-color); }
        .summary-card.high { border-left-color: var(--high-color); }
        .summary-card.medium { border-left-color: var(--medium-color); }
        .summary-card.low { border-left-color: var(--low-color); }
        
        .summary-card .count {
            font-size: 2.5rem;
            font-weight: 700;
            line-height: 1;
        }
        
        .summary-card .label {
            color: var(--text-muted);
            font-size: 0.875rem;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            margin-top: 0.5rem;
        }
        
        /* Charts Section */
        .charts-section {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
            gap: 1.5rem;
            margin-bottom: 2rem;
        }
        
        .chart-card {
            background: var(--card-bg);
            border-radius: 12px;
            padding: 1.5rem;
            box-shadow: 0 1px 3px rgba(0, 0, 0, 0.1);
        }
        
        .chart-card h3 {
            margin-bottom: 1rem;
            font-size: 1rem;
            color: var(--text-muted);
        }
        
        .bar-chart {
            display: flex;
            flex-direction: column;
            gap: 0.75rem;
        }
        
        .bar-item {
            display: flex;
            align-items: center;
            gap: 0.75rem;
        }
        
        .bar-label {
            min-width: 100px;
            font-size: 0.875rem;
            color: var(--text-color);
        }
        
        .bar-container {
            flex: 1;
            height: 24px;
            background: var(--bg-color);
            border-radius: 4px;
            overflow: hidden;
        }
        
        .bar-fill {
            height: 100%;
            border-radius: 4px;
            transition: width 0.5s ease;
        }
        
        .bar-fill.critical { background: var(--critical-color); }
        .bar-fill.high { background: var(--high-color); }
        .bar-fill.medium { background: var(--medium-color); }
        .bar-fill.low { background: var(--low-color); }
        .bar-fill.default { background: #6366f1; }
        
        .bar-count {
            min-width: 40px;
            text-align: right;
            font-weight: 600;
            font-size: 0.875rem;
        }
        
        /* Vulnerabilities Section */
        .vulnerabilities-section {
            background: var(--card-bg);
            border-radius: 12px;
            box-shadow: 0 1px 3px rgba(0, 0, 0, 0.1);
            overflow: hidden;
        }
        
        .section-header {
            padding: 1.5rem;
            border-bottom: 1px solid var(--border-color);
            display: flex;
            justify-content: space-between;
            align-items: center;
        }
        
        .section-header h2 {
            font-size: 1.25rem;
        }
        
        .filter-buttons {
            display: flex;
            gap: 0.5rem;
        }
        
        .filter-btn {
            padding: 0.5rem 1rem;
            border: 1px solid var(--border-color);
            background: var(--card-bg);
            border-radius: 6px;
            cursor: pointer;
            font-size: 0.875rem;
            transition: all 0.2s;
        }
        
        .filter-btn:hover, .filter-btn.active {
            background: #6366f1;
            color: white;
            border-color: #6366f1;
        }
        
        /* Vulnerability Items */
        .vuln-list {
            padding: 1rem;
        }
        
        .vuln-item {
            border: 1px solid var(--border-color);
            border-radius: 8px;
            margin-bottom: 1rem;
            overflow: hidden;
            transition: box-shadow 0.2s;
        }
        
        .vuln-item:hover {
            box-shadow: 0 4px 12px rgba(0, 0, 0, 0.1);
        }
        
        .vuln-header {
            padding: 1rem;
            display: flex;
            align-items: flex-start;
            gap: 1rem;
            cursor: pointer;
            background: var(--bg-color);
        }
        
        .severity-badge {
            padding: 0.25rem 0.75rem;
            border-radius: 9999px;
            font-size: 0.75rem;
            font-weight: 600;
            text-transform: uppercase;
            white-space: nowrap;
        }
        
        .severity-badge.critical { background: #fef2f2; color: var(--critical-color); }
        .severity-badge.high { background: #fff7ed; color: var(--high-color); }
        .severity-badge.medium { background: #fefce8; color: var(--medium-color); }
        .severity-badge.low { background: #eff6ff; color: var(--low-color); }
        
        .vuln-title {
            flex: 1;
        }
        
        .vuln-title h4 {
            font-size: 1rem;
            margin-bottom: 0.25rem;
        }
        
        .vuln-title .rule-id {
            color: var(--text-muted);
            font-size: 0.875rem;
        }
        
        .vuln-location {
            text-align: right;
            font-size: 0.875rem;
            color: var(--text-muted);
        }
        
        .vuln-body {
            padding: 1rem;
            display: none;
            border-top: 1px solid var(--border-color);
        }
        
        .vuln-item.expanded .vuln-body {
            display: block;
        }
        
        .vuln-detail {
            margin-bottom: 1rem;
        }
        
        .vuln-detail:last-child {
            margin-bottom: 0;
        }
        
        .vuln-detail-label {
            font-size: 0.75rem;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            color: var(--text-muted);
            margin-bottom: 0.25rem;
        }
        
        .vuln-detail-value {
            font-size: 0.9rem;
        }
        
        .recommendation-box {
            background: #f0fdf4;
            border: 1px solid #bbf7d0;
            border-radius: 8px;
            padding: 1rem;
            margin-top: 1rem;
        }
        
        .recommendation-box h5 {
            color: var(--success-color);
            margin-bottom: 0.5rem;
            display: flex;
            align-items: center;
            gap: 0.5rem;
        }
        
        .code-block {
            background: #1e293b;
            color: #e2e8f0;
            padding: 1rem;
            border-radius: 8px;
            font-family: 'Monaco', 'Menlo', 'Ubuntu Mono', monospace;
            font-size: 0.875rem;
            overflow-x: auto;
            margin-top: 0.75rem;
            white-space: pre-wrap;
        }
        
        /* Footer */
        .footer {
            text-align: center;
            padding: 2rem;
            color: var(--text-muted);
            font-size: 0.875rem;
        }
        
        /* No vulnerabilities */
        .no-vulns {
            text-align: center;
            padding: 4rem 2rem;
            color: var(--success-color);
        }
        
        .no-vulns .icon {
            font-size: 4rem;
            margin-bottom: 1rem;
        }
        
        .no-vulns h3 {
            font-size: 1.5rem;
            margin-bottom: 0.5rem;
        }
        
        /* Expand/Collapse Icon */
        .expand-icon {
            transition: transform 0.2s;
        }
        
        .vuln-item.expanded .expand-icon {
            transform: rotate(180deg);
        }
        
        @media (max-width: 768px) {
            .container {
                padding: 1rem;
            }
            
            .summary-grid {
                grid-template-columns: repeat(2, 1fr);
            }
            
            .vuln-header {
                flex-wrap: wrap;
            }
            
            .vuln-location {
                width: 100%;
                text-align: left;
                margin-top: 0.5rem;
            }
        }
    </style>"""
    
    def _generate_header(self, scan_path: str) -> str:
        """Generate report header"""
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        path_info = f"<br>Scanned: <code>{html.escape(scan_path)}</code>" if scan_path else ""
        
        return f"""
        <div class="header">
            <h1>🔒 {self.report_title}</h1>
            <div class="meta">
                Generated: {timestamp}{path_info}
            </div>
        </div>"""
    
    def _generate_summary(self, stats: Dict[str, Any]) -> str:
        """Generate summary cards"""
        return f"""
        <div class="summary-grid">
            <div class="summary-card total">
                <div class="count">{stats['total']}</div>
                <div class="label">Total Issues</div>
            </div>
            <div class="summary-card critical">
                <div class="count">{stats['critical']}</div>
                <div class="label">Critical</div>
            </div>
            <div class="summary-card high">
                <div class="count">{stats['high']}</div>
                <div class="label">High</div>
            </div>
            <div class="summary-card medium">
                <div class="count">{stats['medium']}</div>
                <div class="label">Medium</div>
            </div>
            <div class="summary-card low">
                <div class="count">{stats['low']}</div>
                <div class="label">Low</div>
            </div>
        </div>"""
    
    def _generate_severity_chart(self, stats: Dict[str, Any]) -> str:
        """Generate charts section"""
        total = max(stats['total'], 1)
        
        # By Rule chart
        rule_bars = ""
        for rule_id, data in sorted(stats['by_rule'].items(), key=lambda x: x[1]['count'], reverse=True)[:8]:
            pct = (data['count'] / total) * 100
            rule_bars += f"""
                <div class="bar-item">
                    <span class="bar-label" title="{html.escape(data['title'])}">{rule_id}</span>
                    <div class="bar-container">
                        <div class="bar-fill default" style="width: {pct}%"></div>
                    </div>
                    <span class="bar-count">{data['count']}</span>
                </div>"""
        
        # By Resource chart
        resource_bars = ""
        for resource, count in sorted(stats['by_resource'].items(), key=lambda x: x[1], reverse=True)[:8]:
            pct = (count / total) * 100
            short_name = resource.split('_')[-1] if '_' in resource else resource
            resource_bars += f"""
                <div class="bar-item">
                    <span class="bar-label" title="{html.escape(resource)}">{html.escape(short_name[:15])}</span>
                    <div class="bar-container">
                        <div class="bar-fill default" style="width: {pct}%"></div>
                    </div>
                    <span class="bar-count">{count}</span>
                </div>"""
        
        return f"""
        <div class="charts-section">
            <div class="chart-card">
                <h3>📊 Issues by Rule</h3>
                <div class="bar-chart">
                    {rule_bars if rule_bars else '<p style="color: var(--text-muted);">No data</p>'}
                </div>
            </div>
            <div class="chart-card">
                <h3>📦 Issues by Resource Type</h3>
                <div class="bar-chart">
                    {resource_bars if resource_bars else '<p style="color: var(--text-muted);">No data</p>'}
                </div>
            </div>
        </div>"""
    
    def _generate_vulnerabilities_section(self, vulnerabilities: List[Vulnerability]) -> str:
        """Generate vulnerabilities list section"""
        if not vulnerabilities:
            return """
            <div class="vulnerabilities-section">
                <div class="no-vulns">
                    <div class="icon">✅</div>
                    <h3>No Vulnerabilities Found</h3>
                    <p>Great job! Your Terraform code passed all security checks.</p>
                </div>
            </div>"""
        
        vuln_items = ""
        for i, vuln in enumerate(vulnerabilities):
            vuln_items += self._generate_vulnerability_item(vuln, i)
        
        return f"""
        <div class="vulnerabilities-section">
            <div class="section-header">
                <h2>🔍 Vulnerability Details</h2>
                <div class="filter-buttons">
                    <button class="filter-btn active" onclick="filterVulns('all')">All</button>
                    <button class="filter-btn" onclick="filterVulns('critical')">Critical</button>
                    <button class="filter-btn" onclick="filterVulns('high')">High</button>
                    <button class="filter-btn" onclick="filterVulns('medium')">Medium</button>
                    <button class="filter-btn" onclick="filterVulns('low')">Low</button>
                </div>
            </div>
            <div class="vuln-list">
                {vuln_items}
            </div>
        </div>"""
    
    def _generate_vulnerability_item(self, vuln: Vulnerability, index: int) -> str:
        """Generate a single vulnerability item"""
        severity_lower = vuln.severity.lower()
        
        # Escape HTML in values
        title = html.escape(vuln.title)
        description = html.escape(vuln.description)
        resource_type = html.escape(vuln.resource_type)
        resource_name = html.escape(vuln.resource_name)
        file_path = html.escape(vuln.file_path)
        property_path = html.escape(vuln.property_path) if vuln.property_path else "N/A"
        recommendation = html.escape(vuln.recommendation) if vuln.recommendation else ""
        fix_example = html.escape(vuln.fix_example) if vuln.fix_example else ""
        
        recommendation_html = ""
        if recommendation or fix_example:
            recommendation_html = f"""
                <div class="recommendation-box">
                    <h5>💡 Recommendation</h5>
                    <p>{recommendation}</p>
                    {f'<div class="code-block">{fix_example}</div>' if fix_example else ''}
                </div>"""
        
        return f"""
            <div class="vuln-item" data-severity="{severity_lower}" onclick="toggleVuln(this)">
                <div class="vuln-header">
                    <span class="severity-badge {severity_lower}">{vuln.severity}</span>
                    <div class="vuln-title">
                        <h4>{title}</h4>
                        <span class="rule-id">{vuln.rule_id}</span>
                    </div>
                    <div class="vuln-location">
                        📄 {file_path}:{vuln.line_number}
                        <span class="expand-icon">▼</span>
                    </div>
                </div>
                <div class="vuln-body">
                    <div class="vuln-detail">
                        <div class="vuln-detail-label">Description</div>
                        <div class="vuln-detail-value">{description}</div>
                    </div>
                    <div class="vuln-detail">
                        <div class="vuln-detail-label">Resource</div>
                        <div class="vuln-detail-value"><code>{resource_type}.{resource_name}</code></div>
                    </div>
                    <div class="vuln-detail">
                        <div class="vuln-detail-label">Property</div>
                        <div class="vuln-detail-value"><code>{property_path}</code></div>
                    </div>
                    {recommendation_html}
                </div>
            </div>"""
    
    def _generate_footer(self) -> str:
        """Generate report footer"""
        return """
        <div class="footer">
            <p>Generated by Terraform Security Scanner v1.0.0</p>
            <p>For more information, visit the project documentation.</p>
        </div>"""
    
    def _get_scripts(self) -> str:
        """Get JavaScript for interactivity"""
        return """
    <script>
        function toggleVuln(element) {
            element.classList.toggle('expanded');
        }
        
        function filterVulns(severity) {
            // Update active button
            document.querySelectorAll('.filter-btn').forEach(btn => {
                btn.classList.remove('active');
            });
            event.target.classList.add('active');
            
            // Filter items
            document.querySelectorAll('.vuln-item').forEach(item => {
                if (severity === 'all' || item.dataset.severity === severity) {
                    item.style.display = 'block';
                } else {
                    item.style.display = 'none';
                }
            });
        }
        
        // Expand all on double-click header
        document.querySelector('.section-header')?.addEventListener('dblclick', () => {
            const items = document.querySelectorAll('.vuln-item');
            const allExpanded = Array.from(items).every(i => i.classList.contains('expanded'));
            items.forEach(item => {
                if (allExpanded) {
                    item.classList.remove('expanded');
                } else {
                    item.classList.add('expanded');
                }
            });
        });
    </script>"""
