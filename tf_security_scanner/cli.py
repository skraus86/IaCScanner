"""
Command Line Interface for Terraform Security Scanner
"""

import argparse
import sys
import os
from pathlib import Path
from typing import Optional

from .scanner import TerraformSecurityScanner
from .rules import SecurityRules
from .sarif_formatter import SarifFormatter
from .html_reporter import HtmlReporter


def create_parser() -> argparse.ArgumentParser:
    """Create command line argument parser"""
    parser = argparse.ArgumentParser(
        description="Terraform Security Vulnerability Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Scan a directory
  tf-security-scanner scan /path/to/terraform/code
  
  # Scan a single file
  tf-security-scanner scan /path/to/main.tf
  
  # Scan and save SARIF report
  tf-security-scanner scan /path/to/terraform/code --output report.sarif
  
  # Generate HTML report
  tf-security-scanner scan /path/to/terraform/code --html report.html
  
  # List available rules
  tf-security-scanner list-rules
  
  # Show summary statistics
  tf-security-scanner scan /path/to/terraform/code --summary
        """
    )
    
    subparsers = parser.add_subparsers(dest='command', help='Available commands')
    
    # Scan command
    scan_parser = subparsers.add_parser('scan', help='Scan Terraform files for vulnerabilities')
    scan_parser.add_argument('path', help='Path to Terraform file or directory')
    scan_parser.add_argument('-o', '--output', help='Output SARIF file path')
    scan_parser.add_argument('--html', help='Generate HTML report to specified file path')
    scan_parser.add_argument('-s', '--summary', action='store_true', help='Show summary statistics')
    scan_parser.add_argument('--severity', choices=['critical', 'high', 'medium', 'low'], 
                           help='Filter by minimum severity level')
    scan_parser.add_argument('--rule', help='Filter by specific rule ID')
    scan_parser.add_argument('--no-sarif', action='store_true', help='Suppress SARIF output to stdout')
    
    # List rules command
    rules_parser = subparsers.add_parser('list-rules', help='List available security rules')
    rules_parser.add_argument('--severity', choices=['critical', 'high', 'medium', 'low'],
                            help='Filter rules by severity')
    
    # Version command
    version_parser = subparsers.add_parser('version', help='Show version information')
    
    return parser


def scan_command(args) -> int:
    """Execute scan command"""
    path = Path(args.path)
    
    if not path.exists():
        print(f"Error: Path '{path}' does not exist")
        return 1
    
    # Initialize scanner
    scanner = TerraformSecurityScanner()
    
    print(f"Scanning: {path}")
    
    # Scan based on path type
    if path.is_file():
        if not path.suffix == '.tf':
            print("Error: File must have .tf extension")
            return 1
        vulnerabilities = scanner.scan_file(str(path))
    else:
        vulnerabilities = scanner.scan_directory(str(path))
    
    # Apply filters
    if args.severity:
        vulnerabilities = filter_by_severity(vulnerabilities, args.severity)
    
    if args.rule:
        vulnerabilities = filter_by_rule(vulnerabilities, args.rule)
    
    # Display results
    if not vulnerabilities:
        print("✅ No vulnerabilities found")
        return 0
    
    print(f"🔍 Found {len(vulnerabilities)} vulnerabilities")
    
    # Show summary if requested
    if args.summary:
        show_summary(vulnerabilities)
    
    # Show vulnerabilities
    show_vulnerabilities(vulnerabilities)
    
    # Generate HTML report if requested
    if args.html:
        html_reporter = HtmlReporter()
        html_reporter.save_report(vulnerabilities, args.html, str(path))
        print(f"📊 HTML report saved to: {args.html}")
    
    # Generate SARIF output
    if args.output:
        sarif_json = scanner.generate_sarif_report(args.output)
        print(f"📄 SARIF report saved to: {args.output}")
    elif not args.no_sarif and not args.html:
        # Generate SARIF to stdout if no output file specified and no HTML report
        sarif_json = scanner.generate_sarif_report()
        print("\n📄 SARIF Output:")
        print("-" * 50)
        print(sarif_json)
    
    return 0


def list_rules_command(args) -> int:
    """Execute list-rules command"""
    rules_engine = SecurityRules()
    rules = rules_engine.list_rules()
    
    # Apply severity filter if specified
    if args.severity:
        rules = [rule for rule in rules if rule['severity'].lower() == args.severity.lower()]
    
    if not rules:
        print("No rules found")
        return 0
    
    print("Available Security Rules:")
    print("=" * 80)
    
    for rule in rules:
        print(f"ID:     {rule['id']}")
        print(f"Title:  {rule['title']}")
        print(f"Desc:   {rule['description']}")
        print(f"Sev:    {rule['severity']}")
        print("-" * 80)
    
    return 0


def version_command(args) -> int:
    """Execute version command"""
    from . import __version__, __author__
    print(f"Terraform Security Scanner v{__version__}")
    print(f"Author: {__author__}")
    return 0


def filter_by_severity(vulnerabilities, min_severity: str):
    """Filter vulnerabilities by minimum severity"""
    severity_order = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3}
    min_level = severity_order.get(min_severity.lower(), 3)
    
    return [
        vuln for vuln in vulnerabilities
        if severity_order.get(vuln.severity.lower(), 3) <= min_level
    ]


def filter_by_rule(vulnerabilities, rule_id: str):
    """Filter vulnerabilities by rule ID"""
    return [vuln for vuln in vulnerabilities if vuln.rule_id == rule_id]


def show_vulnerabilities(vulnerabilities):
    """Display vulnerabilities in a readable format"""
    print("\nVulnerabilities:")
    print("=" * 100)
    
    for i, vuln in enumerate(vulnerabilities, 1):
        severity_icon = get_severity_icon(vuln.severity)
        print(f"{i}. {severity_icon} [{vuln.rule_id}] {vuln.title}")
        print(f"   File: {vuln.file_path}:{vuln.line_number}")
        print(f"   Resource: {vuln.resource_type}.{vuln.resource_name}")
        if vuln.property_path:
            print(f"   Property: {vuln.property_path}")
        print(f"   Severity: {vuln.severity}")
        print(f"   Description: {vuln.description}")
        
        # Show recommendation if available
        if vuln.recommendation:
            print(f"   💡 Recommendation: {vuln.recommendation}")
        
        # Show fix example if available
        if vuln.fix_example:
            print(f"   🔧 Fix Example:")
            for line in vuln.fix_example.split('\n'):
                print(f"      {line}")
        
        print()


def show_summary(vulnerabilities):
    """Show summary statistics"""
    formatter = SarifFormatter()
    stats = formatter.get_summary_stats(vulnerabilities)
    
    print("\nSummary Statistics:")
    print("=" * 50)
    print(f"Total vulnerabilities: {stats['total']}")
    
    print("\nBy Severity:")
    for severity, count in stats['by_severity'].items():
        if count > 0:
            icon = get_severity_icon(severity)
            print(f"  {icon} {severity.capitalize()}: {count}")
    
    print("\nBy Resource Type:")
    for resource_type, count in stats['by_resource_type'].items():
        print(f"  {resource_type}: {count}")
    
    print("\nBy Rule:")
    for rule_id, count in stats['by_rule'].items():
        print(f"  {rule_id}: {count}")
    print()


def get_severity_icon(severity: str) -> str:
    """Get icon for severity level"""
    icons = {
        'critical': '🚨',
        'high': '⚠️',
        'medium': '⚡',
        'low': 'ℹ️'
    }
    return icons.get(severity.lower(), '❓')


def main():
    """Main CLI entry point"""
    parser = create_parser()
    args = parser.parse_args()
    
    if not args.command:
        parser.print_help()
        return 1
    
    # Execute command
    if args.command == 'scan':
        return scan_command(args)
    elif args.command == 'list-rules':
        return list_rules_command(args)
    elif args.command == 'version':
        return version_command(args)
    else:
        parser.print_help()
        return 1


if __name__ == '__main__':
    sys.exit(main())
