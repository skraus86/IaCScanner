"""
SARIF Output Formatter
Converts vulnerability findings to SARIF format
"""

import json
import uuid
from datetime import datetime
from typing import List, Dict, Any
from .models import Vulnerability


class SarifFormatter:
    """Formats vulnerability findings as SARIF output"""
    
    def __init__(self):
        self.tool_info = {
            "name": "Terraform Security Scanner",
            "version": "1.0.0",
            "informationUri": "https://github.com/your-org/tf-security-scanner",
            "rules": []
        }
    
    def format_vulnerabilities(self, vulnerabilities: List[Vulnerability]) -> Dict[str, Any]:
        """Convert vulnerabilities to SARIF format"""
        
        # Group vulnerabilities by rule
        rules_dict = {}
        for vuln in vulnerabilities:
            if vuln.rule_id not in rules_dict:
                help_text = f"{vuln.title}\n\n{vuln.description}\n\nSeverity: {vuln.severity}"
                if vuln.recommendation:
                    help_text += f"\n\nRecommendation: {vuln.recommendation}"
                if vuln.fix_example:
                    help_text += f"\n\nFix Example:\n{vuln.fix_example}"
                
                rules_dict[vuln.rule_id] = {
                    "id": vuln.rule_id,
                    "name": vuln.rule_id,
                    "shortDescription": {
                        "text": vuln.title
                    },
                    "fullDescription": {
                        "text": vuln.description
                    },
                    "defaultConfiguration": {
                        "level": self._severity_to_level(vuln.severity)
                    },
                    "help": {
                        "text": help_text,
                        "markdown": self._format_help_markdown(vuln)
                    }
                }
        
        # Update tool rules
        self.tool_info["rules"] = list(rules_dict.values())
        
        # Create results
        results = []
        for vuln in vulnerabilities:
            result = self._create_result(vuln)
            results.append(result)
        
        # Create SARIF report
        sarif_report = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": self.tool_info
                    },
                    "results": results,
                    "invocations": [
                        {
                            "executionSuccessful": True,
                            "startTimeUtc": datetime.utcnow().isoformat() + "Z"
                        }
                    ]
                }
            ]
        }
        
        return sarif_report
    
    def _create_result(self, vulnerability: Vulnerability) -> Dict[str, Any]:
        """Create a SARIF result from a vulnerability"""
        
        result = {
            "ruleId": vulnerability.rule_id,
            "level": self._severity_to_level(vulnerability.severity),
            "message": {
                "text": vulnerability.title
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": vulnerability.file_path
                        },
                        "region": {
                            "startLine": vulnerability.line_number,
                            "startColumn": vulnerability.column_number,
                            "endLine": vulnerability.line_number,
                            "endColumn": vulnerability.column_number + 10
                        }
                    }
                }
            ]
        }
        
        # Add additional information including recommendations
        result["properties"] = {
            "resource_type": vulnerability.resource_type,
            "resource_name": vulnerability.resource_name,
            "property_path": vulnerability.property_path,
            "recommendation": vulnerability.recommendation,
            "fix_example": vulnerability.fix_example
        }
        
        # Add fix suggestions if available
        if vulnerability.fix_example:
            result["fixes"] = [
                {
                    "description": {
                        "text": vulnerability.recommendation
                    },
                    "artifactChanges": []
                }
            ]
        
        # Add help links if available
        help_uri = self._get_help_uri(vulnerability.rule_id)
        if help_uri:
            result["helpUri"] = help_uri
        
        return result
    
    def _severity_to_level(self, severity: str) -> str:
        """Convert severity string to SARIF level"""
        severity_lower = severity.lower()
        
        if severity_lower in ["critical", "high"]:
            return "error"
        elif severity_lower == "medium":
            return "warning"
        else:
            return "note"
    
    def _get_help_uri(self, rule_id: str) -> str:
        """Get help URI for a rule"""
        help_uris = {
            "AWS001": "https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/security-groups.html",
            "AWS002": "https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucket-encryption.html",
            "AWS003": "https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html",
            "AWS004": "https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html",
            "AZU001": "https://docs.microsoft.com/en-us/azure/virtual-machines/managed-disks-overview",
            "GCP001": "https://cloud.google.com/vpc/docs/firewalls",
            "OCI001": "https://docs.oracle.com/en-us/iaas/Content/Network/Concepts/securitylists.htm",
            "OCI002": "https://docs.oracle.com/en-us/iaas/Content/Network/Concepts/networksecuritygroups.htm",
            "OCI003": "https://docs.oracle.com/en-us/iaas/Content/Block/Concepts/overview.htm",
            "OCI004": "https://docs.oracle.com/en-us/iaas/Content/Block/Concepts/bootvolumes.htm",
            "OCI005": "https://docs.oracle.com/en-us/iaas/Content/Object/Concepts/objectstorageoverview.htm",
            "OCI006": "https://docs.oracle.com/en-us/iaas/Content/Object/Tasks/encryption.htm",
            "OCI007": "https://docs.oracle.com/en-us/iaas/Content/Database/Concepts/adboverview.htm",
            "OCI008": "https://docs.oracle.com/en-us/iaas/Content/File/Concepts/filestorageoverview.htm"
        }
        
        return help_uris.get(rule_id)
    
    def _format_help_markdown(self, vulnerability: Vulnerability) -> str:
        """Format help text as markdown for better display"""
        md = f"# {vulnerability.title}\n\n"
        md += f"**Severity:** {vulnerability.severity}\n\n"
        md += f"## Description\n{vulnerability.description}\n\n"
        
        if vulnerability.recommendation:
            md += f"## Recommendation\n{vulnerability.recommendation}\n\n"
        
        if vulnerability.fix_example:
            md += f"## Fix Example\n```hcl\n{vulnerability.fix_example}\n```\n"
        
        return md
    
    def save_sarif_file(self, sarif_report: Dict[str, Any], file_path: str):
        """Save SARIF report to file"""
        with open(file_path, 'w', encoding='utf-8') as f:
            json.dump(sarif_report, f, indent=2, ensure_ascii=False)
    
    def get_summary_stats(self, vulnerabilities: List[Vulnerability]) -> Dict[str, Any]:
        """Get summary statistics for vulnerabilities"""
        stats = {
            "total": len(vulnerabilities),
            "by_severity": {
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0
            },
            "by_rule": {},
            "by_resource_type": {}
        }
        
        for vuln in vulnerabilities:
            # Count by severity
            severity_lower = vuln.severity.lower()
            if severity_lower in stats["by_severity"]:
                stats["by_severity"][severity_lower] += 1
            
            # Count by rule
            if vuln.rule_id not in stats["by_rule"]:
                stats["by_rule"][vuln.rule_id] = 0
            stats["by_rule"][vuln.rule_id] += 1
            
            # Count by resource type
            if vuln.resource_type not in stats["by_resource_type"]:
                stats["by_resource_type"][vuln.resource_type] = 0
            stats["by_resource_type"][vuln.resource_type] += 1
        
        return stats
