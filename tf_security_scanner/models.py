"""
Data models for the Terraform Security Scanner
"""

from dataclasses import dataclass


@dataclass
class Vulnerability:
    """Represents a security vulnerability found in Terraform code"""
    rule_id: str
    title: str
    description: str
    severity: str
    file_path: str
    line_number: int
    column_number: int
    resource_type: str
    resource_name: str
    property_path: str = ""
    recommendation: str = ""
    fix_example: str = ""
