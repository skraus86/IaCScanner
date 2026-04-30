"""
Main Terraform Security Scanner Module
"""

import os
import json
import re
from typing import List, Dict, Any, Optional
from pathlib import Path
from .models import Vulnerability
from .parser import TerraformParser
from .rules import SecurityRules
from .sarif_formatter import SarifFormatter


class TerraformSecurityScanner:
    """Main scanner class for Terraform security vulnerabilities"""
    
    def __init__(self):
        self.parser = TerraformParser()
        self.rules_engine = SecurityRules()
        self.vulnerabilities: List[Vulnerability] = []
    
    def scan_directory(self, directory_path: str) -> List[Vulnerability]:
        """Scan all Terraform files in a directory"""
        self.vulnerabilities = []
        
        # Find all .tf files
        tf_files = self._find_terraform_files(directory_path)
        
        for file_path in tf_files:
            self._scan_file(file_path)
        
        return self.vulnerabilities
    
    def scan_file(self, file_path: str) -> List[Vulnerability]:
        """Scan a single Terraform file"""
        self.vulnerabilities = []
        self._scan_file(file_path)
        return self.vulnerabilities
    
    def _find_terraform_files(self, directory_path: str) -> List[str]:
        """Find all Terraform files in directory recursively"""
        tf_files = []
        directory = Path(directory_path)
        
        for file_path in directory.rglob("*.tf"):
            if file_path.is_file():
                tf_files.append(str(file_path))
        
        return tf_files
    
    def _scan_file(self, file_path: str):
        """Scan a single file for vulnerabilities"""
        try:
            # Parse Terraform file
            terraform_data = self.parser.parse_file(file_path)
            
            # Apply security rules
            file_vulnerabilities = self.rules_engine.check_vulnerabilities(terraform_data, file_path)
            
            # Add to results
            self.vulnerabilities.extend(file_vulnerabilities)
            
        except Exception as e:
            print(f"Error scanning file {file_path}: {str(e)}")
    
    def generate_sarif_report(self, output_path: Optional[str] = None) -> str:
        """Generate SARIF report from scan results"""
        formatter = SarifFormatter()
        sarif_report = formatter.format_vulnerabilities(self.vulnerabilities)
        
        if output_path:
            with open(output_path, 'w') as f:
                json.dump(sarif_report, f, indent=2)
            print(f"SARIF report saved to: {output_path}")
        
        return json.dumps(sarif_report, indent=2)
