"""
Terraform Parser Module
Parses Terraform configuration files and extracts resources and properties
"""

import re
from typing import Dict, List, Any, Optional
from pathlib import Path
from dataclasses import dataclass


@dataclass
class TerraformResource:
    """Represents a Terraform resource"""
    resource_type: str
    resource_name: str
    properties: Dict[str, Any]
    line_number: int
    column_number: int


@dataclass
class TerraformData:
    """Represents parsed Terraform file data"""
    file_path: str
    resources: List[TerraformResource]
    variables: Dict[str, Any]
    providers: List[Dict[str, Any]]
    modules: List[Dict[str, Any]]


class TerraformParser:
    """Simple Terraform HCL parser"""
    
    def __init__(self):
        # Regex patterns for parsing Terraform
        self.resource_pattern = re.compile(
            r'resource\s+"([^"]+)"\s+"([^"]+)"\s*\{',
            re.MULTILINE
        )
        self.variable_pattern = re.compile(
            r'variable\s+"([^"]+)"\s*\{',
            re.MULTILINE
        )
        self.provider_pattern = re.compile(
            r'provider\s+"([^"]+)"\s*\{',
            re.MULTILINE
        )
        self.module_pattern = re.compile(
            r'module\s+"([^"]+)"\s*\{',
            re.MULTILINE
        )
    
    def parse_file(self, file_path: str) -> TerraformData:
        """Parse a Terraform file and extract resources and configurations"""
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                content = f.read()
        except Exception as e:
            raise Exception(f"Failed to read file {file_path}: {str(e)}")
        
        return self._parse_content(content, file_path)
    
    def _parse_content(self, content: str, file_path: str) -> TerraformData:
        """Parse Terraform content and extract components"""
        resources = self._extract_resources(content)
        variables = self._extract_variables(content)
        providers = self._extract_providers(content)
        modules = self._extract_modules(content)
        
        return TerraformData(
            file_path=file_path,
            resources=resources,
            variables=variables,
            providers=providers,
            modules=modules
        )
    
    def _extract_resources(self, content: str) -> List[TerraformResource]:
        """Extract resources from Terraform content"""
        resources = []
        lines = content.split('\n')
        
        for match in self.resource_pattern.finditer(content):
            resource_type = match.group(1)
            resource_name = match.group(2)
            
            # Find line number
            start_pos = match.start()
            line_number = content[:start_pos].count('\n') + 1
            column_number = start_pos - content.rfind('\n', 0, start_pos)
            
            # Extract resource block
            block_start = match.end()
            block_end = self._find_block_end(content, block_start)
            block_content = content[block_start:block_end]
            
            # Parse properties
            properties = self._parse_properties(block_content, lines[:line_number-1])
            
            resources.append(TerraformResource(
                resource_type=resource_type,
                resource_name=resource_name,
                properties=properties,
                line_number=line_number,
                column_number=column_number
            ))
        
        return resources
    
    def _extract_variables(self, content: str) -> Dict[str, Any]:
        """Extract variables from Terraform content"""
        variables = {}
        
        for match in self.variable_pattern.finditer(content):
            var_name = match.group(1)
            
            # Find variable block
            block_start = match.end()
            block_end = self._find_block_end(content, block_start)
            block_content = content[block_start:block_end]
            
            # Parse variable properties
            properties = self._parse_properties(block_content, [])
            variables[var_name] = properties
        
        return variables
    
    def _extract_providers(self, content: str) -> List[Dict[str, Any]]:
        """Extract providers from Terraform content"""
        providers = []
        
        for match in self.provider_pattern.finditer(content):
            provider_name = match.group(1)
            
            # Find provider block
            block_start = match.end()
            block_end = self._find_block_end(content, block_start)
            block_content = content[block_start:block_end]
            
            # Parse provider properties
            properties = self._parse_properties(block_content, [])
            providers.append({
                'name': provider_name,
                'properties': properties
            })
        
        return providers
    
    def _extract_modules(self, content: str) -> List[Dict[str, Any]]:
        """Extract modules from Terraform content"""
        modules = []
        
        for match in self.module_pattern.finditer(content):
            module_name = match.group(1)
            
            # Find module block
            block_start = match.end()
            block_end = self._find_block_end(content, block_start)
            block_content = content[block_start:block_end]
            
            # Parse module properties
            properties = self._parse_properties(block_content, [])
            modules.append({
                'name': module_name,
                'properties': properties
            })
        
        return modules
    
    def _find_block_end(self, content: str, start_pos: int) -> int:
        """Find the end position of a Terraform block"""
        brace_count = 1
        pos = start_pos
        
        while pos < len(content) and brace_count > 0:
            if content[pos] == '{':
                brace_count += 1
            elif content[pos] == '}':
                brace_count -= 1
            pos += 1
        
        return pos - 1
    
    def _parse_properties(self, block_content: str, preceding_lines: List[str]) -> Dict[str, Any]:
        """Parse properties from a Terraform block"""
        properties = {}
        
        # Simple regex-based property parsing
        # This is a simplified parser - a production version would use a proper HCL parser
        property_pattern = re.compile(r'(\w+)\s*=\s*(.+)')
        
        for line in block_content.split('\n'):
            line = line.strip()
            if line and not line.startswith('#') and not line.startswith('//'):
                match = property_pattern.match(line)
                if match:
                    key = match.group(1)
                    value = match.group(2).rstrip(',')
                    
                    # Clean up the value
                    value = self._clean_value(value)
                    properties[key] = value
        
        return properties
    
    def _clean_value(self, value: str) -> str:
        """Clean and normalize property values"""
        value = value.strip()
        
        # Remove quotes if present
        if (value.startswith('"') and value.endswith('"')) or \
           (value.startswith("'") and value.endswith("'")):
            value = value[1:-1]
        
        return value
