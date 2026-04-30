"""
Security Rules Engine
Defines security vulnerability detection rules for Terraform
"""

import re
from typing import List, Dict, Any
from .parser import TerraformData, TerraformResource
from .models import Vulnerability


# Fix recommendations for each rule
FIX_RECOMMENDATIONS = {
    "AWS001": {
        "recommendation": "Restrict security group ingress rules to specific IP ranges or security groups instead of 0.0.0.0/0.",
        "fix_example": '''ingress {
  from_port   = 22
  to_port     = 22
  protocol    = "tcp"
  cidr_blocks = ["10.0.0.0/8"]  # Restrict to internal network
}'''
    },
    "AWS002": {
        "recommendation": "Enable encryption for storage resources using AWS KMS or default encryption.",
        "fix_example": '''# For S3 bucket - add separate encryption resource:
resource "aws_s3_bucket_server_side_encryption_configuration" "example" {
  bucket = aws_s3_bucket.example.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# For EBS volume:
encrypted = true

# For RDS instance:
storage_encrypted = true'''
    },
    "AWS003": {
        "recommendation": "Block public access to S3 buckets using aws_s3_bucket_public_access_block resource.",
        "fix_example": '''resource "aws_s3_bucket_public_access_block" "example" {
  bucket = aws_s3_bucket.example.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}'''
    },
    "AWS004": {
        "recommendation": "Follow least privilege principle. Replace wildcard (*) permissions with specific actions and resources.",
        "fix_example": '''policy = jsonencode({
  Version = "2012-10-17"
  Statement = [{
    Action   = ["s3:GetObject", "s3:PutObject"]
    Effect   = "Allow"
    Resource = "arn:aws:s3:::my-bucket/*"
  }]
})'''
    },
    "AZU001": {
        "recommendation": "Use managed disks instead of unmanaged disks for better security, reliability, and simplified management.",
        "fix_example": '''storage_os_disk {
  name              = "example-os-disk"
  caching           = "ReadWrite"
  create_option     = "FromImage"
  managed_disk_type = "Premium_LRS"  # Use managed disk
}'''
    },
    "GCP001": {
        "recommendation": "Restrict firewall source_ranges to specific IP ranges instead of 0.0.0.0/0.",
        "fix_example": '''source_ranges = ["10.0.0.0/8", "192.168.0.0/16"]  # Restrict to internal networks'''
    },
    "OCI001": {
        "recommendation": "Restrict security list ingress rules to specific CIDR blocks instead of 0.0.0.0/0.",
        "fix_example": '''ingress_security_rules {
  protocol = "6"
  source   = "10.0.0.0/8"  # Restrict to internal network
  tcp_options {
    min = 22
    max = 22
  }
}'''
    },
    "OCI002": {
        "recommendation": "Restrict network security group rules to specific CIDR blocks instead of 0.0.0.0/0.",
        "fix_example": '''source      = "10.0.0.0/8"  # Restrict to internal network
source_type = "CIDR_BLOCK"'''
    },
    "OCI003": {
        "recommendation": "Enable customer-managed encryption by specifying a KMS key ID for block volumes.",
        "fix_example": '''kms_key_id = var.kms_key_id  # Use customer-managed encryption key'''
    },
    "OCI004": {
        "recommendation": "Enable customer-managed encryption by specifying a KMS key ID for boot volumes.",
        "fix_example": '''kms_key_id = var.kms_key_id  # Use customer-managed encryption key'''
    },
    "OCI005": {
        "recommendation": "Set access_type to 'NoPublicAccess' to prevent public access to the bucket.",
        "fix_example": '''access_type = "NoPublicAccess"  # Disable public access'''
    },
    "OCI006": {
        "recommendation": "Enable customer-managed encryption by specifying a KMS key ID for Object Storage buckets.",
        "fix_example": '''kms_key_id = var.kms_key_id  # Use customer-managed encryption key'''
    },
    "OCI007": {
        "recommendation": "Enable customer-managed encryption by specifying a KMS key ID for Autonomous Database.",
        "fix_example": '''kms_key_id = var.kms_key_id  # Use customer-managed encryption key'''
    },
    "OCI008": {
        "recommendation": "Restrict File Storage export access to specific CIDR blocks instead of 0.0.0.0/0.",
        "fix_example": '''export_options {
  source                         = "10.0.0.0/8"  # Restrict to internal network
  access                         = "READ_WRITE"
  identity_squash                = "ROOT"
  require_privileged_source_port = true
}'''
    }
}


class SecurityRule:
    """Base class for security rules"""
    
    def __init__(self, rule_id: str, title: str, description: str, severity: str):
        self.rule_id = rule_id
        self.title = title
        self.description = description
        self.severity = severity
        self.recommendation = FIX_RECOMMENDATIONS.get(rule_id, {}).get("recommendation", "")
        self.fix_example = FIX_RECOMMENDATIONS.get(rule_id, {}).get("fix_example", "")
    
    def check(self, terraform_data: TerraformData, file_path: str) -> List[Vulnerability]:
        """Check for vulnerabilities in Terraform data"""
        raise NotImplementedError


class AWSOpenSecurityGroupRule(SecurityRule):
    """Rule to detect open security groups in AWS"""
    
    def __init__(self):
        super().__init__(
            rule_id="AWS001",
            title="Open Security Group",
            description="Security group allows unrestricted access (0.0.0.0/0)",
            severity="High"
        )
    
    def check(self, terraform_data: TerraformData, file_path: str) -> List[Vulnerability]:
        vulnerabilities = []
        
        for resource in terraform_data.resources:
            if resource.resource_type == "aws_security_group":
                # Check ingress rules
                ingress = resource.properties.get('ingress', [])
                if isinstance(ingress, str):
                    ingress = [ingress]
                
                for i, rule in enumerate(ingress):
                    if '0.0.0.0/0' in str(rule) or '::/0' in str(rule):
                        vulnerabilities.append(Vulnerability(
                            rule_id=self.rule_id,
                            title=self.title,
                            description=self.description,
                            severity=self.severity,
                            file_path=file_path,
                            line_number=resource.line_number,
                            column_number=resource.column_number,
                            resource_type=resource.resource_type,
                            resource_name=resource.resource_name,
                            property_path=f"ingress[{i}]",
                            recommendation=self.recommendation,
                            fix_example=self.fix_example
                        ))
        
        return vulnerabilities


class AWSUnencryptedStorageRule(SecurityRule):
    """Rule to detect unencrypted storage resources"""
    
    def __init__(self):
        super().__init__(
            rule_id="AWS002",
            title="Unencrypted Storage",
            description="Storage resource is not encrypted",
            severity="Medium"
        )
    
    def check(self, terraform_data: TerraformData, file_path: str) -> List[Vulnerability]:
        vulnerabilities = []
        
        for resource in terraform_data.resources:
            # Check S3 buckets
            if resource.resource_type == "aws_s3_bucket":
                if 'server_side_encryption_configuration' not in resource.properties:
                    vulnerabilities.append(Vulnerability(
                        rule_id=self.rule_id,
                        title=self.title,
                        description=self.description,
                        severity=self.severity,
                        file_path=file_path,
                        line_number=resource.line_number,
                        column_number=resource.column_number,
                        resource_type=resource.resource_type,
                        resource_name=resource.resource_name,
                        property_path="server_side_encryption_configuration",
                        recommendation=self.recommendation,
                        fix_example=self.fix_example
                    ))
            
            # Check EBS volumes
            elif resource.resource_type == "aws_ebs_volume":
                if resource.properties.get('encrypted', 'false').lower() != 'true':
                    vulnerabilities.append(Vulnerability(
                        rule_id=self.rule_id,
                        title=self.title,
                        description=self.description,
                        severity=self.severity,
                        file_path=file_path,
                        line_number=resource.line_number,
                        column_number=resource.column_number,
                        resource_type=resource.resource_type,
                        resource_name=resource.resource_name,
                        property_path="encrypted",
                        recommendation=self.recommendation,
                        fix_example=self.fix_example
                    ))
            
            # Check RDS instances
            elif resource.resource_type == "aws_db_instance":
                if resource.properties.get('storage_encrypted', 'false').lower() != 'true':
                    vulnerabilities.append(Vulnerability(
                        rule_id=self.rule_id,
                        title=self.title,
                        description=self.description,
                        severity=self.severity,
                        file_path=file_path,
                        line_number=resource.line_number,
                        column_number=resource.column_number,
                        resource_type=resource.resource_type,
                        resource_name=resource.resource_name,
                        property_path="storage_encrypted",
                        recommendation=self.recommendation,
                        fix_example=self.fix_example
                    ))
        
        return vulnerabilities


class AWSPublicBucketRule(SecurityRule):
    """Rule to detect publicly accessible S3 buckets"""
    
    def __init__(self):
        super().__init__(
            rule_id="AWS003",
            title="Public S3 Bucket",
            description="S3 bucket is configured for public access",
            severity="High"
        )
    
    def check(self, terraform_data: TerraformData, file_path: str) -> List[Vulnerability]:
        vulnerabilities = []
        
        for resource in terraform_data.resources:
            if resource.resource_type == "aws_s3_bucket":
                # Check for public access block configuration
                public_access_block = resource.properties.get('public_access_block', {})
                if not public_access_block or public_access_block.get('block_public_acls', 'true').lower() != 'true':
                    vulnerabilities.append(Vulnerability(
                        rule_id=self.rule_id,
                        title=self.title,
                        description=self.description,
                        severity=self.severity,
                        file_path=file_path,
                        line_number=resource.line_number,
                        column_number=resource.column_number,
                        resource_type=resource.resource_type,
                        resource_name=resource.resource_name,
                        property_path="public_access_block",
                        recommendation=self.recommendation,
                        fix_example=self.fix_example
                    ))
        
        return vulnerabilities


class AWSIAMPolicyWildcardRule(SecurityRule):
    """Rule to detect IAM policies with wildcard permissions"""
    
    def __init__(self):
        super().__init__(
            rule_id="AWS004",
            title="IAM Policy with Wildcard",
            description="IAM policy contains wildcard (*) permissions",
            severity="Medium"
        )
    
    def check(self, terraform_data: TerraformData, file_path: str) -> List[Vulnerability]:
        vulnerabilities = []
        
        for resource in terraform_data.resources:
            if resource.resource_type in ["aws_iam_policy", "aws_iam_role_policy"]:
                policy = resource.properties.get('policy', '')
                if '*' in policy and '"Action": "*"':
                    vulnerabilities.append(Vulnerability(
                        rule_id=self.rule_id,
                        title=self.title,
                        description=self.description,
                        severity=self.severity,
                        file_path=file_path,
                        line_number=resource.line_number,
                        column_number=resource.column_number,
                        resource_type=resource.resource_type,
                        resource_name=resource.resource_name,
                        property_path="policy",
                        recommendation=self.recommendation,
                        fix_example=self.fix_example
                    ))
        
        return vulnerabilities


class AzureUnmanagedDiskRule(SecurityRule):
    """Rule to detect unmanaged disks in Azure"""
    
    def __init__(self):
        super().__init__(
            rule_id="AZU001",
            title="Unmanaged Disk",
            description="Azure VM uses unmanaged disk instead of managed disk",
            severity="Medium"
        )
    
    def check(self, terraform_data: TerraformData, file_path: str) -> List[Vulnerability]:
        vulnerabilities = []
        
        for resource in terraform_data.resources:
            if resource.resource_type == "azurerm_virtual_machine":
                if 'storage_os_disk' in resource.properties:
                    storage_disk = resource.properties['storage_os_disk']
                    if isinstance(storage_disk, str) and 'managed' not in storage_disk.lower():
                        vulnerabilities.append(Vulnerability(
                            rule_id=self.rule_id,
                            title=self.title,
                            description=self.description,
                            severity=self.severity,
                            file_path=file_path,
                            line_number=resource.line_number,
                            column_number=resource.column_number,
                            resource_type=resource.resource_type,
                            resource_name=resource.resource_name,
                            property_path="storage_os_disk",
                            recommendation=self.recommendation,
                            fix_example=self.fix_example
                        ))
        
        return vulnerabilities


class GCPOpenFirewallRule(SecurityRule):
    """Rule to detect open firewall rules in GCP"""
    
    def __init__(self):
        super().__init__(
            rule_id="GCP001",
            title="Open Firewall Rule",
            description="GCP firewall rule allows unrestricted access",
            severity="High"
        )
    
    def check(self, terraform_data: TerraformData, file_path: str) -> List[Vulnerability]:
        vulnerabilities = []
        
        for resource in terraform_data.resources:
            if resource.resource_type == "google_compute_firewall":
                source_ranges = resource.properties.get('source_ranges', [])
                if '0.0.0.0/0' in str(source_ranges):
                    vulnerabilities.append(Vulnerability(
                        rule_id=self.rule_id,
                        title=self.title,
                        description=self.description,
                        severity=self.severity,
                        file_path=file_path,
                        line_number=resource.line_number,
                        column_number=resource.column_number,
                        resource_type=resource.resource_type,
                        resource_name=resource.resource_name,
                        property_path="source_ranges",
                        recommendation=self.recommendation,
                        fix_example=self.fix_example
                    ))
        
        return vulnerabilities


# Oracle Cloud Infrastructure (OCI) Rules

class OCIOpenSecurityListRule(SecurityRule):
    """Rule to detect open security lists in OCI"""
    
    def __init__(self):
        super().__init__(
            rule_id="OCI001",
            title="Open Security List",
            description="OCI security list allows unrestricted ingress access (0.0.0.0/0)",
            severity="High"
        )
    
    def check(self, terraform_data: TerraformData, file_path: str) -> List[Vulnerability]:
        vulnerabilities = []
        
        for resource in terraform_data.resources:
            if resource.resource_type == "oci_core_security_list":
                # Check ingress_security_rules
                ingress_rules = resource.properties.get('ingress_security_rules', [])
                if '0.0.0.0/0' in str(ingress_rules) or 'source = "0.0.0.0/0"' in str(resource.properties):
                    vulnerabilities.append(Vulnerability(
                        rule_id=self.rule_id,
                        title=self.title,
                        description=self.description,
                        severity=self.severity,
                        file_path=file_path,
                        line_number=resource.line_number,
                        column_number=resource.column_number,
                        resource_type=resource.resource_type,
                        resource_name=resource.resource_name,
                        property_path="ingress_security_rules",
                        recommendation=self.recommendation,
                        fix_example=self.fix_example
                    ))
        
        return vulnerabilities


class OCIOpenNetworkSecurityGroupRule(SecurityRule):
    """Rule to detect open network security group rules in OCI"""
    
    def __init__(self):
        super().__init__(
            rule_id="OCI002",
            title="Open Network Security Group",
            description="OCI network security group rule allows unrestricted access (0.0.0.0/0)",
            severity="High"
        )
    
    def check(self, terraform_data: TerraformData, file_path: str) -> List[Vulnerability]:
        vulnerabilities = []
        
        for resource in terraform_data.resources:
            if resource.resource_type == "oci_core_network_security_group_security_rule":
                source = resource.properties.get('source', '')
                direction = resource.properties.get('direction', '')
                
                if direction.upper() == 'INGRESS' and '0.0.0.0/0' in str(source):
                    vulnerabilities.append(Vulnerability(
                        rule_id=self.rule_id,
                        title=self.title,
                        description=self.description,
                        severity=self.severity,
                        file_path=file_path,
                        line_number=resource.line_number,
                        column_number=resource.column_number,
                        resource_type=resource.resource_type,
                        resource_name=resource.resource_name,
                        property_path="source",
                        recommendation=self.recommendation,
                        fix_example=self.fix_example
                    ))
        
        return vulnerabilities


class OCIUnencryptedBlockVolumeRule(SecurityRule):
    """Rule to detect unencrypted block volumes in OCI"""
    
    def __init__(self):
        super().__init__(
            rule_id="OCI003",
            title="Unencrypted Block Volume",
            description="OCI block volume is not using customer-managed encryption key",
            severity="Medium"
        )
    
    def check(self, terraform_data: TerraformData, file_path: str) -> List[Vulnerability]:
        vulnerabilities = []
        
        for resource in terraform_data.resources:
            if resource.resource_type == "oci_core_volume":
                # Check if kms_key_id is specified for customer-managed encryption
                kms_key_id = resource.properties.get('kms_key_id', '')
                if not kms_key_id:
                    vulnerabilities.append(Vulnerability(
                        rule_id=self.rule_id,
                        title=self.title,
                        description=self.description,
                        severity=self.severity,
                        file_path=file_path,
                        line_number=resource.line_number,
                        column_number=resource.column_number,
                        resource_type=resource.resource_type,
                        resource_name=resource.resource_name,
                        property_path="kms_key_id",
                        recommendation=self.recommendation,
                        fix_example=self.fix_example
                    ))
        
        return vulnerabilities


class OCIUnencryptedBootVolumeRule(SecurityRule):
    """Rule to detect unencrypted boot volumes in OCI"""
    
    def __init__(self):
        super().__init__(
            rule_id="OCI004",
            title="Unencrypted Boot Volume",
            description="OCI boot volume is not using customer-managed encryption key",
            severity="Medium"
        )
    
    def check(self, terraform_data: TerraformData, file_path: str) -> List[Vulnerability]:
        vulnerabilities = []
        
        for resource in terraform_data.resources:
            if resource.resource_type == "oci_core_boot_volume":
                kms_key_id = resource.properties.get('kms_key_id', '')
                if not kms_key_id:
                    vulnerabilities.append(Vulnerability(
                        rule_id=self.rule_id,
                        title=self.title,
                        description=self.description,
                        severity=self.severity,
                        file_path=file_path,
                        line_number=resource.line_number,
                        column_number=resource.column_number,
                        resource_type=resource.resource_type,
                        resource_name=resource.resource_name,
                        property_path="kms_key_id",
                        recommendation=self.recommendation,
                        fix_example=self.fix_example
                    ))
        
        return vulnerabilities


class OCIPublicBucketRule(SecurityRule):
    """Rule to detect publicly accessible Object Storage buckets in OCI"""
    
    def __init__(self):
        super().__init__(
            rule_id="OCI005",
            title="Public Object Storage Bucket",
            description="OCI Object Storage bucket has public access enabled",
            severity="High"
        )
    
    def check(self, terraform_data: TerraformData, file_path: str) -> List[Vulnerability]:
        vulnerabilities = []
        
        for resource in terraform_data.resources:
            if resource.resource_type == "oci_objectstorage_bucket":
                access_type = resource.properties.get('access_type', 'NoPublicAccess')
                if access_type.lower() in ['objectread', 'objectreadwithoutlist']:
                    vulnerabilities.append(Vulnerability(
                        rule_id=self.rule_id,
                        title=self.title,
                        description=self.description,
                        severity=self.severity,
                        file_path=file_path,
                        line_number=resource.line_number,
                        column_number=resource.column_number,
                        resource_type=resource.resource_type,
                        resource_name=resource.resource_name,
                        property_path="access_type",
                        recommendation=self.recommendation,
                        fix_example=self.fix_example
                    ))
        
        return vulnerabilities


class OCIUnencryptedBucketRule(SecurityRule):
    """Rule to detect Object Storage buckets without customer-managed encryption"""
    
    def __init__(self):
        super().__init__(
            rule_id="OCI006",
            title="Unencrypted Object Storage Bucket",
            description="OCI Object Storage bucket is not using customer-managed encryption key",
            severity="Medium"
        )
    
    def check(self, terraform_data: TerraformData, file_path: str) -> List[Vulnerability]:
        vulnerabilities = []
        
        for resource in terraform_data.resources:
            if resource.resource_type == "oci_objectstorage_bucket":
                kms_key_id = resource.properties.get('kms_key_id', '')
                if not kms_key_id:
                    vulnerabilities.append(Vulnerability(
                        rule_id=self.rule_id,
                        title=self.title,
                        description=self.description,
                        severity=self.severity,
                        file_path=file_path,
                        line_number=resource.line_number,
                        column_number=resource.column_number,
                        resource_type=resource.resource_type,
                        resource_name=resource.resource_name,
                        property_path="kms_key_id",
                        recommendation=self.recommendation,
                        fix_example=self.fix_example
                    ))
        
        return vulnerabilities


class OCIUnencryptedDatabaseRule(SecurityRule):
    """Rule to detect unencrypted Autonomous Databases in OCI"""
    
    def __init__(self):
        super().__init__(
            rule_id="OCI007",
            title="Unencrypted Autonomous Database",
            description="OCI Autonomous Database is not using customer-managed encryption key",
            severity="Medium"
        )
    
    def check(self, terraform_data: TerraformData, file_path: str) -> List[Vulnerability]:
        vulnerabilities = []
        
        for resource in terraform_data.resources:
            if resource.resource_type == "oci_database_autonomous_database":
                kms_key_id = resource.properties.get('kms_key_id', '')
                if not kms_key_id:
                    vulnerabilities.append(Vulnerability(
                        rule_id=self.rule_id,
                        title=self.title,
                        description=self.description,
                        severity=self.severity,
                        file_path=file_path,
                        line_number=resource.line_number,
                        column_number=resource.column_number,
                        resource_type=resource.resource_type,
                        resource_name=resource.resource_name,
                        property_path="kms_key_id",
                        recommendation=self.recommendation,
                        fix_example=self.fix_example
                    ))
        
        return vulnerabilities


class OCIFileStorageExportRule(SecurityRule):
    """Rule to detect overly permissive File Storage exports in OCI"""
    
    def __init__(self):
        super().__init__(
            rule_id="OCI008",
            title="Overly Permissive File Storage Export",
            description="OCI File Storage export allows access from all sources (0.0.0.0/0)",
            severity="High"
        )
    
    def check(self, terraform_data: TerraformData, file_path: str) -> List[Vulnerability]:
        vulnerabilities = []
        
        for resource in terraform_data.resources:
            if resource.resource_type == "oci_file_storage_export":
                export_options = resource.properties.get('export_options', [])
                if '0.0.0.0/0' in str(export_options):
                    vulnerabilities.append(Vulnerability(
                        rule_id=self.rule_id,
                        title=self.title,
                        description=self.description,
                        severity=self.severity,
                        file_path=file_path,
                        line_number=resource.line_number,
                        column_number=resource.column_number,
                        resource_type=resource.resource_type,
                        resource_name=resource.resource_name,
                        property_path="export_options",
                        recommendation=self.recommendation,
                        fix_example=self.fix_example
                    ))
        
        return vulnerabilities


class SecurityRules:
    """Security rules engine that manages and applies all security rules"""
    
    def __init__(self):
        self.rules = [
            # AWS Rules
            AWSOpenSecurityGroupRule(),
            AWSUnencryptedStorageRule(),
            AWSPublicBucketRule(),
            AWSIAMPolicyWildcardRule(),
            # Azure Rules
            AzureUnmanagedDiskRule(),
            # GCP Rules
            GCPOpenFirewallRule(),
            # Oracle Cloud Infrastructure (OCI) Rules
            OCIOpenSecurityListRule(),
            OCIOpenNetworkSecurityGroupRule(),
            OCIUnencryptedBlockVolumeRule(),
            OCIUnencryptedBootVolumeRule(),
            OCIPublicBucketRule(),
            OCIUnencryptedBucketRule(),
            OCIUnencryptedDatabaseRule(),
            OCIFileStorageExportRule()
        ]
    
    def check_vulnerabilities(self, terraform_data: TerraformData, file_path: str) -> List[Vulnerability]:
        """Check all security rules against Terraform data"""
        vulnerabilities = []
        
        for rule in self.rules:
            try:
                rule_vulnerabilities = rule.check(terraform_data, file_path)
                vulnerabilities.extend(rule_vulnerabilities)
            except Exception as e:
                print(f"Error applying rule {rule.rule_id}: {str(e)}")
        
        return vulnerabilities
    
    def get_rule_by_id(self, rule_id: str) -> SecurityRule:
        """Get a specific rule by ID"""
        for rule in self.rules:
            if rule.rule_id == rule_id:
                return rule
        return None
    
    def list_rules(self) -> List[Dict[str, str]]:
        """List all available rules"""
        return [
            {
                'id': rule.rule_id,
                'title': rule.title,
                'description': rule.description,
                'severity': rule.severity
            }
            for rule in self.rules
        ]
