# Terraform Security Scanner

Developed with Claude 4.5

A simple Infrastructure as Code security vulnerability scanner that analyzes Terraform configurations and outputs results in SARIF format.

## Features

- 🔍 **Multi-Cloud Support**: Scans AWS, Azure, GCP, and Oracle Cloud (OCI) Terraform resources
- 📄 **SARIF Output**: Generates standardized SARIF reports for integration with security tools
- 🚨 **Security Rules**: Built-in rules for common security vulnerabilities
- 💻 **CLI Interface**: Easy-to-use command-line interface
- 📊 **Summary Statistics**: Detailed vulnerability breakdowns

## Supported Security Checks

### AWS (Rules AWS001-AWS004)
- **AWS001**: Open Security Groups (detects 0.0.0.0/0 access)
- **AWS002**: Unencrypted Storage (S3, EBS, RDS)
- **AWS003**: Public S3 Buckets
- **AWS004**: IAM Policies with Wildcard Permissions

### Azure (Rule AZU001)
- **AZU001**: Unmanaged Disks

### Google Cloud Platform (Rule GCP001)
- **GCP001**: Open Firewall Rules

### Oracle Cloud Infrastructure (Rules OCI001-OCI008)
- **OCI001**: Open Security Lists (detects 0.0.0.0/0 ingress access)
- **OCI002**: Open Network Security Groups (unrestricted NSG rules)
- **OCI003**: Unencrypted Block Volumes (missing customer-managed encryption)
- **OCI004**: Unencrypted Boot Volumes (missing customer-managed encryption)
- **OCI005**: Public Object Storage Buckets (public access enabled)
- **OCI006**: Unencrypted Object Storage Buckets (missing KMS encryption)
- **OCI007**: Unencrypted Autonomous Databases (missing customer-managed encryption)
- **OCI008**: Overly Permissive File Storage Exports (0.0.0.0/0 access)

## Installation

1. Clone the repository:
```bash
git clone <repository-url>
cd tf-security-scanner
```

2. Install dependencies (optional - uses only Python standard library):
```bash
pip install -r requirements.txt
```

3. Make the script executable:
```bash
chmod +x main.py
```

## Usage

### Basic Scanning

Scan a directory containing Terraform files:
```bash
python main.py scan /path/to/terraform/code
```

Scan a single Terraform file:
```bash
python main.py scan /path/to/main.tf
```

### Generate SARIF Report

Save SARIF output to a file:
```bash
python main.py scan /path/to/terraform/code --output security-report.sarif
```

### Generate HTML Report

Generate a beautiful, interactive HTML report:
```bash
python main.py scan /path/to/terraform/code --html security-report.html
```

Generate both SARIF and HTML reports:
```bash
python main.py scan /path/to/terraform/code --output report.sarif --html report.html
```

Suppress SARIF output to stdout when generating HTML only:
```bash
python main.py scan /path/to/terraform/code --html report.html --no-sarif
```

### Filter Results

Filter by minimum severity:
```bash
python main.py scan /path/to/terraform/code --severity high
```

Filter by specific rule:
```bash
python main.py scan /path/to/terraform/code --rule AWS001
```

### Show Summary Statistics

```bash
python main.py scan /path/to/terraform/code --summary
```

### List Available Rules

```bash
python main.py list-rules
```

Filter rules by severity:
```bash
python main.py list-rules --severity high
```

### Show Version

```bash
python main.py version
```

## SARIF Output

The scanner generates SARIF 2.1.0 compliant output that can be consumed by:
- GitHub Security tab
- Azure DevOps Security
- GitLab Security Dashboard
- Other security tools that support SARIF

### Example SARIF Structure

```json
{
  "$schema": "https://json.schemastore.org/sarif-2.1.0",
  "version": "2.1.0",
  "runs": [
    {
      "tool": {
        "driver": {
          "name": "Terraform Security Scanner",
          "version": "1.0.0",
          "rules": [...]
        }
      },
      "results": [...]
    }
  ]
}
```

## Example Terraform Files

### Vulnerable Example (main.tf)

```hcl
resource "aws_security_group" "example" {
  name        = "example-sg"
  description = "Example security group"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]  # ❌ Vulnerable: Open SSH access
  }
}

resource "aws_s3_bucket" "example" {
  bucket = "example-bucket"
  # ❌ Vulnerable: No encryption configuration
}

resource "aws_db_instance" "example" {
  identifier = "example-db"
  engine     = "mysql"
  # ❌ Vulnerable: Storage not encrypted
  storage_encrypted = false
}
```

### Secure Example (secure.tf)

```hcl
resource "aws_security_group" "secure" {
  name        = "secure-sg"
  description = "Secure security group"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]  # ✅ Secure: Restricted access
  }
}

resource "aws_s3_bucket" "secure" {
  bucket = "secure-bucket"
}

resource "aws_s3_bucket_server_side_encryption_configuration" "secure" {
  bucket = aws_s3_bucket.secure.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"  # ✅ Secure: Encrypted
    }
  }
}

resource "aws_db_instance" "secure" {
  identifier = "secure-db"
  engine     = "mysql"
  storage_encrypted = true  # ✅ Secure: Encrypted storage
}
```

## Integration Examples

### GitHub Actions

```yaml
name: Security Scan
on: [push, pull_request]

jobs:
  security-scan:
    runs-on: ubuntu-latest
    steps:
    - uses: actions/checkout@v2
    - name: Run Terraform Security Scanner
      run: |
        python main.py scan . --output security-report.sarif
    - name: Upload SARIF
      uses: github/codeql-action/upload-sarif@v2
      with:
        sarif_file: security-report.sarif
```

### Azure DevOps

```yaml
steps:
- task: PythonScript@0
  inputs:
    scriptSource: 'filePath'
    scriptPath: 'main.py'
    arguments: 'scan $(Build.SourcesDirectory) --output security-report.sarif'
- task: PublishSecurityAnalysisLogs@1
  inputs:
    ArtifactName: 'CodeAnalysisLogs'
    ArtifactType: 'SARIF'
```

## Development

### Adding New Rules

1. Create a new rule class in `tf_security_scanner/rules.py`:

```python
class CustomSecurityRule(SecurityRule):
    def __init__(self):
        super().__init__(
            rule_id="CUSTOM001",
            title="Custom Rule",
            description="Description of the security issue",
            severity="Medium"
        )
    
    def check(self, terraform_data: TerraformData, file_path: str) -> List[Vulnerability]:
        # Implement your rule logic here
        vulnerabilities = []
        # ... rule implementation ...
        return vulnerabilities
```

2. Add the rule to the `SecurityRules.__init__()` method.

### Testing

Test the scanner with example files:

```bash
# Test with vulnerable example
python main.py scan examples/vulnerable.tf --summary

# Test with secure example
python main.py scan examples/secure.tf --summary
```

## Limitations

- Uses a simplified HCL parser (not a full AST parser)
- Limited to resource-level analysis (no module expansion)
- Basic property parsing (complex expressions may not be fully parsed)
- No support for Terraform variables and data sources in rule evaluation

## Contributing

1. Fork the repository
2. Create a feature branch
3. Add your security rule or improvement
4. Test with example Terraform files
5. Submit a pull request

## License

This project is licensed under the MIT License - see the LICENSE file for details.

## Support

For issues and questions:
- Create an issue in the repository
- Check the existing rules and documentation
- Review the example files for usage patterns
