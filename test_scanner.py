#!/usr/bin/env python3
"""
Simple test script to verify the Terraform Security Scanner works
"""

import sys
import os

# Add the project directory to Python path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from tf_security_scanner.scanner import TerraformSecurityScanner
from tf_security_scanner.rules import SecurityRules
from tf_security_scanner.sarif_formatter import SarifFormatter

def test_scanner():
    """Test the scanner with example files"""
    print("🔍 Testing Terraform Security Scanner...")
    
    # Test with vulnerable example
    print("\n📁 Scanning vulnerable example...")
    scanner = TerraformSecurityScanner()
    vulnerabilities = scanner.scan_file("examples/vulnerable.tf")
    
    print(f"Found {len(vulnerabilities)} vulnerabilities in vulnerable.tf")
    
    # Show summary
    formatter = SarifFormatter()
    stats = formatter.get_summary_stats(vulnerabilities)
    
    print("\n📊 Summary Statistics:")
    print(f"Total: {stats['total']}")
    for severity, count in stats['by_severity'].items():
        if count > 0:
            print(f"  {severity.capitalize()}: {count}")
    
    # Test with secure example
    print("\n📁 Scanning secure example...")
    vulnerabilities_secure = scanner.scan_file("examples/secure.tf")
    
    print(f"Found {len(vulnerabilities_secure)} vulnerabilities in secure.tf")
    
    # Generate SARIF output
    print("\n📄 Generating SARIF output...")
    sarif_json = scanner.generate_sarif_report()
    
    # Save SARIF to file
    with open("test_report.sarif", "w") as f:
        f.write(sarif_json)
    
    print("✅ SARIF report saved to test_report.sarif")
    
    # Test rules listing
    print("\n📋 Testing rules listing...")
    rules_engine = SecurityRules()
    rules = rules_engine.list_rules()
    
    print(f"Total rules available: {len(rules)}")
    for rule in rules:
        print(f"  {rule['id']}: {rule['title']} ({rule['severity']})")
    
    print("\n✅ Scanner test completed successfully!")

if __name__ == "__main__":
    try:
        test_scanner()
    except Exception as e:
        print(f"❌ Test failed: {str(e)}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
