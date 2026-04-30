#!/usr/bin/env python3
"""
Main entry point for the Terraform Security Scanner CLI
"""

import sys
from tf_security_scanner.cli import main

if __name__ == '__main__':
    sys.exit(main())
