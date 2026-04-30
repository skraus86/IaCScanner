# Example Oracle Cloud Infrastructure (OCI) Terraform file with security vulnerabilities
# This file contains intentional security issues for testing the scanner

resource "oci_core_security_list" "open_security_list" {
  compartment_id = var.compartment_id
  vcn_id         = oci_core_vcn.example.id
  display_name   = "open-security-list"

  # VULNERABILITY: Open SSH access to the world
  ingress_security_rules {
    protocol = "6"
    source   = "0.0.0.0/0"

    tcp_options {
      min = 22
      max = 22
    }
  }

  # VULNERABILITY: Open RDP access to the world
  ingress_security_rules {
    protocol = "6"
    source   = "0.0.0.0/0"

    tcp_options {
      min = 3389
      max = 3389
    }
  }
}

resource "oci_core_network_security_group_security_rule" "open_nsg_rule" {
  network_security_group_id = oci_core_network_security_group.example.id
  direction                 = "INGRESS"
  protocol                  = "6"

  # VULNERABILITY: Open access from anywhere
  source      = "0.0.0.0/0"
  source_type = "CIDR_BLOCK"

  tcp_options {
    destination_port_range {
      min = 443
      max = 443
    }
  }
}

resource "oci_core_volume" "unencrypted_volume" {
  compartment_id      = var.compartment_id
  availability_domain = var.availability_domain
  display_name        = "unencrypted-block-volume"
  size_in_gbs         = 100

  # VULNERABILITY: No customer-managed encryption key specified
  # kms_key_id should be set for customer-managed encryption
}

resource "oci_core_boot_volume" "unencrypted_boot_volume" {
  compartment_id      = var.compartment_id
  availability_domain = var.availability_domain
  source_details {
    id   = var.boot_volume_source_id
    type = "bootVolume"
  }

  # VULNERABILITY: No customer-managed encryption key specified
  # kms_key_id should be set for customer-managed encryption
}

resource "oci_objectstorage_bucket" "public_bucket" {
  compartment_id = var.compartment_id
  namespace      = var.namespace
  name           = "public-bucket"

  # VULNERABILITY: Public access enabled
  access_type = "ObjectRead"

  # VULNERABILITY: No customer-managed encryption key
  # kms_key_id should be set for customer-managed encryption
}

resource "oci_database_autonomous_database" "unencrypted_adb" {
  compartment_id           = var.compartment_id
  db_name                  = "unencryptedadb"
  cpu_core_count           = 1
  data_storage_size_in_tbs = 1
  admin_password           = var.admin_password

  # VULNERABILITY: No customer-managed encryption key specified
  # kms_key_id should be set for customer-managed encryption
}

resource "oci_file_storage_export" "open_export" {
  export_set_id  = oci_file_storage_export_set.example.id
  file_system_id = oci_file_storage_file_system.example.id
  path           = "/shared"

  # VULNERABILITY: Open access from anywhere
  export_options {
    source                         = "0.0.0.0/0"
    access                         = "READ_WRITE"
    identity_squash                = "NONE"
    require_privileged_source_port = false
  }
}

# Variables
variable "compartment_id" {
  description = "OCI Compartment ID"
  type        = string
}

variable "availability_domain" {
  description = "OCI Availability Domain"
  type        = string
}

variable "namespace" {
  description = "Object Storage namespace"
  type        = string
}

variable "boot_volume_source_id" {
  description = "Source boot volume ID"
  type        = string
}

variable "admin_password" {
  description = "Admin password for Autonomous Database"
  type        = string
  sensitive   = true
}
