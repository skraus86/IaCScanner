# Example Oracle Cloud Infrastructure (OCI) Terraform file with secure configurations
# This file demonstrates secure best practices for OCI resources

resource "oci_core_security_list" "secure_security_list" {
  compartment_id = var.compartment_id
  vcn_id         = oci_core_vcn.example.id
  display_name   = "secure-security-list"

  # SECURE: SSH access restricted to specific CIDR
  ingress_security_rules {
    protocol = "6"
    source   = "10.0.0.0/8"

    tcp_options {
      min = 22
      max = 22
    }
  }

  # SECURE: HTTPS access from internal network only
  ingress_security_rules {
    protocol = "6"
    source   = "192.168.0.0/16"

    tcp_options {
      min = 443
      max = 443
    }
  }
}

resource "oci_core_network_security_group_security_rule" "secure_nsg_rule" {
  network_security_group_id = oci_core_network_security_group.example.id
  direction                 = "INGRESS"
  protocol                  = "6"

  # SECURE: Restricted access from specific CIDR
  source      = "10.0.0.0/8"
  source_type = "CIDR_BLOCK"

  tcp_options {
    destination_port_range {
      min = 443
      max = 443
    }
  }
}

resource "oci_core_volume" "encrypted_volume" {
  compartment_id      = var.compartment_id
  availability_domain = var.availability_domain
  display_name        = "encrypted-block-volume"
  size_in_gbs         = 100

  # SECURE: Customer-managed encryption key specified
  kms_key_id = var.kms_key_id
}

resource "oci_core_boot_volume" "encrypted_boot_volume" {
  compartment_id      = var.compartment_id
  availability_domain = var.availability_domain
  source_details {
    id   = var.boot_volume_source_id
    type = "bootVolume"
  }

  # SECURE: Customer-managed encryption key specified
  kms_key_id = var.kms_key_id
}

resource "oci_objectstorage_bucket" "private_bucket" {
  compartment_id = var.compartment_id
  namespace      = var.namespace
  name           = "private-secure-bucket"

  # SECURE: No public access (default)
  access_type = "NoPublicAccess"

  # SECURE: Customer-managed encryption key specified
  kms_key_id = var.kms_key_id

  # SECURE: Versioning enabled
  versioning = "Enabled"
}

resource "oci_database_autonomous_database" "encrypted_adb" {
  compartment_id           = var.compartment_id
  db_name                  = "encryptedadb"
  cpu_core_count           = 1
  data_storage_size_in_tbs = 1
  admin_password           = var.admin_password

  # SECURE: Customer-managed encryption key specified
  kms_key_id = var.kms_key_id

  # SECURE: Private endpoint
  is_access_control_enabled = true
  whitelisted_ips           = ["10.0.0.0/8"]
}

resource "oci_file_storage_export" "secure_export" {
  export_set_id  = oci_file_storage_export_set.example.id
  file_system_id = oci_file_storage_file_system.example.id
  path           = "/shared"

  # SECURE: Restricted access from specific CIDR
  export_options {
    source                         = "10.0.0.0/8"
    access                         = "READ_WRITE"
    identity_squash                = "ROOT"
    require_privileged_source_port = true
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

variable "kms_key_id" {
  description = "KMS Key OCID for customer-managed encryption"
  type        = string
}
