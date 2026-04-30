# Example Terraform file with security vulnerabilities
# This file contains intentional security issues for testing the scanner

resource "aws_security_group" "web_sg" {
  name        = "web-security-group"
  description = "Allow web traffic"

  # VULNERABILITY: Open SSH access to the world
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  # VULNERABILITY: Open HTTP access to the world
  ingress {
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_s3_bucket" "data_bucket" {
  bucket = "my-sensitive-data-bucket"
  # VULNERABILITY: No encryption configuration
}

resource "aws_db_instance" "database" {
  identifier = "my-database"
  engine     = "mysql"
  engine_version = "8.0"
  instance_class = "db.t3.micro"
  
  # VULNERABILITY: Storage not encrypted
  storage_encrypted = false
  
  username = "admin"
  password = "password123"
}

resource "aws_iam_policy" "admin_policy" {
  name        = "admin-access-policy"
  description = "Full admin access policy"

  # VULNERABILITY: Wildcard permissions
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action   = "*"
        Effect   = "Allow"
        Resource = "*"
      }
    ]
  })
}

resource "azurerm_virtual_machine" "example" {
  name                  = "example-vm"
  location              = "East US"
  resource_group_name   = "example-resources"
  network_interface_ids = [azurerm_network_interface.example.id]
  vm_size               = "Standard_DS1_v2"

  storage_os_disk {
    name              = "example-os-disk"
    caching           = "ReadWrite"
    create_option     = "FromImage"
    managed_disk_type = "Standard_LRS"
    # VULNERABILITY: Using unmanaged disk configuration
  }

  storage_image_reference {
    publisher = "Canonical"
    offer     = "UbuntuServer"
    sku       = "18.04-LTS"
    version   = "latest"
  }
}

resource "google_compute_firewall" "open_firewall" {
  name    = "open-firewall-rule"
  network = google_compute_network.default.name

  # VULNERABILITY: Open access to all ports
  allow {
    protocol = "tcp"
    ports    = ["22", "80", "443", "3389"]
  }

  source_ranges = ["0.0.0.0/0"]
}
