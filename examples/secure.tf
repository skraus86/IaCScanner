# Example Terraform file with secure configurations
# This file demonstrates secure best practices

resource "aws_security_group" "web_sg" {
  name        = "secure-web-security-group"
  description = "Allow web traffic from specific sources"

  # SECURE: SSH access restricted to specific IP range
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }

  # SECURE: HTTP access from load balancer only
  ingress {
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    security_groups = [aws_security_group.lb_sg.id]
  }
}

resource "aws_s3_bucket" "secure_data_bucket" {
  bucket = "my-secure-data-bucket"
}

resource "aws_s3_bucket_server_side_encryption_configuration" "secure_encryption" {
  bucket = aws_s3_bucket.secure_data_bucket.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_public_access_block" "secure_pab" {
  bucket = aws_s3_bucket.secure_data_bucket.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_db_instance" "secure_database" {
  identifier = "my-secure-database"
  engine     = "mysql"
  engine_version = "8.0"
  instance_class = "db.t3.micro"
  
  # SECURE: Storage encrypted
  storage_encrypted = true
  
  username = "admin"
  password = var.db_password
}

resource "aws_iam_policy" "restricted_policy" {
  name        = "restricted-access-policy"
  description = "Limited access policy"

  # SECURE: Specific, limited permissions
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action   = [
          "s3:GetObject",
          "s3:PutObject"
        ]
        Effect   = "Allow"
        Resource = "arn:aws:s3:::my-secure-data-bucket/*"
      }
    ]
  })
}

resource "azurerm_virtual_machine" "secure_example" {
  name                  = "secure-vm"
  location              = "East US"
  resource_group_name   = "example-resources"
  network_interface_ids = [azurerm_network_interface.secure_example.id]
  vm_size               = "Standard_DS1_v2"

  # SECURE: Using managed disks
  storage_os_disk {
    name              = "secure-os-disk"
    caching           = "ReadWrite"
    storage_account_type = "Standard_LRS"
    create_option     = "FromImage"
  }

  storage_image_reference {
    publisher = "Canonical"
    offer     = "UbuntuServer"
    sku       = "18.04-LTS"
    version   = "latest"
  }
}

resource "google_compute_firewall" "secure_firewall" {
  name    = "secure-firewall-rule"
  network = google_compute_network.default.name

  # SECURE: Restricted access from specific ranges
  allow {
    protocol = "tcp"
    ports    = ["22", "80", "443"]
  }

  source_ranges = ["10.0.0.0/8", "192.168.0.0/16"]
}

variable "db_password" {
  description = "Database password"
  type        = string
  sensitive   = true
}
