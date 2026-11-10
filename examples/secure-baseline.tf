# Reference patterns only; add provider/backend configuration for your environment.
resource "aws_security_group" "app" {
  name        = "app-private-ingress"
  description = "HTTPS ingress from the approved private network"
  ingress {
    description = "HTTPS from private VPC CIDR"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"] # Replace with your actual trusted CIDR.
  }
}

resource "aws_ebs_volume" "data" {
  availability_zone = "ap-south-1a"
  size              = 8
  encrypted         = true
}

resource "aws_db_instance" "app" {
  identifier           = "example-private-db"
  allocated_storage    = 20
  engine               = "postgres"
  engine_version       = "16.3"
  instance_class       = "db.t4g.micro"
  username             = "example_admin"
  password             = var.db_password
  publicly_accessible  = false
  storage_encrypted    = true
  skip_final_snapshot  = true
}

variable "db_password" {
  description = "Supply through a secure secret mechanism; never commit a real value."
  type        = string
  sensitive   = true
}
