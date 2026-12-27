
provider "aws" {
  region = "ap-south-1"
}

resource "aws_security_group" "secure_sg" {
  name = "secure-security-group"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/24"]
  }
}

resource "aws_s3_bucket" "secure_bucket" {
  bucket = "terraform-review-demo-secure-12345"
}

resource "aws_s3_bucket_server_side_encryption_configuration" "encryption" {
  bucket = aws_s3_bucket.secure_bucket.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}
