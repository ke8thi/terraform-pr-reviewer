resource "aws_security_group" "demo_sg" {
  name        = "demo-public-security-group"
  description = "Intentionally insecure PR test"

  ingress {
    description = "Public SSH access"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
