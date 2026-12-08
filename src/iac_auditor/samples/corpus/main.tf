terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = "eu-west-1"
}

variable "environment" {
  type    = string
  default = "production"
}

data "aws_caller_identity" "current" {}

# --- storage -----------------------------------------------------------

resource "aws_s3_bucket" "uploads" {
  bucket = "payments-uploads-prod"
  acl    = "public-read"

  tags = {
    environment = var.environment
  }
}

resource "aws_s3_bucket_public_access_block" "uploads" {
  bucket = aws_s3_bucket.uploads.id

  block_public_acls       = true
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

resource "aws_s3_bucket" "audit_archive" {
  bucket = "payments-audit-archive"

  tags = {
    owner       = "platform-security"
    environment = var.environment
  }
}

resource "aws_ebs_volume" "ledger" {
  availability_zone = "eu-west-1a"
  size              = 200

  tags = {
    owner       = "ledger-team"
    environment = var.environment
  }
}

# --- network -----------------------------------------------------------

resource "aws_security_group" "api" {
  name        = "payments-api"
  description = "API tier"
  vpc_id      = "vpc-0a1b2c3d4e"

  ingress {
    description = "https from the world"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "ssh from anywhere"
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

resource "aws_route" "public" {
  route_table_id         = "rtb-0123456789"
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = "igw-0123456789"
}

# --- compute -----------------------------------------------------------

resource "aws_instance" "worker" {
  ami                         = "ami-0abcdef1234567890"
  instance_type               = "m5.24xlarge"
  associate_public_ip_address = true
  monitoring                  = false
  subnet_id                   = "subnet-0abc"

  tags = {
    Name = "payments-worker"
  }
}

# --- data --------------------------------------------------------------

resource "aws_db_instance" "ledger" {
  identifier              = "payments-ledger"
  engine                  = "postgres"
  engine_version          = "15.4"
  instance_class          = "db.t3.medium"
  allocated_storage       = 100
  username                = "ledger_admin"
  password                = "SuperSecret123!"
  publicly_accessible     = true
  storage_encrypted       = false
  backup_retention_period = 0
  deletion_protection     = false
  skip_final_snapshot     = true

  tags = {
    owner       = "ledger-team"
    environment = var.environment
  }
}

resource "aws_elasticache_cluster" "sessions" {
  cluster_id           = "payments-sessions"
  engine               = "redis"
  node_type            = "cache.t3.small"
  num_cache_nodes      = 1
  parameter_group_name = "default.redis7"

  tags = {
    owner       = "platform"
    environment = var.environment
  }
}

resource "aws_dynamodb_table" "idempotency" {
  name           = "payments-idempotency"
  billing_mode   = "PROVISIONED"
  read_capacity  = 25
  write_capacity = 25
  hash_key       = "key"

  attribute {
    name = "key"
    type = "S"
  }
}

# --- identity and audit -------------------------------------------------

resource "aws_iam_policy" "deployer" {
  name        = "payments-deployer"
  description = "CI deployment role"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      }
    ]
  })
}

resource "aws_kms_key" "ledger" {
  description         = "ledger encryption key"
  enable_key_rotation = false
}

resource "aws_cloudtrail" "main" {
  name                          = "payments-trail"
  s3_bucket_name                = aws_s3_bucket.audit_archive.id
  include_global_service_events = true
  is_multi_region_trail         = false
  enable_log_file_validation    = false
}

resource "aws_ecr_repository" "api" {
  name = "payments-api"

  image_scanning_configuration {
    scan_on_push = false
  }
}

module "vpc" {
  source = "git::https://github.com/example/terraform-vpc.git"
}
