terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 6.0" }
  }
}

variable "region" {
  default = "ap-south-1"
}

provider "aws" {
  region = var.region
  default_tags {
    tags = { Project = "Watchtower-Lab" }
  }
}

resource "aws_vpc" "lab" {
  cidr_block           = "10.42.0.0/16"
  enable_dns_hostnames = true
  tags                 = { Name = "watchtower" }
}

resource "aws_subnet" "zone" {
  for_each                = { monitoring = "10.42.10.0/24", endpoints = "10.42.20.0/24" }
  vpc_id                  = aws_vpc.lab.id
  cidr_block              = each.value
  map_public_ip_on_launch = false
  tags                    = { Name = each.key }
}

resource "aws_security_group" "zone" {
  for_each = aws_subnet.zone
  name     = "watchtower-${each.key}"
  vpc_id   = aws_vpc.lab.id
}

resource "aws_vpc_security_group_ingress_rule" "collector" {
  security_group_id            = aws_security_group.zone["monitoring"].id
  referenced_security_group_id = aws_security_group.zone["endpoints"].id
  ip_protocol                  = "tcp"
  from_port                    = 5044
  to_port                      = 5044
}

resource "aws_vpc_security_group_egress_rule" "forwarder" {
  security_group_id            = aws_security_group.zone["endpoints"].id
  referenced_security_group_id = aws_security_group.zone["monitoring"].id
  ip_protocol                  = "tcp"
  from_port                    = 5044
  to_port                      = 5044
}

resource "aws_cloudwatch_log_group" "flows" {
  name              = "/watchtower/vpc-flows"
  retention_in_days = 7
}

resource "aws_iam_role" "flows" {
  name_prefix = "watchtower-flows-"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow", Principal = { Service = "vpc-flow-logs.amazonaws.com" }, Action = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "flows" {
  role = aws_iam_role.flows.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"]
      Resource = [aws_cloudwatch_log_group.flows.arn, "${aws_cloudwatch_log_group.flows.arn}:*"]
    }]
  })
}

resource "aws_flow_log" "lab" {
  depends_on      = [aws_iam_role_policy.flows]
  vpc_id          = aws_vpc.lab.id
  traffic_type    = "ALL"
  iam_role_arn    = aws_iam_role.flows.arn
  log_destination = aws_cloudwatch_log_group.flows.arn
}

output "zones" {
  value = { for key, subnet in aws_subnet.zone : key => {
    subnet_id = subnet.id, security_group_id = aws_security_group.zone[key].id
  } }
}

output "flow_log_group" {
  value = aws_cloudwatch_log_group.flows.name
}
