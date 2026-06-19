# Variables

variable "aws_region" {
  description = "AWS region"
  type        = string
  default     = "us-east-1"
}

variable "notification_email" {
  description = "Email nhận alert khi Macie phát hiện sensitive data"
  type        = string
}

variable "project_name" {
  description = "Tên project (prefix cho resource names)"
  type        = string
  default     = "w10sec-macie"
}
