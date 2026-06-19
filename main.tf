# ============================================================================
# W10 SEC — Amazon Macie Lab
# Detect sensitive data in S3 buckets & send notifications
#
# Architecture:
#   S3 Bucket (sample files) → Macie Job (scan) → Findings
#   Macie → EventBridge Rule → SNS Topic → Email Alert
# ============================================================================

# ── 1. S3 Bucket chứa sample data ──────────────────────────────────────────

resource "random_id" "bucket_suffix" {
  byte_length = 4
}

resource "aws_s3_bucket" "sample_data" {
  bucket        = "${var.project_name}-sample-data-${random_id.bucket_suffix.hex}"
  force_destroy = true # cho phép xóa bucket khi terraform destroy (lab only)

  tags = {
    Project = var.project_name
    Purpose = "Macie sensitive data detection lab"
  }
}

# Block public access (best practice)
resource "aws_s3_bucket_public_access_block" "sample_data" {
  bucket = aws_s3_bucket.sample_data.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# ── 2. Upload sample files chứa sensitive data ─────────────────────────────

# File chứa thông tin nhạy cảm (PII) để Macie detect
resource "aws_s3_object" "sample_pii" {
  bucket  = aws_s3_bucket.sample_data.id
  key     = "employees/employee-data.csv"
  content = <<-CSV
    Name,Email,Phone,SSN,CreditCard
    John Doe,john.doe@example.com,555-0101,123-45-6789,4111-1111-1111-1111
    Jane Smith,jane.smith@example.com,555-0102,987-65-4321,5500-0000-0000-0004
    Bob Wilson,bob.wilson@example.com,555-0103,111-22-3333,3400-000000-00009
    Alice Brown,alice.brown@example.com,555-0104,444-55-6666,6011-0000-0000-0004
  CSV

  content_type = "text/csv"

  tags = {
    Project = var.project_name
    Content = "sample-pii-data"
  }
}

# File chứa credentials (AWS keys giả)
resource "aws_s3_object" "sample_credentials" {
  bucket  = aws_s3_bucket.sample_data.id
  key     = "config/credentials.txt"
  content = <<-TXT
    # Sample credentials file (fake data for Macie detection)
    AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
    AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
    DB_PASSWORD=SuperSecretPassword123!
    API_KEY=sk-test-1234567890abcdef
  TXT

  content_type = "text/plain"

  tags = {
    Project = var.project_name
    Content = "sample-credentials"
  }
}

# File chứa financial data
resource "aws_s3_object" "sample_financial" {
  bucket  = aws_s3_bucket.sample_data.id
  key     = "financial/transactions.csv"
  content = <<-CSV
    TransactionID,CustomerName,AccountNumber,RoutingNumber,Amount
    TXN001,John Doe,1234567890,021000021,5000.00
    TXN002,Jane Smith,9876543210,011401533,12500.75
    TXN003,Bob Wilson,5555666677,021000021,750.00
  CSV

  content_type = "text/csv"

  tags = {
    Project = var.project_name
    Content = "sample-financial-data"
  }
}

# ── 3. Enable Amazon Macie ──────────────────────────────────────────────────

resource "aws_macie2_account" "this" {}

# ── 4. Macie Classification Job ─────────────────────────────────────────────
# Scan S3 bucket để tìm sensitive data

resource "aws_macie2_classification_job" "scan_sample_bucket" {
  name     = "${var.project_name}-scan-job"
  job_type = "ONE_TIME" # chạy 1 lần (có thể đổi SCHEDULED)

  s3_job_definition {
    bucket_definitions {
      account_id = data.aws_caller_identity.current.account_id
      buckets    = [aws_s3_bucket.sample_data.id]
    }
  }

  depends_on = [
    aws_macie2_account.this,
    aws_s3_object.sample_pii,
    aws_s3_object.sample_credentials,
    aws_s3_object.sample_financial,
  ]

  tags = {
    Project = var.project_name
  }
}

# ── 5. SNS Topic cho notifications ──────────────────────────────────────────

resource "aws_sns_topic" "macie_alerts" {
  name = "${var.project_name}-alerts"

  tags = {
    Project = var.project_name
  }
}

# SNS Topic Policy — cho phép EventBridge publish
resource "aws_sns_topic_policy" "macie_alerts" {
  arn = aws_sns_topic.macie_alerts.arn

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AllowEventBridgePublish"
        Effect    = "Allow"
        Principal = { Service = "events.amazonaws.com" }
        Action    = "SNS:Publish"
        Resource  = aws_sns_topic.macie_alerts.arn
      }
    ]
  })
}

# Email subscription
resource "aws_sns_topic_subscription" "email_alert" {
  topic_arn = aws_sns_topic.macie_alerts.arn
  protocol  = "email"
  endpoint  = var.notification_email
}

# ── 6. EventBridge Rule — Macie findings → SNS ─────────────────────────────

resource "aws_cloudwatch_event_rule" "macie_findings" {
  name        = "${var.project_name}-macie-findings"
  description = "Capture Macie findings and send to SNS"

  event_pattern = jsonencode({
    source      = ["aws.macie"]
    detail-type = ["Macie Finding"]
  })

  tags = {
    Project = var.project_name
  }
}

# Target: gửi event tới SNS topic
resource "aws_cloudwatch_event_target" "sns_target" {
  rule      = aws_cloudwatch_event_rule.macie_findings.name
  target_id = "macie-to-sns"
  arn       = aws_sns_topic.macie_alerts.arn

  # Format message cho dễ đọc trong email
  input_transformer {
    input_paths = {
      severity    = "$.detail.severity.description"
      type        = "$.detail.type"
      title       = "$.detail.title"
      bucket      = "$.detail.resourcesAffected.s3Bucket.name"
      object      = "$.detail.resourcesAffected.s3Object.key"
      description = "$.detail.description"
    }

    input_template = "\"MACIE ALERT - Sensitive Data Detected! Severity: <severity> | Finding: <type> | Title: <title> | Bucket: <bucket> | Object: <object> | Description: <description>\""
  }
}

# ── Data sources ────────────────────────────────────────────────────────────

data "aws_caller_identity" "current" {}
