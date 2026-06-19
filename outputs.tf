# Outputs

output "s3_bucket_name" {
  description = "Tên S3 bucket chứa sample data"
  value       = aws_s3_bucket.sample_data.id
}

output "macie_job_id" {
  description = "Macie Classification Job ID"
  value       = aws_macie2_classification_job.scan_sample_bucket.id
}

output "sns_topic_arn" {
  description = "SNS Topic ARN cho Macie alerts"
  value       = aws_sns_topic.macie_alerts.arn
}

output "eventbridge_rule_name" {
  description = "EventBridge Rule bắt Macie findings"
  value       = aws_cloudwatch_event_rule.macie_findings.name
}

output "notification_email" {
  description = "Email nhận notifications (cần confirm subscription)"
  value       = var.notification_email
}
