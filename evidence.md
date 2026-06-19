# W10 SEC — Evidence: Amazon Macie Hands-on

## Thông tin nộp bài

- **GitHub Repo (Public):** https://github.com/trungctde180766/W10SEC
- **Ngày thực hiện:** 2026-06-19

---

## 1. Macie Detection — Sensitive Data Findings

> Ảnh chụp màn hình Macie phát hiện sensitive data trong S3 bucket

![Macie Findings](screenshots/macie-findings.png)

**Giải thích:**
- Macie quét S3 bucket `w10sec-macie-sample-data-xxxx`
- Phát hiện các loại sensitive data:
  - **PII**: SSN (Social Security Numbers), email addresses, phone numbers
  - **Credentials**: AWS Access Keys, DB passwords, API keys
  - **Financial**: Credit card numbers, bank account numbers, routing numbers
- Severity: HIGH / CRITICAL

---

## 2. Email Alert — SNS Notification

> Ảnh chụp email nhận được từ SNS khi Macie phát hiện sensitive data

![Email Alert](screenshots/email-alert.png)

**Giải thích:**
- EventBridge Rule bắt sự kiện "Macie Finding"
- Gửi tới SNS Topic → Email subscription
- Email chứa thông tin: severity, finding type, S3 bucket/object, description

---

## Architecture

```
S3 Bucket (sample files)
    ↓ upload PII, credentials, financial data
Amazon Macie Job (ONE_TIME scan)
    ↓ phát hiện sensitive data
Macie Findings
    ↓ event
EventBridge Rule (pattern: aws.macie → Macie Finding)
    ↓ trigger
SNS Topic
    ↓ publish
Email Alert → User inbox
```

---

## Terraform Resources

| Resource | Mô tả |
|----------|--------|
| `aws_s3_bucket` | Bucket chứa sample data |
| `aws_s3_object` × 3 | Files: employee PII, credentials, financial |
| `aws_macie2_account` | Enable Macie |
| `aws_macie2_classification_job` | Scan job (ONE_TIME) |
| `aws_sns_topic` | Topic nhận Macie alerts |
| `aws_sns_topic_subscription` | Email subscription |
| `aws_cloudwatch_event_rule` | Bắt Macie Finding events |
| `aws_cloudwatch_event_target` | Gửi event → SNS |
