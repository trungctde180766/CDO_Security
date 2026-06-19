# W10 SEC — Amazon Macie: Detect Sensitive Data in S3

## Architecture

```
User → AWS Console
         ↓
    S3 Bucket (sample files: PII, credentials, financial data)
         ↓
    Amazon Macie Job (ONE_TIME scan)
         ↓
    Findings (SSN, credit cards, AWS keys detected)
         ↓
    EventBridge Rule (captures "Macie Finding" events)
         ↓
    SNS Topic → Email Alert
```

## Files

| File | Mô tả |
|------|--------|
| `main.tf` | S3 bucket + sample data + Macie + SNS + EventBridge |
| `variables.tf` | Biến: region, email, project name |
| `outputs.tf` | Output: bucket name, job ID, SNS ARN |
| `providers.tf` | AWS provider |

## Cách chạy

```bash
# 1. Copy và sửa email
cp terraform.tfvars.example terraform.tfvars
# Sửa notification_email thành email thật

# 2. Init & Apply
terraform init
terraform apply

# 3. Confirm email subscription
# Vào inbox → click "Confirm subscription" từ AWS SNS

# 4. Chờ Macie Job chạy xong (5-15 phút)
# Vào AWS Console → Macie → Jobs → xem kết quả

# 5. Kiểm tra email
# Khi Macie phát hiện sensitive data → EventBridge → SNS → Email

# 6. Cleanup
terraform destroy
```

## Sample Data

Terraform tự upload 3 file vào S3:

1. **employees/employee-data.csv** — chứa SSN, credit card numbers
2. **config/credentials.txt** — chứa AWS keys, DB password
3. **financial/transactions.csv** — chứa account numbers, routing numbers

Macie sẽ detect tất cả → tạo findings → gửi alert qua email.
