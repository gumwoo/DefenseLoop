output "instance_id" {
  description = "SSM Session Manager 접속 대상"
  value       = aws_instance.gpu.id
}

output "bucket" {
  description = "결과가 올라오는 S3 버킷"
  value       = aws_s3_bucket.results.bucket
}
