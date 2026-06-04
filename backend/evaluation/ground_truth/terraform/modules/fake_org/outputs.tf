output "buckets" {
  description = "Every provisioned bucket in this fake-org, with variant + expected-state metadata."
  value = concat(
    [for b in aws_s3_bucket.public_open : {
      bucket_name    = b.id
      org            = var.org_name
      domain         = var.domain
      variant        = "public_open"
      expected_state = "EXPOSED"
      region         = var.region
      tags           = b.tags_all
    }],
    [for b in aws_s3_bucket.public_listable : {
      bucket_name    = b.id
      org            = var.org_name
      domain         = var.domain
      variant        = "public_listable"
      expected_state = "MIXED"
      region         = var.region
      tags           = b.tags_all
    }],
    [for b in aws_s3_bucket.forbidden_403 : {
      bucket_name    = b.id
      org            = var.org_name
      domain         = var.domain
      variant        = "forbidden_403"
      expected_state = "FORBIDDEN"
      region         = var.region
      tags           = b.tags_all
    }],
    [for b in aws_s3_bucket.predictable : {
      bucket_name    = b.id
      org            = var.org_name
      domain         = var.domain
      variant        = "predictable"
      expected_state = "FORBIDDEN"
      region         = var.region
      tags           = b.tags_all
    }],
    [for b in aws_s3_bucket.medium : {
      bucket_name    = b.id
      org            = var.org_name
      domain         = var.domain
      variant        = "medium"
      expected_state = "FORBIDDEN"
      region         = var.region
      tags           = b.tags_all
    }],
    [for b in aws_s3_bucket.hard : {
      bucket_name    = b.id
      org            = var.org_name
      domain         = var.domain
      variant        = "hard_to_guess"
      expected_state = "FORBIDDEN"
      region         = var.region
      tags           = b.tags_all
    }],
  )
}
