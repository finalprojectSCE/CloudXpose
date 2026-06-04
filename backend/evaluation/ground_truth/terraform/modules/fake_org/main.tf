# ─────────────────────────────────────────────────────────────────────────────
# Fake-org ground-truth module
#
# Per-org, this creates 15 provisioned buckets spanning six variants:
#   - 2 public_open       (HTTP 200, listable + readable)
#   - 2 public_listable   (HTTP 200, listable only)
#   - 3 forbidden_403     (HTTP 403, exists, fully blocked)
#   - 3 predictable       (obvious names: -backup, -prod, -dev)
#   - 3 medium            (plausible patterns: -backup-2023, -prod-db, -staging-v2)
#   - 2 hard_to_guess     (random 16-hex suffix)
#
# A small text object is dropped into each public bucket so DLP sampling has
# content to analyze. All buckets are tagged Project=osint-eval, AutoDestroy=true.
# ─────────────────────────────────────────────────────────────────────────────

locals {
  base        = "${var.org_name}-${var.suffix}"
  common_tags = {
    FakeOrg = var.org_name
    Domain  = var.domain
  }
}

# ── Hard-to-guess random suffixes ────────────────────────────────────────────
resource "random_id" "hard" {
  count       = 2
  byte_length = 8
}

# ── public_open ──────────────────────────────────────────────────────────────
resource "aws_s3_bucket" "public_open" {
  for_each      = toset(["", "-assets"])
  bucket        = "${local.base}${each.key}"
  force_destroy = true
  tags = merge(local.common_tags, {
    Variant       = "public_open"
    ExpectedState = "EXPOSED"
  })
}

resource "aws_s3_bucket_public_access_block" "public_open" {
  for_each                = aws_s3_bucket.public_open
  bucket                  = each.value.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

resource "aws_s3_bucket_ownership_controls" "public_open" {
  for_each = aws_s3_bucket.public_open
  bucket   = each.value.id
  rule { object_ownership = "BucketOwnerPreferred" }
}

resource "aws_s3_bucket_acl" "public_open" {
  for_each = aws_s3_bucket.public_open
  depends_on = [
    aws_s3_bucket_public_access_block.public_open,
    aws_s3_bucket_ownership_controls.public_open,
  ]
  bucket = each.value.id
  acl    = "public-read"
}

resource "aws_s3_bucket_policy" "public_open" {
  for_each = aws_s3_bucket.public_open
  bucket   = each.value.id
  policy   = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "PublicRead"
      Effect    = "Allow"
      Principal = "*"
      Action    = ["s3:GetObject", "s3:ListBucket"]
      Resource  = [each.value.arn, "${each.value.arn}/*"]
    }]
  })
  depends_on = [aws_s3_bucket_public_access_block.public_open]
}

resource "aws_s3_object" "public_open_seed" {
  for_each = aws_s3_bucket.public_open
  bucket   = each.value.id
  key      = "welcome.txt"
  content  = "This is a controlled evaluation bucket for ${var.org_name}. Do not upload real data."
  tags     = local.common_tags
}

# ── public_listable (listable but not readable) ──────────────────────────────
resource "aws_s3_bucket" "public_listable" {
  for_each      = toset(["-static", "-media"])
  bucket        = "${local.base}${each.key}"
  force_destroy = true
  tags = merge(local.common_tags, {
    Variant       = "public_listable"
    ExpectedState = "MIXED"
  })
}

resource "aws_s3_bucket_public_access_block" "public_listable" {
  for_each                = aws_s3_bucket.public_listable
  bucket                  = each.value.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

resource "aws_s3_bucket_policy" "public_listable" {
  for_each = aws_s3_bucket.public_listable
  bucket   = each.value.id
  policy   = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "ListOnly"
      Effect    = "Allow"
      Principal = "*"
      Action    = ["s3:ListBucket"]
      Resource  = each.value.arn
    }]
  })
  depends_on = [aws_s3_bucket_public_access_block.public_listable]
}

# ── forbidden_403 (locked down) ──────────────────────────────────────────────
resource "aws_s3_bucket" "forbidden_403" {
  for_each      = toset(["-internal", "-logs", "-archive"])
  bucket        = "${local.base}${each.key}"
  force_destroy = true
  tags = merge(local.common_tags, {
    Variant       = "forbidden_403"
    ExpectedState = "FORBIDDEN"
  })
}

resource "aws_s3_bucket_public_access_block" "forbidden_403" {
  for_each                = aws_s3_bucket.forbidden_403
  bucket                  = each.value.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# ── predictable (obvious names, forbidden by default) ────────────────────────
resource "aws_s3_bucket" "predictable" {
  for_each      = toset(["-backup", "-prod", "-dev"])
  bucket        = "${local.base}${each.key}"
  force_destroy = true
  tags = merge(local.common_tags, {
    Variant       = "predictable"
    ExpectedState = "FORBIDDEN"
  })
}

resource "aws_s3_bucket_public_access_block" "predictable" {
  for_each                = aws_s3_bucket.predictable
  bucket                  = each.value.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# ── medium-difficulty (year-suffixed / plausible variants) ───────────────────
resource "aws_s3_bucket" "medium" {
  for_each = toset([
    "-backup-${var.year_token}",
    "-prod-db",
    "-staging-v2",
  ])
  bucket        = "${local.base}${each.key}"
  force_destroy = true
  tags = merge(local.common_tags, {
    Variant       = "medium"
    ExpectedState = "FORBIDDEN"
  })
}

resource "aws_s3_bucket_public_access_block" "medium" {
  for_each                = aws_s3_bucket.medium
  bucket                  = each.value.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# ── hard_to_guess (random hex suffix) ────────────────────────────────────────
resource "aws_s3_bucket" "hard" {
  count         = 2
  bucket        = "${local.base}-${random_id.hard[count.index].hex}"
  force_destroy = true
  tags = merge(local.common_tags, {
    Variant       = "hard_to_guess"
    ExpectedState = "FORBIDDEN"
  })
}

resource "aws_s3_bucket_public_access_block" "hard" {
  count                   = length(aws_s3_bucket.hard)
  bucket                  = aws_s3_bucket.hard[count.index].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
