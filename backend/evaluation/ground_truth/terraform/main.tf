provider "aws" {
  region = var.region

  default_tags {
    tags = {
      Project     = "osint-eval"
      AutoDestroy = "true"
      ManagedBy   = "terraform"
    }
  }
}

resource "random_id" "run" {
  byte_length = 2
  keepers = {
    explicit_suffix = var.run_suffix
  }
}

locals {
  effective_suffix = var.run_suffix != "" ? var.run_suffix : random_id.run.hex

  # Build a flat map keyed by org name for for_each
  orgs_by_name = { for o in var.orgs : o.name => o }
}

module "fake_org" {
  source   = "./modules/fake_org"
  for_each = local.orgs_by_name

  org_name      = each.value.name
  display_name  = each.value.display_name
  domain        = each.value.domain
  region        = var.region
  suffix        = local.effective_suffix
  year_token    = var.medium_year_suffix
}
