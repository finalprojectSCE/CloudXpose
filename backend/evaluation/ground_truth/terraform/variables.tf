variable "region" {
  type        = string
  description = "AWS region for all ground-truth buckets."
  default     = "us-east-1"
}

variable "orgs" {
  type = list(object({
    name         = string
    display_name = string
    domain       = string
  }))
  description = "Fake organizations. Each spawns ~15 provisioned buckets covering all variants."
  default = [
    { name = "acme-corp",    display_name = "Acme Corp",    domain = "acme-corp.eval"    },
    { name = "globex-inc",   display_name = "Globex Inc",   domain = "globex-inc.eval"   },
    { name = "initech",      display_name = "Initech",      domain = "initech.eval"      },
    { name = "umbrella-co",  display_name = "Umbrella Co",  domain = "umbrella-co.eval"  },
    { name = "soylent",      display_name = "Soylent",      domain = "soylent.eval"      },
    { name = "tyrell",       display_name = "Tyrell Corp",  domain = "tyrell.eval"       }
  ]
}

variable "run_suffix" {
  type        = string
  description = "Short random suffix appended to every bucket so different evaluation runs don't collide."
  default     = ""
}

variable "medium_year_suffix" {
  type        = string
  description = "Year token used for the medium-difficulty variant (e.g., '2023')."
  default     = "2023"
}
