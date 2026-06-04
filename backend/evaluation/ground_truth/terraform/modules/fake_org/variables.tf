variable "org_name" {
  type        = string
  description = "Slug used as bucket name prefix (e.g., 'acme-corp')."
}

variable "display_name" {
  type    = string
  default = ""
}

variable "domain" {
  type = string
}

variable "region" {
  type    = string
  default = "us-east-1"
}

variable "suffix" {
  type        = string
  description = "Random suffix namespacing this run (4 hex chars)."
}

variable "year_token" {
  type        = string
  default     = "2023"
  description = "Year suffix used in the medium-difficulty bucket names."
}
