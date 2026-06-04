output "orgs" {
  description = "Fake-organization metadata consumed by evaluation/ground_truth/register.py"
  value = [
    for o in var.orgs : {
      name              = o.name
      display_name      = o.display_name
      domain            = o.domain
      region            = var.region
      behind_cloudflare = false
    }
  ]
}

output "buckets" {
  description = "Flattened list of every provisioned bucket with its authoritative expected state."
  value = flatten([
    for org_name, mod in module.fake_org : mod.buckets
  ])
}

output "run_suffix" {
  description = "Random run suffix used to namespace this provisioning run."
  value       = local.effective_suffix
}
