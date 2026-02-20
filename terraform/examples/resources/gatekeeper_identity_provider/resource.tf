resource "gatekeeper_identity_provider" "google" {
  name          = "google"
  display_name  = "Google"
  provider_type = "Google"

  is_auto_link_enabled = true

  configuration = jsonencode({
    client_id     = var.google_client_id
    client_secret = var.google_client_secret
    scopes        = ["openid", "email", "profile"]
  })

  claim_mappings = jsonencode({
    email = "email"
    name  = "name"
  })
}

variable "google_client_id" {
  type = string
}

variable "google_client_secret" {
  type      = string
  sensitive = true
}
