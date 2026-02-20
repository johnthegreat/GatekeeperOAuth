resource "gatekeeper_client" "backend_api" {
  client_name           = "Backend API"
  client_type           = "Confidential"
  require_client_secret = true
  require_pkce          = false

  allowed_grant_types = [
    "client_credentials",
    "authorization_code",
  ]

  access_token_lifetime_seconds = 3600
  allow_offline_access          = true
  description                   = "Backend API service client"
}

output "client_id" {
  value = gatekeeper_client.backend_api.client_id
}

output "client_secret" {
  value     = gatekeeper_client.backend_api.client_secret
  sensitive = true
}
