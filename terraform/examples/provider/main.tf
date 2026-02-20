terraform {
  required_providers {
    gatekeeper = {
      source  = "gatekeeper-oauth/gatekeeper"
      version = "~> 0.1"
    }
  }
}

provider "gatekeeper" {
  api_url = "https://auth.example.com"
  api_key = var.gatekeeper_api_key
}

variable "gatekeeper_api_key" {
  type      = string
  sensitive = true
}
