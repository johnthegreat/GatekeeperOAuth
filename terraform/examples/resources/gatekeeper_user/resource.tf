resource "gatekeeper_user" "admin" {
  username     = "admin@example.com"
  email        = "admin@example.com"
  password     = var.admin_password
  display_name = "System Administrator"
}

variable "admin_password" {
  type      = string
  sensitive = true
}
