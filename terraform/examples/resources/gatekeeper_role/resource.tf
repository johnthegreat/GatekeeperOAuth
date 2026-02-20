resource "gatekeeper_role" "editor" {
  name         = "editor"
  display_name = "Editor"
  description  = "Can edit content but not manage users"
}
