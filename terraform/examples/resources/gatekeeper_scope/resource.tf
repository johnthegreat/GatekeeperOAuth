resource "gatekeeper_scope" "read_documents" {
  name         = "read:documents"
  display_name = "Read Documents"
  description  = "Permission to read documents"
  is_standard  = false
  claims       = "documents.read,documents.list"
}
