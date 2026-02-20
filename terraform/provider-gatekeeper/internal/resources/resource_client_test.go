package resources

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/resource"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"

	"github.com/gatekeeper-oauth/terraform-provider-gatekeeper/internal/client"
	"github.com/gatekeeper-oauth/terraform-provider-gatekeeper/internal/provider"
)

func testAccProviderFactories(serverURL string) map[string]func() (*schema.Provider, error) {
	return map[string]func() (*schema.Provider, error){
		"gatekeeper": func() (*schema.Provider, error) {
			p := provider.New()
			p.Schema["api_url"].Default = serverURL
			p.Schema["api_key"].Default = "test-key"
			return p, nil
		},
	}
}

func TestAccClient_basic(t *testing.T) {
	callCount := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == "POST" && r.URL.Path == "/api/v1/clients":
			callCount++
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(map[string]interface{}{
				"client": map[string]interface{}{
					"Id":                         "00000000-0000-0000-0000-000000000001",
					"ClientId":                   "test-client-id",
					"ClientName":                 "Test Client",
					"ClientType":                 "Confidential",
					"IsActive":                   true,
					"RequireClientSecret":        true,
					"RequirePkce":                false,
					"AllowedGrantTypes":          []string{"client_credentials"},
					"AccessTokenLifetimeSeconds": 300,
					"AllowOfflineAccess":         false,
				},
				"secret": "generated-secret",
			})
		case r.Method == "GET" && r.URL.Path == "/api/v1/clients/00000000-0000-0000-0000-000000000001":
			json.NewEncoder(w).Encode(map[string]interface{}{
				"Id":                         "00000000-0000-0000-0000-000000000001",
				"ClientId":                   "test-client-id",
				"ClientName":                 "Test Client",
				"ClientType":                 "Confidential",
				"IsActive":                   true,
				"RequireClientSecret":        true,
				"RequirePkce":                false,
				"AllowedGrantTypes":          []string{"client_credentials"},
				"AccessTokenLifetimeSeconds": 300,
				"AllowOfflineAccess":         false,
			})
		case r.Method == "DELETE" && r.URL.Path == "/api/v1/clients/00000000-0000-0000-0000-000000000001":
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	resource.Test(t, resource.TestCase{
		ProviderFactories: testAccProviderFactories(server.URL),
		Steps: []resource.TestStep{
			{
				Config: `
resource "gatekeeper_client" "test" {
  client_name           = "Test Client"
  client_type           = "Confidential"
  require_client_secret = true
  allowed_grant_types   = ["client_credentials"]
}`,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("gatekeeper_client.test", "client_name", "Test Client"),
					resource.TestCheckResourceAttr("gatekeeper_client.test", "client_type", "Confidential"),
					resource.TestCheckResourceAttr("gatekeeper_client.test", "is_active", "true"),
					resource.TestCheckResourceAttrSet("gatekeeper_client.test", "client_secret"),
				),
			},
		},
	})

	if callCount == 0 {
		t.Error("expected at least one create call")
	}
}

func TestAccClient_update(t *testing.T) {
	currentName := "Original"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == "POST":
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(map[string]interface{}{
				"client": map[string]interface{}{
					"Id":                         "00000000-0000-0000-0000-000000000002",
					"ClientId":                   "update-client",
					"ClientName":                 currentName,
					"ClientType":                 "Confidential",
					"IsActive":                   true,
					"RequireClientSecret":        true,
					"RequirePkce":                false,
					"AllowedGrantTypes":          []string{},
					"AccessTokenLifetimeSeconds": 300,
					"AllowOfflineAccess":         false,
				},
				"secret": "s",
			})
		case r.Method == "PUT":
			var req map[string]interface{}
			json.NewDecoder(r.Body).Decode(&req)
			if name, ok := req["ClientName"]; ok {
				currentName = name.(string)
			}
			json.NewEncoder(w).Encode(map[string]interface{}{
				"Id":                         "00000000-0000-0000-0000-000000000002",
				"ClientId":                   "update-client",
				"ClientName":                 currentName,
				"ClientType":                 "Confidential",
				"IsActive":                   true,
				"RequireClientSecret":        true,
				"RequirePkce":                false,
				"AllowedGrantTypes":          []string{},
				"AccessTokenLifetimeSeconds": 300,
				"AllowOfflineAccess":         false,
			})
		case r.Method == "GET":
			json.NewEncoder(w).Encode(map[string]interface{}{
				"Id":                         "00000000-0000-0000-0000-000000000002",
				"ClientId":                   "update-client",
				"ClientName":                 currentName,
				"ClientType":                 "Confidential",
				"IsActive":                   true,
				"RequireClientSecret":        true,
				"RequirePkce":                false,
				"AllowedGrantTypes":          []string{},
				"AccessTokenLifetimeSeconds": 300,
				"AllowOfflineAccess":         false,
			})
		case r.Method == "DELETE":
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer server.Close()

	resource.Test(t, resource.TestCase{
		ProviderFactories: testAccProviderFactories(server.URL),
		Steps: []resource.TestStep{
			{
				Config: `
resource "gatekeeper_client" "test" {
  client_name           = "Original"
  client_type           = "Confidential"
  require_client_secret = true
}`,
				Check: resource.TestCheckResourceAttr("gatekeeper_client.test", "client_name", "Original"),
			},
			{
				Config: `
resource "gatekeeper_client" "test" {
  client_name           = "Updated"
  client_type           = "Confidential"
  require_client_secret = true
}`,
				Check: resource.TestCheckResourceAttr("gatekeeper_client.test", "client_name", "Updated"),
			},
		},
	})
}

func TestAccClient_disappears(t *testing.T) {
	exists := true
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == "POST":
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(map[string]interface{}{
				"client": map[string]interface{}{
					"Id":                         "disappear-id",
					"ClientId":                   "d",
					"ClientName":                 "Disappear",
					"ClientType":                 "Public",
					"IsActive":                   true,
					"RequireClientSecret":        false,
					"RequirePkce":                true,
					"AllowedGrantTypes":          []string{},
					"AccessTokenLifetimeSeconds": 300,
					"AllowOfflineAccess":         false,
				},
				"secret": "",
			})
		case r.Method == "GET":
			if !exists {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			exists = false // simulate external deletion after first read
			json.NewEncoder(w).Encode(map[string]interface{}{
				"Id":                         "disappear-id",
				"ClientId":                   "d",
				"ClientName":                 "Disappear",
				"ClientType":                 "Public",
				"IsActive":                   true,
				"RequireClientSecret":        false,
				"RequirePkce":                true,
				"AllowedGrantTypes":          []string{},
				"AccessTokenLifetimeSeconds": 300,
				"AllowOfflineAccess":         false,
			})
		case r.Method == "DELETE":
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer server.Close()

	resource.Test(t, resource.TestCase{
		ProviderFactories: testAccProviderFactories(server.URL),
		Steps: []resource.TestStep{
			{
				Config: `
resource "gatekeeper_client" "test" {
  client_name           = "Disappear"
  client_type           = "Public"
  require_client_secret = false
  require_pkce          = true
}`,
				Check: resource.TestCheckResourceAttr("gatekeeper_client.test", "client_name", "Disappear"),
			},
		},
	})
}
