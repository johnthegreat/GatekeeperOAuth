package client

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func setupTestServer(handler http.HandlerFunc) (*httptest.Server, *GatekeeperClient) {
	server := httptest.NewServer(handler)
	client := NewGatekeeperClient(server.URL, "test-api-key", "test-tenant")
	return server, client
}

func TestCreateClient(t *testing.T) {
	server, c := setupTestServer(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/api/v1/clients" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("X-Api-Key") != "test-api-key" {
			t.Error("missing API key header")
		}
		if r.Header.Get("X-Tenant-Id") != "test-tenant" {
			t.Error("missing tenant ID header")
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(CreateClientResponse{
			Client: Client{
				ID:         "00000000-0000-0000-0000-000000000001",
				ClientID:   "my-client",
				ClientName: "Test Client",
				ClientType: "Confidential",
				IsActive:   true,
			},
			Secret: "super-secret-value",
		})
	})
	defer server.Close()

	resp, err := c.CreateClient(CreateClientRequest{
		ClientName: "Test Client",
		ClientType: "Confidential",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.Client.ID != "00000000-0000-0000-0000-000000000001" {
		t.Errorf("expected ID 00000000-0000-0000-0000-000000000001, got %s", resp.Client.ID)
	}
	if resp.Secret != "super-secret-value" {
		t.Error("expected secret to be returned")
	}
}

func TestGetClient(t *testing.T) {
	server, c := setupTestServer(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/api/v1/clients/test-id" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(Client{
			ID:         "test-id",
			ClientName: "Test Client",
		})
	})
	defer server.Close()

	result, err := c.GetClient("test-id")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.ClientName != "Test Client" {
		t.Errorf("expected client name 'Test Client', got %s", result.ClientName)
	}
}

func TestGetClient_NotFound(t *testing.T) {
	server, c := setupTestServer(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	defer server.Close()

	_, err := c.GetClient("missing-id")
	if err != ErrNotFound {
		t.Errorf("expected ErrNotFound, got %v", err)
	}
}

func TestGetClient_Unauthorized(t *testing.T) {
	server, c := setupTestServer(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})
	defer server.Close()

	_, err := c.GetClient("any-id")
	if err != ErrUnauthorized {
		t.Errorf("expected ErrUnauthorized, got %v", err)
	}
}

func TestGetClient_Forbidden(t *testing.T) {
	server, c := setupTestServer(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	})
	defer server.Close()

	_, err := c.GetClient("any-id")
	if err != ErrForbidden {
		t.Errorf("expected ErrForbidden, got %v", err)
	}
}

func TestUpdateClient(t *testing.T) {
	server, c := setupTestServer(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "PUT" {
			t.Errorf("expected PUT, got %s", r.Method)
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(Client{
			ID:         "test-id",
			ClientName: "Updated Client",
		})
	})
	defer server.Close()

	name := "Updated Client"
	result, err := c.UpdateClient("test-id", UpdateClientRequest{ClientName: &name})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.ClientName != "Updated Client" {
		t.Errorf("expected 'Updated Client', got %s", result.ClientName)
	}
}

func TestDeleteClient(t *testing.T) {
	server, c := setupTestServer(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "DELETE" {
			t.Errorf("expected DELETE, got %s", r.Method)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	defer server.Close()

	if err := c.DeleteClient("test-id"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestCreateUser(t *testing.T) {
	server, c := setupTestServer(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(User{
			ID:       "user-id",
			Username: "testuser",
			Email:    "test@example.com",
			IsActive: true,
		})
	})
	defer server.Close()

	result, err := c.CreateUser(CreateUserRequest{
		Username: "testuser",
		Email:    "test@example.com",
		Password: "password",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Username != "testuser" {
		t.Errorf("expected username 'testuser', got %s", result.Username)
	}
}

func TestGetRole(t *testing.T) {
	server, c := setupTestServer(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(Role{
			ID:   "role-id",
			Name: "admin",
		})
	})
	defer server.Close()

	result, err := c.GetRole("role-id")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Name != "admin" {
		t.Errorf("expected 'admin', got %s", result.Name)
	}
}

func TestGetScope(t *testing.T) {
	server, c := setupTestServer(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(Scope{
			ID:   "scope-id",
			Name: "openid",
		})
	})
	defer server.Close()

	result, err := c.GetScope("scope-id")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Name != "openid" {
		t.Errorf("expected 'openid', got %s", result.Name)
	}
}

func TestGetIdentityProvider(t *testing.T) {
	server, c := setupTestServer(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(IdentityProvider{
			ID:           "idp-id",
			Name:         "google",
			ProviderType: "Google",
		})
	})
	defer server.Close()

	result, err := c.GetIdentityProvider("idp-id")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.ProviderType != "Google" {
		t.Errorf("expected 'Google', got %s", result.ProviderType)
	}
}

func TestServerError(t *testing.T) {
	server, c := setupTestServer(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte("internal error"))
	})
	defer server.Close()

	_, err := c.GetClient("any")
	if err == nil {
		t.Error("expected error for 500 response")
	}
}

func TestProblemDetailsError(t *testing.T) {
	server, c := setupTestServer(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(ProblemDetails{
			Type:   "https://gatekeeper.io/errors/validation",
			Title:  "Validation Error",
			Status: 400,
			Detail: "ClientName is required",
		})
	})
	defer server.Close()

	_, err := c.CreateClient(CreateClientRequest{})
	if err == nil {
		t.Error("expected error for 400 response")
	}
}
