package client

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"time"
)

const (
	maxRetries     = 3
	baseRetryDelay = 500 * time.Millisecond
)

// GatekeeperAPI defines the interface for the Gatekeeper API client.
type GatekeeperAPI interface {
	// Clients
	CreateClient(req CreateClientRequest) (*CreateClientResponse, error)
	GetClient(id string) (*Client, error)
	UpdateClient(id string, req UpdateClientRequest) (*Client, error)
	DeleteClient(id string) error

	// Users
	CreateUser(req CreateUserRequest) (*User, error)
	GetUser(id string) (*User, error)
	UpdateUser(id string, req UpdateUserRequest) (*User, error)
	DeleteUser(id string) error

	// Roles
	CreateRole(req CreateRoleRequest) (*Role, error)
	GetRole(id string) (*Role, error)
	UpdateRole(id string, req UpdateRoleRequest) (*Role, error)
	DeleteRole(id string) error

	// Scopes
	CreateScope(req CreateScopeRequest) (*Scope, error)
	GetScope(id string) (*Scope, error)
	UpdateScope(id string, req UpdateScopeRequest) (*Scope, error)
	DeleteScope(id string) error

	// Identity Providers
	CreateIdentityProvider(req CreateIdentityProviderRequest) (*IdentityProvider, error)
	GetIdentityProvider(id string) (*IdentityProvider, error)
	UpdateIdentityProvider(id string, req UpdateIdentityProviderRequest) (*IdentityProvider, error)
	DeleteIdentityProvider(id string) error
}

// GatekeeperClient implements GatekeeperAPI.
type GatekeeperClient struct {
	baseURL    string
	apiKey     string
	tenantID   string
	httpClient *http.Client
}

var _ GatekeeperAPI = (*GatekeeperClient)(nil)

// NewGatekeeperClient creates a new API client.
func NewGatekeeperClient(baseURL, apiKey, tenantID string) *GatekeeperClient {
	return &GatekeeperClient{
		baseURL:  baseURL,
		apiKey:   apiKey,
		tenantID: tenantID,
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
}

func (c *GatekeeperClient) doRequest(method, path string, body interface{}) (*http.Response, error) {
	var bodyReader io.Reader
	if body != nil {
		jsonBody, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal request body: %w", err)
		}
		bodyReader = bytes.NewReader(jsonBody)
	}

	url := fmt.Sprintf("%s%s", c.baseURL, path)

	var lastErr error
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if attempt > 0 {
			delay := baseRetryDelay * time.Duration(math.Pow(2, float64(attempt-1)))
			time.Sleep(delay)
		}

		req, err := http.NewRequest(method, url, bodyReader)
		if err != nil {
			return nil, fmt.Errorf("failed to create request: %w", err)
		}

		req.Header.Set("X-Api-Key", c.apiKey)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		if c.tenantID != "" {
			req.Header.Set("X-Tenant-Id", c.tenantID)
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			lastErr = err
			continue
		}

		if resp.StatusCode == 429 || resp.StatusCode == 503 {
			resp.Body.Close()
			lastErr = fmt.Errorf("server returned %d", resp.StatusCode)
			continue
		}

		return resp, nil
	}

	return nil, fmt.Errorf("request failed after %d retries: %w", maxRetries, lastErr)
}

func (c *GatekeeperClient) handleResponse(resp *http.Response, result interface{}) error {
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("failed to read response body: %w", err)
	}

	switch resp.StatusCode {
	case http.StatusOK, http.StatusCreated:
		if result != nil {
			if err := json.Unmarshal(bodyBytes, result); err != nil {
				return fmt.Errorf("failed to unmarshal response: %w", err)
			}
		}
		return nil
	case http.StatusNoContent:
		return nil
	case http.StatusNotFound:
		return ErrNotFound
	case http.StatusUnauthorized:
		return ErrUnauthorized
	case http.StatusForbidden:
		return ErrForbidden
	default:
		var problem ProblemDetails
		if err := json.Unmarshal(bodyBytes, &problem); err == nil && problem.Title != "" {
			return &problem
		}
		return fmt.Errorf("unexpected status %d: %s", resp.StatusCode, string(bodyBytes))
	}
}
