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

var (
	ErrNotFound     = fmt.Errorf("resource not found")
	ErrUnauthorized = fmt.Errorf("unauthorized")
	ErrForbidden    = fmt.Errorf("forbidden")
)

// GatekeeperClient is the HTTP client for the Gatekeeper Admin API.
type GatekeeperClient struct {
	baseURL    string
	apiKey     string
	tenantID   string
	httpClient *http.Client
}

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
			return nil, fmt.Errorf("marshal request: %w", err)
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
			return nil, fmt.Errorf("create request: %w", err)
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
		return fmt.Errorf("read response: %w", err)
	}

	switch resp.StatusCode {
	case http.StatusOK, http.StatusCreated:
		if result != nil {
			return json.Unmarshal(bodyBytes, result)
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
		return fmt.Errorf("unexpected status %d: %s", resp.StatusCode, string(bodyBytes))
	}
}

// Client models

type Client struct {
	ID                          string   `json:"Id"`
	ClientID                    string   `json:"ClientId"`
	ClientName                  string   `json:"ClientName"`
	ClientType                  string   `json:"ClientType"`
	IsActive                    bool     `json:"IsActive"`
	RequireClientSecret         bool     `json:"RequireClientSecret"`
	RequirePkce                 bool     `json:"RequirePkce"`
	AllowedGrantTypes           []string `json:"AllowedGrantTypes"`
	AccessTokenLifetimeSeconds  int      `json:"AccessTokenLifetimeSeconds"`
	Description                 *string  `json:"Description"`
}

type CreateClientRequest struct {
	ClientName                  string   `json:"ClientName"`
	ClientType                  string   `json:"ClientType"`
	RequireClientSecret         bool     `json:"RequireClientSecret"`
	RequirePkce                 bool     `json:"RequirePkce"`
	AllowedGrantTypes           []string `json:"AllowedGrantTypes,omitempty"`
	AccessTokenLifetimeSeconds  *int     `json:"AccessTokenLifetimeSeconds,omitempty"`
	AllowOfflineAccess          bool     `json:"AllowOfflineAccess"`
	Description                 *string  `json:"Description,omitempty"`
}

type CreateClientResponse struct {
	Client Client `json:"client"`
	Secret string `json:"secret"`
}

type UpdateClientRequest struct {
	ClientName                 *string  `json:"ClientName,omitempty"`
	AllowedGrantTypes          []string `json:"AllowedGrantTypes,omitempty"`
	AccessTokenLifetimeSeconds *int     `json:"AccessTokenLifetimeSeconds,omitempty"`
	Description                *string  `json:"Description,omitempty"`
}

func (c *GatekeeperClient) CreateClient(req CreateClientRequest) (*CreateClientResponse, error) {
	resp, err := c.doRequest("POST", "/api/v1/clients", req)
	if err != nil { return nil, err }
	var result CreateClientResponse
	return &result, c.handleResponse(resp, &result)
}

func (c *GatekeeperClient) GetClient(id string) (*Client, error) {
	resp, err := c.doRequest("GET", fmt.Sprintf("/api/v1/clients/%s", id), nil)
	if err != nil { return nil, err }
	var result Client
	return &result, c.handleResponse(resp, &result)
}

func (c *GatekeeperClient) UpdateClient(id string, req UpdateClientRequest) (*Client, error) {
	resp, err := c.doRequest("PUT", fmt.Sprintf("/api/v1/clients/%s", id), req)
	if err != nil { return nil, err }
	var result Client
	return &result, c.handleResponse(resp, &result)
}

func (c *GatekeeperClient) DeleteClient(id string) error {
	resp, err := c.doRequest("DELETE", fmt.Sprintf("/api/v1/clients/%s", id), nil)
	if err != nil { return err }
	return c.handleResponse(resp, nil)
}

// User models

type User struct {
	ID          string  `json:"Id"`
	Username    string  `json:"Username"`
	Email       string  `json:"Email"`
	DisplayName *string `json:"DisplayName"`
	Status      string  `json:"Status"`
	IsActive    bool    `json:"IsActive"`
}

type CreateUserRequest struct {
	Username    string  `json:"Username"`
	Email       string  `json:"Email"`
	Password    string  `json:"Password"`
	DisplayName *string `json:"DisplayName,omitempty"`
}

type UpdateUserRequest struct {
	Email       *string `json:"Email,omitempty"`
	DisplayName *string `json:"DisplayName,omitempty"`
}

func (c *GatekeeperClient) CreateUser(req CreateUserRequest) (*User, error) {
	resp, err := c.doRequest("POST", "/api/v1/users", req)
	if err != nil { return nil, err }
	var result User
	return &result, c.handleResponse(resp, &result)
}

func (c *GatekeeperClient) GetUser(id string) (*User, error) {
	resp, err := c.doRequest("GET", fmt.Sprintf("/api/v1/users/%s", id), nil)
	if err != nil { return nil, err }
	var result User
	return &result, c.handleResponse(resp, &result)
}

func (c *GatekeeperClient) UpdateUser(id string, req UpdateUserRequest) (*User, error) {
	resp, err := c.doRequest("PUT", fmt.Sprintf("/api/v1/users/%s", id), req)
	if err != nil { return nil, err }
	var result User
	return &result, c.handleResponse(resp, &result)
}

func (c *GatekeeperClient) DeleteUser(id string) error {
	resp, err := c.doRequest("DELETE", fmt.Sprintf("/api/v1/users/%s", id), nil)
	if err != nil { return err }
	return c.handleResponse(resp, nil)
}

// IdentityProvider models

type IdentityProvider struct {
	ID                string  `json:"Id"`
	Name              string  `json:"Name"`
	DisplayName       string  `json:"DisplayName"`
	ProviderType      string  `json:"ProviderType"`
	IsActive          bool    `json:"IsActive"`
	IsAutoLinkEnabled bool    `json:"IsAutoLinkEnabled"`
	Configuration     string  `json:"Configuration"`
	ClaimMappings     *string `json:"ClaimMappings"`
}

type CreateIdentityProviderRequest struct {
	Name              string  `json:"Name"`
	DisplayName       *string `json:"DisplayName,omitempty"`
	ProviderType      string  `json:"ProviderType"`
	IsAutoLinkEnabled bool    `json:"IsAutoLinkEnabled"`
	Configuration     string  `json:"Configuration"`
	ClaimMappings     *string `json:"ClaimMappings,omitempty"`
}

type UpdateIdentityProviderRequest struct {
	DisplayName       *string `json:"DisplayName,omitempty"`
	IsAutoLinkEnabled *bool   `json:"IsAutoLinkEnabled,omitempty"`
	Configuration     *string `json:"Configuration,omitempty"`
	ClaimMappings     *string `json:"ClaimMappings,omitempty"`
}

func (c *GatekeeperClient) CreateIdentityProvider(req CreateIdentityProviderRequest) (*IdentityProvider, error) {
	resp, err := c.doRequest("POST", "/api/v1/identity-providers", req)
	if err != nil { return nil, err }
	var result IdentityProvider
	return &result, c.handleResponse(resp, &result)
}

func (c *GatekeeperClient) GetIdentityProvider(id string) (*IdentityProvider, error) {
	resp, err := c.doRequest("GET", fmt.Sprintf("/api/v1/identity-providers/%s", id), nil)
	if err != nil { return nil, err }
	var result IdentityProvider
	return &result, c.handleResponse(resp, &result)
}

func (c *GatekeeperClient) UpdateIdentityProvider(id string, req UpdateIdentityProviderRequest) (*IdentityProvider, error) {
	resp, err := c.doRequest("PUT", fmt.Sprintf("/api/v1/identity-providers/%s", id), req)
	if err != nil { return nil, err }
	var result IdentityProvider
	return &result, c.handleResponse(resp, &result)
}

func (c *GatekeeperClient) DeleteIdentityProvider(id string) error {
	resp, err := c.doRequest("DELETE", fmt.Sprintf("/api/v1/identity-providers/%s", id), nil)
	if err != nil { return err }
	return c.handleResponse(resp, nil)
}
