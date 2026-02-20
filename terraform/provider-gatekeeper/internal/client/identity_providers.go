package client

import "fmt"

func (c *GatekeeperClient) CreateIdentityProvider(req CreateIdentityProviderRequest) (*IdentityProvider, error) {
	resp, err := c.doRequest("POST", "/api/v1/identity-providers", req)
	if err != nil {
		return nil, err
	}
	var result IdentityProvider
	if err := c.handleResponse(resp, &result); err != nil {
		return nil, fmt.Errorf("create identity provider: %w", err)
	}
	return &result, nil
}

func (c *GatekeeperClient) GetIdentityProvider(id string) (*IdentityProvider, error) {
	resp, err := c.doRequest("GET", fmt.Sprintf("/api/v1/identity-providers/%s", id), nil)
	if err != nil {
		return nil, err
	}
	var result IdentityProvider
	if err := c.handleResponse(resp, &result); err != nil {
		return nil, fmt.Errorf("get identity provider: %w", err)
	}
	return &result, nil
}

func (c *GatekeeperClient) UpdateIdentityProvider(id string, req UpdateIdentityProviderRequest) (*IdentityProvider, error) {
	resp, err := c.doRequest("PUT", fmt.Sprintf("/api/v1/identity-providers/%s", id), req)
	if err != nil {
		return nil, err
	}
	var result IdentityProvider
	if err := c.handleResponse(resp, &result); err != nil {
		return nil, fmt.Errorf("update identity provider: %w", err)
	}
	return &result, nil
}

func (c *GatekeeperClient) DeleteIdentityProvider(id string) error {
	resp, err := c.doRequest("DELETE", fmt.Sprintf("/api/v1/identity-providers/%s", id), nil)
	if err != nil {
		return err
	}
	return c.handleResponse(resp, nil)
}
