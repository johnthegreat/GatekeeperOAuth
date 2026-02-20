package client

import "fmt"

func (c *GatekeeperClient) CreateScope(req CreateScopeRequest) (*Scope, error) {
	resp, err := c.doRequest("POST", "/api/v1/scopes", req)
	if err != nil {
		return nil, err
	}
	var result Scope
	if err := c.handleResponse(resp, &result); err != nil {
		return nil, fmt.Errorf("create scope: %w", err)
	}
	return &result, nil
}

func (c *GatekeeperClient) GetScope(id string) (*Scope, error) {
	resp, err := c.doRequest("GET", fmt.Sprintf("/api/v1/scopes/%s", id), nil)
	if err != nil {
		return nil, err
	}
	var result Scope
	if err := c.handleResponse(resp, &result); err != nil {
		return nil, fmt.Errorf("get scope: %w", err)
	}
	return &result, nil
}

func (c *GatekeeperClient) UpdateScope(id string, req UpdateScopeRequest) (*Scope, error) {
	resp, err := c.doRequest("PUT", fmt.Sprintf("/api/v1/scopes/%s", id), req)
	if err != nil {
		return nil, err
	}
	var result Scope
	if err := c.handleResponse(resp, &result); err != nil {
		return nil, fmt.Errorf("update scope: %w", err)
	}
	return &result, nil
}

func (c *GatekeeperClient) DeleteScope(id string) error {
	resp, err := c.doRequest("DELETE", fmt.Sprintf("/api/v1/scopes/%s", id), nil)
	if err != nil {
		return err
	}
	return c.handleResponse(resp, nil)
}
