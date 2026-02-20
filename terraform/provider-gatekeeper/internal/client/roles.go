package client

import "fmt"

func (c *GatekeeperClient) CreateRole(req CreateRoleRequest) (*Role, error) {
	resp, err := c.doRequest("POST", "/api/v1/roles", req)
	if err != nil {
		return nil, err
	}
	var result Role
	if err := c.handleResponse(resp, &result); err != nil {
		return nil, fmt.Errorf("create role: %w", err)
	}
	return &result, nil
}

func (c *GatekeeperClient) GetRole(id string) (*Role, error) {
	resp, err := c.doRequest("GET", fmt.Sprintf("/api/v1/roles/%s", id), nil)
	if err != nil {
		return nil, err
	}
	var result Role
	if err := c.handleResponse(resp, &result); err != nil {
		return nil, fmt.Errorf("get role: %w", err)
	}
	return &result, nil
}

func (c *GatekeeperClient) UpdateRole(id string, req UpdateRoleRequest) (*Role, error) {
	resp, err := c.doRequest("PUT", fmt.Sprintf("/api/v1/roles/%s", id), req)
	if err != nil {
		return nil, err
	}
	var result Role
	if err := c.handleResponse(resp, &result); err != nil {
		return nil, fmt.Errorf("update role: %w", err)
	}
	return &result, nil
}

func (c *GatekeeperClient) DeleteRole(id string) error {
	resp, err := c.doRequest("DELETE", fmt.Sprintf("/api/v1/roles/%s", id), nil)
	if err != nil {
		return err
	}
	return c.handleResponse(resp, nil)
}
