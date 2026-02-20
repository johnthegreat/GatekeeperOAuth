package client

import "fmt"

func (c *GatekeeperClient) CreateClient(req CreateClientRequest) (*CreateClientResponse, error) {
	resp, err := c.doRequest("POST", "/api/v1/clients", req)
	if err != nil {
		return nil, err
	}
	var result CreateClientResponse
	if err := c.handleResponse(resp, &result); err != nil {
		return nil, fmt.Errorf("create client: %w", err)
	}
	return &result, nil
}

func (c *GatekeeperClient) GetClient(id string) (*Client, error) {
	resp, err := c.doRequest("GET", fmt.Sprintf("/api/v1/clients/%s", id), nil)
	if err != nil {
		return nil, err
	}
	var result Client
	if err := c.handleResponse(resp, &result); err != nil {
		return nil, fmt.Errorf("get client: %w", err)
	}
	return &result, nil
}

func (c *GatekeeperClient) UpdateClient(id string, req UpdateClientRequest) (*Client, error) {
	resp, err := c.doRequest("PUT", fmt.Sprintf("/api/v1/clients/%s", id), req)
	if err != nil {
		return nil, err
	}
	var result Client
	if err := c.handleResponse(resp, &result); err != nil {
		return nil, fmt.Errorf("update client: %w", err)
	}
	return &result, nil
}

func (c *GatekeeperClient) DeleteClient(id string) error {
	resp, err := c.doRequest("DELETE", fmt.Sprintf("/api/v1/clients/%s", id), nil)
	if err != nil {
		return err
	}
	return c.handleResponse(resp, nil)
}
