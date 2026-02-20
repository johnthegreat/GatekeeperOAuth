package client

import "fmt"

func (c *GatekeeperClient) CreateUser(req CreateUserRequest) (*User, error) {
	resp, err := c.doRequest("POST", "/api/v1/users", req)
	if err != nil {
		return nil, err
	}
	var result User
	if err := c.handleResponse(resp, &result); err != nil {
		return nil, fmt.Errorf("create user: %w", err)
	}
	return &result, nil
}

func (c *GatekeeperClient) GetUser(id string) (*User, error) {
	resp, err := c.doRequest("GET", fmt.Sprintf("/api/v1/users/%s", id), nil)
	if err != nil {
		return nil, err
	}
	var result User
	if err := c.handleResponse(resp, &result); err != nil {
		return nil, fmt.Errorf("get user: %w", err)
	}
	return &result, nil
}

func (c *GatekeeperClient) UpdateUser(id string, req UpdateUserRequest) (*User, error) {
	resp, err := c.doRequest("PUT", fmt.Sprintf("/api/v1/users/%s", id), req)
	if err != nil {
		return nil, err
	}
	var result User
	if err := c.handleResponse(resp, &result); err != nil {
		return nil, fmt.Errorf("update user: %w", err)
	}
	return &result, nil
}

func (c *GatekeeperClient) DeleteUser(id string) error {
	resp, err := c.doRequest("DELETE", fmt.Sprintf("/api/v1/users/%s", id), nil)
	if err != nil {
		return err
	}
	return c.handleResponse(resp, nil)
}
