package client

import "time"

// Client represents a Gatekeeper OAuth client.
type Client struct {
	ID                          string    `json:"Id"`
	ClientID                    string    `json:"ClientId"`
	ClientName                  string    `json:"ClientName"`
	ClientType                  string    `json:"ClientType"`
	IsActive                    bool      `json:"IsActive"`
	RequireClientSecret         bool      `json:"RequireClientSecret"`
	RequirePkce                 bool      `json:"RequirePkce"`
	AllowedGrantTypes           []string  `json:"AllowedGrantTypes"`
	AccessTokenLifetimeSeconds  int       `json:"AccessTokenLifetimeSeconds"`
	RefreshTokenLifetimeSeconds *int      `json:"RefreshTokenLifetimeSeconds"`
	AllowOfflineAccess          bool      `json:"AllowOfflineAccess"`
	Description                 *string   `json:"Description"`
	ClientUri                   *string   `json:"ClientUri"`
	LogoUri                     *string   `json:"LogoUri"`
	Scopes                      []string  `json:"Scopes"`
	CreatedAt                   time.Time `json:"CreatedAt"`
	UpdatedAt                   time.Time `json:"UpdatedAt"`
}

// CreateClientRequest is the request body for creating a client.
type CreateClientRequest struct {
	ClientID                    *string  `json:"ClientId,omitempty"`
	ClientName                  string   `json:"ClientName"`
	ClientType                  string   `json:"ClientType"`
	RequireClientSecret         bool     `json:"RequireClientSecret"`
	RequirePkce                 bool     `json:"RequirePkce"`
	AllowedGrantTypes           []string `json:"AllowedGrantTypes,omitempty"`
	AccessTokenLifetimeSeconds  *int     `json:"AccessTokenLifetimeSeconds,omitempty"`
	RefreshTokenLifetimeSeconds *int     `json:"RefreshTokenLifetimeSeconds,omitempty"`
	AllowOfflineAccess          bool     `json:"AllowOfflineAccess"`
	Description                 *string  `json:"Description,omitempty"`
	ClientUri                   *string  `json:"ClientUri,omitempty"`
	LogoUri                     *string  `json:"LogoUri,omitempty"`
}

// CreateClientResponse wraps the created client and its secret.
type CreateClientResponse struct {
	Client Client `json:"client"`
	Secret string `json:"secret"`
}

// UpdateClientRequest is the request body for updating a client.
type UpdateClientRequest struct {
	ClientName                  *string  `json:"ClientName,omitempty"`
	IsActive                    *bool    `json:"IsActive,omitempty"`
	AllowedGrantTypes           []string `json:"AllowedGrantTypes,omitempty"`
	AccessTokenLifetimeSeconds  *int     `json:"AccessTokenLifetimeSeconds,omitempty"`
	RefreshTokenLifetimeSeconds *int     `json:"RefreshTokenLifetimeSeconds,omitempty"`
	AllowOfflineAccess          *bool    `json:"AllowOfflineAccess,omitempty"`
	Description                 *string  `json:"Description,omitempty"`
}

// User represents a Gatekeeper user.
type User struct {
	ID               string     `json:"Id"`
	Username         string     `json:"Username"`
	Email            string     `json:"Email"`
	EmailVerified    bool       `json:"EmailVerified"`
	DisplayName      *string    `json:"DisplayName"`
	Status           string     `json:"Status"`
	IsActive         bool       `json:"IsActive"`
	LastLoginAt      *time.Time `json:"LastLoginAt"`
	FailedLoginCount int        `json:"FailedLoginCount"`
	LockedUntil      *time.Time `json:"LockedUntil"`
	CreatedAt        time.Time  `json:"CreatedAt"`
	UpdatedAt        time.Time  `json:"UpdatedAt"`
}

// CreateUserRequest is the request body for creating a user.
type CreateUserRequest struct {
	Username    string  `json:"Username"`
	Email       string  `json:"Email"`
	Password    string  `json:"Password"`
	DisplayName *string `json:"DisplayName,omitempty"`
	Metadata    *string `json:"Metadata,omitempty"`
}

// UpdateUserRequest is the request body for updating a user.
type UpdateUserRequest struct {
	Email       *string `json:"Email,omitempty"`
	DisplayName *string `json:"DisplayName,omitempty"`
	IsActive    *bool   `json:"IsActive,omitempty"`
	Status      *string `json:"Status,omitempty"`
	Metadata    *string `json:"Metadata,omitempty"`
}

// Role represents a Gatekeeper role.
type Role struct {
	ID          string    `json:"Id"`
	TenantID    string    `json:"TenantId"`
	Name        string    `json:"Name"`
	DisplayName *string   `json:"DisplayName"`
	Description *string   `json:"Description"`
	IsActive    bool      `json:"IsActive"`
	Permissions []string  `json:"Permissions"`
	CreatedAt   time.Time `json:"CreatedAt"`
	UpdatedAt   time.Time `json:"UpdatedAt"`
}

// CreateRoleRequest is the request body for creating a role.
type CreateRoleRequest struct {
	Name        string  `json:"Name"`
	DisplayName *string `json:"DisplayName,omitempty"`
	Description *string `json:"Description,omitempty"`
}

// UpdateRoleRequest is the request body for updating a role.
type UpdateRoleRequest struct {
	Name        *string `json:"Name,omitempty"`
	DisplayName *string `json:"DisplayName,omitempty"`
	Description *string `json:"Description,omitempty"`
	IsActive    *bool   `json:"IsActive,omitempty"`
}

// Scope represents a Gatekeeper scope.
type Scope struct {
	ID          string    `json:"Id"`
	Name        string    `json:"Name"`
	DisplayName string    `json:"DisplayName"`
	Description *string   `json:"Description"`
	IsStandard  bool      `json:"IsStandard"`
	Claims      *string   `json:"Claims"`
	IsActive    bool      `json:"IsActive"`
	CreatedAt   time.Time `json:"CreatedAt"`
	UpdatedAt   time.Time `json:"UpdatedAt"`
}

// CreateScopeRequest is the request body for creating a scope.
type CreateScopeRequest struct {
	Name        string  `json:"Name"`
	DisplayName *string `json:"DisplayName,omitempty"`
	Description *string `json:"Description,omitempty"`
	IsStandard  bool    `json:"IsStandard"`
	Claims      *string `json:"Claims,omitempty"`
}

// UpdateScopeRequest is the request body for updating a scope.
type UpdateScopeRequest struct {
	DisplayName *string `json:"DisplayName,omitempty"`
	Description *string `json:"Description,omitempty"`
	IsActive    *bool   `json:"IsActive,omitempty"`
	Claims      *string `json:"Claims,omitempty"`
}

// IdentityProvider represents a Gatekeeper identity provider.
type IdentityProvider struct {
	ID                string    `json:"Id"`
	TenantID          string    `json:"TenantId"`
	Name              string    `json:"Name"`
	DisplayName       string    `json:"DisplayName"`
	ProviderType      string    `json:"ProviderType"`
	IsActive          bool      `json:"IsActive"`
	IsAutoLinkEnabled bool      `json:"IsAutoLinkEnabled"`
	Configuration     string    `json:"Configuration"`
	ClaimMappings     *string   `json:"ClaimMappings"`
	CreatedAt         time.Time `json:"CreatedAt"`
	UpdatedAt         time.Time `json:"UpdatedAt"`
}

// CreateIdentityProviderRequest is the request body for creating an identity provider.
type CreateIdentityProviderRequest struct {
	Name              string  `json:"Name"`
	DisplayName       *string `json:"DisplayName,omitempty"`
	ProviderType      string  `json:"ProviderType"`
	IsAutoLinkEnabled bool    `json:"IsAutoLinkEnabled"`
	Configuration     string  `json:"Configuration"`
	ClaimMappings     *string `json:"ClaimMappings,omitempty"`
}

// UpdateIdentityProviderRequest is the request body for updating an identity provider.
type UpdateIdentityProviderRequest struct {
	DisplayName       *string `json:"DisplayName,omitempty"`
	IsActive          *bool   `json:"IsActive,omitempty"`
	IsAutoLinkEnabled *bool   `json:"IsAutoLinkEnabled,omitempty"`
	Configuration     *string `json:"Configuration,omitempty"`
	ClaimMappings     *string `json:"ClaimMappings,omitempty"`
}
