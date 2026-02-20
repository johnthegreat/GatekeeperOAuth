package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// GatekeeperClientSpec defines the desired state of a Gatekeeper OAuth client.
type GatekeeperClientSpec struct {
	// ClientName is the display name of the client.
	ClientName string `json:"clientName"`

	// ClientType is the type of client (Confidential, Public).
	// +kubebuilder:validation:Enum=Confidential;Public
	ClientType string `json:"clientType"`

	// RequireClientSecret indicates whether a client secret is required.
	// +optional
	RequireClientSecret *bool `json:"requireClientSecret,omitempty"`

	// RequirePkce indicates whether PKCE is required.
	// +optional
	RequirePkce *bool `json:"requirePkce,omitempty"`

	// AllowedGrantTypes is the list of allowed OAuth grant types.
	// +optional
	AllowedGrantTypes []string `json:"allowedGrantTypes,omitempty"`

	// AccessTokenLifetimeSeconds is the access token lifetime in seconds.
	// +optional
	// +kubebuilder:default=300
	AccessTokenLifetimeSeconds *int `json:"accessTokenLifetimeSeconds,omitempty"`

	// Description is a human-readable description.
	// +optional
	Description *string `json:"description,omitempty"`

	// SecretRef is the name of the Kubernetes Secret to store the client secret.
	// +optional
	SecretRef *string `json:"secretRef,omitempty"`
}

// GatekeeperClientStatus defines the observed state of GatekeeperClient.
type GatekeeperClientStatus struct {
	// ID is the Gatekeeper-assigned unique identifier.
	// +optional
	ID string `json:"id,omitempty"`

	// ClientID is the OAuth client_id.
	// +optional
	ClientID string `json:"clientId,omitempty"`

	// IsActive indicates whether the client is active.
	// +optional
	IsActive bool `json:"isActive,omitempty"`

	// Conditions represent the latest available observations of the resource's state.
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// LastSyncedAt is the last time the resource was synced with the API.
	// +optional
	LastSyncedAt *metav1.Time `json:"lastSyncedAt,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Client ID",type=string,JSONPath=`.status.clientId`
// +kubebuilder:printcolumn:name="Active",type=boolean,JSONPath=`.status.isActive`
// +kubebuilder:printcolumn:name="Age",type="date",JSONPath=".metadata.creationTimestamp"

// GatekeeperClient is the Schema for the gatekeeperclients API.
type GatekeeperClient struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   GatekeeperClientSpec   `json:"spec,omitempty"`
	Status GatekeeperClientStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// GatekeeperClientList contains a list of GatekeeperClient.
type GatekeeperClientList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []GatekeeperClient `json:"items"`
}

func init() {
	SchemeBuilder.Register(&GatekeeperClient{}, &GatekeeperClientList{})
}
