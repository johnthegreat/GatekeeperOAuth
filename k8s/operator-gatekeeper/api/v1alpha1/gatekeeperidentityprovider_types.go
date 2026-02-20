package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// GatekeeperIdentityProviderSpec defines the desired state of an identity provider.
type GatekeeperIdentityProviderSpec struct {
	// Name is the identity provider name.
	Name string `json:"name"`

	// DisplayName is the human-readable name.
	// +optional
	DisplayName *string `json:"displayName,omitempty"`

	// ProviderType is the type of identity provider.
	// +kubebuilder:validation:Enum=Oidc;Saml;Google;GitHub;Facebook;Microsoft;LinkedIn;Apple
	ProviderType string `json:"providerType"`

	// IsAutoLinkEnabled enables automatic account linking.
	// +optional
	IsAutoLinkEnabled *bool `json:"isAutoLinkEnabled,omitempty"`

	// ConfigurationSecretRef references a Secret containing the IdP configuration JSON.
	// The Secret must have a key named "configuration".
	// +optional
	ConfigurationSecretRef *string `json:"configurationSecretRef,omitempty"`

	// ClaimMappings is a JSON blob defining claim mappings.
	// +optional
	ClaimMappings *string `json:"claimMappings,omitempty"`
}

// GatekeeperIdentityProviderStatus defines the observed state.
type GatekeeperIdentityProviderStatus struct {
	// ID is the Gatekeeper-assigned unique identifier.
	// +optional
	ID string `json:"id,omitempty"`

	// Conditions represent the latest available observations of the resource's state.
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// LastSyncedAt is the last time the resource was synced with the API.
	// +optional
	LastSyncedAt *metav1.Time `json:"lastSyncedAt,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Provider Type",type=string,JSONPath=`.spec.providerType`
// +kubebuilder:printcolumn:name="Age",type="date",JSONPath=".metadata.creationTimestamp"

// GatekeeperIdentityProvider is the Schema for the gatekeeperidentityproviders API.
type GatekeeperIdentityProvider struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   GatekeeperIdentityProviderSpec   `json:"spec,omitempty"`
	Status GatekeeperIdentityProviderStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// GatekeeperIdentityProviderList contains a list of GatekeeperIdentityProvider.
type GatekeeperIdentityProviderList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []GatekeeperIdentityProvider `json:"items"`
}

func init() {
	SchemeBuilder.Register(&GatekeeperIdentityProvider{}, &GatekeeperIdentityProviderList{})
}
