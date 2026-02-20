package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// GatekeeperRealmSpec defines the desired state of a Gatekeeper realm (tenant).
type GatekeeperRealmSpec struct {
	// DisplayName is the human-readable name.
	DisplayName string `json:"displayName"`

	// IssuerURL is the OIDC issuer URL for this realm.
	// +optional
	IssuerURL *string `json:"issuerUrl,omitempty"`

	// Settings is a JSON blob of realm-specific settings.
	// +optional
	Settings *string `json:"settings,omitempty"`
}

// GatekeeperRealmStatus defines the observed state of GatekeeperRealm.
type GatekeeperRealmStatus struct {
	// ID is the Gatekeeper-assigned tenant/realm ID.
	// +optional
	ID string `json:"id,omitempty"`

	// Conditions represent the latest available observations of the resource's state.
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Display Name",type=string,JSONPath=`.spec.displayName`
// +kubebuilder:printcolumn:name="Age",type="date",JSONPath=".metadata.creationTimestamp"

// GatekeeperRealm is the Schema for the gatekeeperrealms API.
type GatekeeperRealm struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   GatekeeperRealmSpec   `json:"spec,omitempty"`
	Status GatekeeperRealmStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// GatekeeperRealmList contains a list of GatekeeperRealm.
type GatekeeperRealmList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []GatekeeperRealm `json:"items"`
}

func init() {
	SchemeBuilder.Register(&GatekeeperRealm{}, &GatekeeperRealmList{})
}
