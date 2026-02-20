package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// GatekeeperUserSpec defines the desired state of a Gatekeeper user.
type GatekeeperUserSpec struct {
	// Username is the unique username.
	Username string `json:"username"`

	// Email is the user's email address.
	Email string `json:"email"`

	// DisplayName is the user's display name.
	// +optional
	DisplayName *string `json:"displayName,omitempty"`

	// PasswordSecretRef is the name of the Kubernetes Secret containing the user's password.
	// The Secret must have a key named "password".
	// +optional
	PasswordSecretRef *string `json:"passwordSecretRef,omitempty"`
}

// GatekeeperUserStatus defines the observed state of GatekeeperUser.
type GatekeeperUserStatus struct {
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
// +kubebuilder:printcolumn:name="Username",type=string,JSONPath=`.spec.username`
// +kubebuilder:printcolumn:name="Email",type=string,JSONPath=`.spec.email`
// +kubebuilder:printcolumn:name="Age",type="date",JSONPath=".metadata.creationTimestamp"

// GatekeeperUser is the Schema for the gatekeeperusers API.
type GatekeeperUser struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   GatekeeperUserSpec   `json:"spec,omitempty"`
	Status GatekeeperUserStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// GatekeeperUserList contains a list of GatekeeperUser.
type GatekeeperUserList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []GatekeeperUser `json:"items"`
}

func init() {
	SchemeBuilder.Register(&GatekeeperUser{}, &GatekeeperUserList{})
}
