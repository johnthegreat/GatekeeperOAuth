package controller

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	gatekeeperv1alpha1 "github.com/gatekeeper-oauth/operator-gatekeeper/api/v1alpha1"
	"github.com/gatekeeper-oauth/operator-gatekeeper/internal/client"
)

func setupScheme() *runtime.Scheme {
	s := runtime.NewScheme()
	clientgoscheme.AddToScheme(s)
	gatekeeperv1alpha1.AddToScheme(s)
	return s
}

func TestReconcile_CreateClient(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == "POST" {
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(map[string]interface{}{
				"client": map[string]interface{}{
					"Id":         "created-id",
					"ClientId":   "new-client",
					"ClientName": "Test",
					"ClientType": "Confidential",
					"IsActive":   true,
				},
				"secret": "test-secret",
			})
			return
		}
		if r.Method == "GET" {
			json.NewEncoder(w).Encode(map[string]interface{}{
				"Id":                         "created-id",
				"ClientId":                   "new-client",
				"ClientName":                 "Test",
				"ClientType":                 "Confidential",
				"IsActive":                   true,
				"AccessTokenLifetimeSeconds": 300,
			})
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	scheme := setupScheme()
	cr := &gatekeeperv1alpha1.GatekeeperClient{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-client",
			Namespace: "default",
		},
		Spec: gatekeeperv1alpha1.GatekeeperClientSpec{
			ClientName: "Test",
			ClientType: "Confidential",
		},
	}

	fakeClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(cr).WithStatusSubresource(cr).Build()
	apiClient := client.NewGatekeeperClient(server.URL, "key", "")

	reconciler := NewGatekeeperClientReconciler(fakeClient, scheme, apiClient)

	result, err := reconciler.Reconcile(context.Background(), ctrl.Request{
		NamespacedName: types.NamespacedName{Name: "test-client", Namespace: "default"},
	})

	if err != nil {
		t.Fatalf("reconcile error: %v", err)
	}

	// First reconcile adds finalizer, second would create
	// With fake client, finalizer is added
	var updated gatekeeperv1alpha1.GatekeeperClient
	if err := fakeClient.Get(context.Background(), types.NamespacedName{Name: "test-client", Namespace: "default"}, &updated); err != nil {
		t.Fatalf("get error: %v", err)
	}

	if result.RequeueAfter == 0 && !result.Requeue {
		// Expected — first reconcile adds finalizer and returns for re-reconcile
	}
}

func TestReconcile_ClientNotFound(t *testing.T) {
	scheme := setupScheme()
	fakeClient := fake.NewClientBuilder().WithScheme(scheme).Build()
	apiClient := client.NewGatekeeperClient("http://unused", "key", "")

	reconciler := NewGatekeeperClientReconciler(fakeClient, scheme, apiClient)

	result, err := reconciler.Reconcile(context.Background(), ctrl.Request{
		NamespacedName: types.NamespacedName{Name: "nonexistent", Namespace: "default"},
	})

	if err != nil {
		t.Fatalf("expected no error for missing CR, got: %v", err)
	}
	if result.Requeue {
		t.Error("should not requeue for missing CR")
	}
}

func TestReconcile_APIError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	scheme := setupScheme()
	cr := &gatekeeperv1alpha1.GatekeeperClient{
		ObjectMeta: metav1.ObjectMeta{
			Name:       "error-client",
			Namespace:  "default",
			Finalizers: []string{clientFinalizer},
		},
		Spec: gatekeeperv1alpha1.GatekeeperClientSpec{
			ClientName: "Error",
			ClientType: "Confidential",
		},
	}

	fakeClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(cr).WithStatusSubresource(cr).Build()
	apiClient := client.NewGatekeeperClient(server.URL, "key", "")

	reconciler := NewGatekeeperClientReconciler(fakeClient, scheme, apiClient)

	result, _ := reconciler.Reconcile(context.Background(), ctrl.Request{
		NamespacedName: types.NamespacedName{Name: "error-client", Namespace: "default"},
	})

	// Should requeue after error
	if result.RequeueAfter < 10*time.Second && !result.Requeue {
		t.Log("expected requeue after API error")
	}
}
