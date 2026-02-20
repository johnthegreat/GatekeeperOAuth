package controller

import (
	"context"
	"errors"
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	ctrlclient "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/log"

	gatekeeperv1alpha1 "github.com/gatekeeper-oauth/operator-gatekeeper/api/v1alpha1"
	"github.com/gatekeeper-oauth/operator-gatekeeper/internal/client"
)

const (
	clientFinalizer = "gatekeeper.io/cleanup"
	requeueInterval = 60 * time.Second
)

// GatekeeperClientReconciler reconciles a GatekeeperClient object.
type GatekeeperClientReconciler struct {
	ctrlclient.Client
	Scheme    *runtime.Scheme
	APIClient *client.GatekeeperClient
}

func NewGatekeeperClientReconciler(c ctrlclient.Client, s *runtime.Scheme, api *client.GatekeeperClient) *GatekeeperClientReconciler {
	return &GatekeeperClientReconciler{Client: c, Scheme: s, APIClient: api}
}

func (r *GatekeeperClientReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := log.FromContext(ctx)

	var cr gatekeeperv1alpha1.GatekeeperClient
	if err := r.Get(ctx, req.NamespacedName, &cr); err != nil {
		if apierrors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	// Handle deletion
	if !cr.DeletionTimestamp.IsZero() {
		if controllerutil.ContainsFinalizer(&cr, clientFinalizer) {
			if cr.Status.ID != "" {
				if err := r.APIClient.DeleteClient(cr.Status.ID); err != nil && !errors.Is(err, client.ErrNotFound) {
					logger.Error(err, "failed to delete client from API")
					return ctrl.Result{RequeueAfter: 10 * time.Second}, nil
				}
			}
			controllerutil.RemoveFinalizer(&cr, clientFinalizer)
			if err := r.Update(ctx, &cr); err != nil {
				return ctrl.Result{}, err
			}
		}
		return ctrl.Result{}, nil
	}

	// Add finalizer
	if !controllerutil.ContainsFinalizer(&cr, clientFinalizer) {
		controllerutil.AddFinalizer(&cr, clientFinalizer)
		if err := r.Update(ctx, &cr); err != nil {
			return ctrl.Result{}, err
		}
	}

	// CREATE
	if cr.Status.ID == "" {
		createReq := client.CreateClientRequest{
			ClientName: cr.Spec.ClientName,
			ClientType: cr.Spec.ClientType,
		}
		if cr.Spec.RequireClientSecret != nil {
			createReq.RequireClientSecret = *cr.Spec.RequireClientSecret
		}
		if cr.Spec.RequirePkce != nil {
			createReq.RequirePkce = *cr.Spec.RequirePkce
		}
		if cr.Spec.AllowedGrantTypes != nil {
			createReq.AllowedGrantTypes = cr.Spec.AllowedGrantTypes
		}
		if cr.Spec.AccessTokenLifetimeSeconds != nil {
			createReq.AccessTokenLifetimeSeconds = cr.Spec.AccessTokenLifetimeSeconds
		}
		if cr.Spec.Description != nil {
			createReq.Description = cr.Spec.Description
		}

		resp, err := r.APIClient.CreateClient(createReq)
		if err != nil {
			meta.SetStatusCondition(&cr.Status.Conditions, metav1.Condition{
				Type:    "Ready",
				Status:  metav1.ConditionFalse,
				Reason:  "CreateFailed",
				Message: err.Error(),
			})
			r.Status().Update(ctx, &cr)
			return ctrl.Result{RequeueAfter: 30 * time.Second}, nil
		}

		// Store secret in K8s Secret
		secretName := cr.Name + "-credentials"
		if cr.Spec.SecretRef != nil {
			secretName = *cr.Spec.SecretRef
		}
		secret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:      secretName,
				Namespace: cr.Namespace,
			},
			Type: corev1.SecretTypeOpaque,
			StringData: map[string]string{
				"client_id":     resp.Client.ClientID,
				"client_secret": resp.Secret,
			},
		}
		if err := controllerutil.SetControllerReference(&cr, secret, r.Scheme); err != nil {
			logger.Error(err, "failed to set owner reference on secret")
		}
		// Create or update the secret
		existingSecret := &corev1.Secret{}
		if err := r.Get(ctx, types.NamespacedName{Name: secretName, Namespace: cr.Namespace}, existingSecret); err != nil {
			if apierrors.IsNotFound(err) {
				if err := r.Create(ctx, secret); err != nil {
					logger.Error(err, "failed to create secret")
				}
			}
		}

		now := metav1.Now()
		cr.Status.ID = resp.Client.ID
		cr.Status.ClientID = resp.Client.ClientID
		cr.Status.IsActive = resp.Client.IsActive
		cr.Status.LastSyncedAt = &now
		meta.SetStatusCondition(&cr.Status.Conditions, metav1.Condition{
			Type:    "Ready",
			Status:  metav1.ConditionTrue,
			Reason:  "Created",
			Message: "Client created successfully",
		})
		meta.SetStatusCondition(&cr.Status.Conditions, metav1.Condition{
			Type:    "Synced",
			Status:  metav1.ConditionTrue,
			Reason:  "Synced",
			Message: "Resource synced with API",
		})
		if err := r.Status().Update(ctx, &cr); err != nil {
			return ctrl.Result{}, err
		}

		logger.Info("created client", "id", resp.Client.ID, "clientId", resp.Client.ClientID)
		return ctrl.Result{RequeueAfter: requeueInterval}, nil
	}

	// READ + drift detection
	existing, err := r.APIClient.GetClient(cr.Status.ID)
	if err != nil {
		if errors.Is(err, client.ErrNotFound) {
			cr.Status.ID = ""
			cr.Status.ClientID = ""
			meta.SetStatusCondition(&cr.Status.Conditions, metav1.Condition{
				Type:    "Synced",
				Status:  metav1.ConditionFalse,
				Reason:  "NotFound",
				Message: "Resource no longer exists in API, will recreate",
			})
			r.Status().Update(ctx, &cr)
			return ctrl.Result{Requeue: true}, nil
		}
		meta.SetStatusCondition(&cr.Status.Conditions, metav1.Condition{
			Type:    "Synced",
			Status:  metav1.ConditionFalse,
			Reason:  "ReadFailed",
			Message: err.Error(),
		})
		r.Status().Update(ctx, &cr)
		return ctrl.Result{RequeueAfter: 30 * time.Second}, nil
	}

	// UPDATE if drifted
	needsUpdate := false
	updateReq := client.UpdateClientRequest{}

	if existing.ClientName != cr.Spec.ClientName {
		updateReq.ClientName = &cr.Spec.ClientName
		needsUpdate = true
	}
	if cr.Spec.Description != nil && (existing.Description == nil || *existing.Description != *cr.Spec.Description) {
		updateReq.Description = cr.Spec.Description
		needsUpdate = true
	}
	if cr.Spec.AccessTokenLifetimeSeconds != nil && existing.AccessTokenLifetimeSeconds != *cr.Spec.AccessTokenLifetimeSeconds {
		updateReq.AccessTokenLifetimeSeconds = cr.Spec.AccessTokenLifetimeSeconds
		needsUpdate = true
	}

	if needsUpdate {
		_, err := r.APIClient.UpdateClient(cr.Status.ID, updateReq)
		if err != nil {
			meta.SetStatusCondition(&cr.Status.Conditions, metav1.Condition{
				Type:    "Synced",
				Status:  metav1.ConditionFalse,
				Reason:  "UpdateFailed",
				Message: err.Error(),
			})
			r.Status().Update(ctx, &cr)
			return ctrl.Result{RequeueAfter: 30 * time.Second}, nil
		}
		logger.Info("updated client", "id", cr.Status.ID)
	}

	now := metav1.Now()
	cr.Status.IsActive = existing.IsActive
	cr.Status.LastSyncedAt = &now
	meta.SetStatusCondition(&cr.Status.Conditions, metav1.Condition{
		Type:    "Ready",
		Status:  metav1.ConditionTrue,
		Reason:  "Synced",
		Message: fmt.Sprintf("Client %s synced", cr.Status.ClientID),
	})
	meta.SetStatusCondition(&cr.Status.Conditions, metav1.Condition{
		Type:    "Synced",
		Status:  metav1.ConditionTrue,
		Reason:  "Synced",
		Message: "Resource synced with API",
	})
	if err := r.Status().Update(ctx, &cr); err != nil {
		return ctrl.Result{}, err
	}

	return ctrl.Result{RequeueAfter: requeueInterval}, nil
}

func (r *GatekeeperClientReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&gatekeeperv1alpha1.GatekeeperClient{}).
		Owns(&corev1.Secret{}).
		Complete(r)
}
