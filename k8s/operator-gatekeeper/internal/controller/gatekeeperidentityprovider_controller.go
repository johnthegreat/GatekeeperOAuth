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

// GatekeeperIdentityProviderReconciler reconciles a GatekeeperIdentityProvider object.
type GatekeeperIdentityProviderReconciler struct {
	ctrlclient.Client
	Scheme    *runtime.Scheme
	APIClient *client.GatekeeperClient
}

func NewGatekeeperIdentityProviderReconciler(c ctrlclient.Client, s *runtime.Scheme, api *client.GatekeeperClient) *GatekeeperIdentityProviderReconciler {
	return &GatekeeperIdentityProviderReconciler{Client: c, Scheme: s, APIClient: api}
}

func (r *GatekeeperIdentityProviderReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := log.FromContext(ctx)

	var cr gatekeeperv1alpha1.GatekeeperIdentityProvider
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
				if err := r.APIClient.DeleteIdentityProvider(cr.Status.ID); err != nil && !errors.Is(err, client.ErrNotFound) {
					logger.Error(err, "failed to delete identity provider from API")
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
		createReq := client.CreateIdentityProviderRequest{
			Name:         cr.Spec.Name,
			ProviderType: cr.Spec.ProviderType,
		}
		if cr.Spec.DisplayName != nil {
			createReq.DisplayName = cr.Spec.DisplayName
		}
		if cr.Spec.IsAutoLinkEnabled != nil {
			createReq.IsAutoLinkEnabled = *cr.Spec.IsAutoLinkEnabled
		}
		if cr.Spec.ClaimMappings != nil {
			createReq.ClaimMappings = cr.Spec.ClaimMappings
		}

		// Read configuration from Secret
		if cr.Spec.ConfigurationSecretRef != nil {
			var cfgSecret corev1.Secret
			if err := r.Get(ctx, types.NamespacedName{Name: *cr.Spec.ConfigurationSecretRef, Namespace: cr.Namespace}, &cfgSecret); err != nil {
				meta.SetStatusCondition(&cr.Status.Conditions, metav1.Condition{
					Type:    "Ready",
					Status:  metav1.ConditionFalse,
					Reason:  "SecretNotFound",
					Message: fmt.Sprintf("configuration secret %s not found", *cr.Spec.ConfigurationSecretRef),
				})
				r.Status().Update(ctx, &cr)
				return ctrl.Result{RequeueAfter: 30 * time.Second}, nil
			}
			cfg, ok := cfgSecret.Data["configuration"]
			if !ok {
				meta.SetStatusCondition(&cr.Status.Conditions, metav1.Condition{
					Type:    "Ready",
					Status:  metav1.ConditionFalse,
					Reason:  "SecretKeyMissing",
					Message: "configuration secret missing 'configuration' key",
				})
				r.Status().Update(ctx, &cr)
				return ctrl.Result{RequeueAfter: 30 * time.Second}, nil
			}
			createReq.Configuration = string(cfg)
		} else {
			createReq.Configuration = "{}"
		}

		result, err := r.APIClient.CreateIdentityProvider(createReq)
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

		now := metav1.Now()
		cr.Status.ID = result.ID
		cr.Status.LastSyncedAt = &now
		meta.SetStatusCondition(&cr.Status.Conditions, metav1.Condition{
			Type:    "Ready",
			Status:  metav1.ConditionTrue,
			Reason:  "Created",
			Message: "Identity provider created successfully",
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

		logger.Info("created identity provider", "id", result.ID)
		return ctrl.Result{RequeueAfter: requeueInterval}, nil
	}

	// READ + drift detection
	existing, err := r.APIClient.GetIdentityProvider(cr.Status.ID)
	if err != nil {
		if errors.Is(err, client.ErrNotFound) {
			cr.Status.ID = ""
			meta.SetStatusCondition(&cr.Status.Conditions, metav1.Condition{
				Type:    "Synced",
				Status:  metav1.ConditionFalse,
				Reason:  "NotFound",
				Message: "Resource no longer exists in API, will recreate",
			})
			r.Status().Update(ctx, &cr)
			return ctrl.Result{Requeue: true}, nil
		}
		return ctrl.Result{RequeueAfter: 30 * time.Second}, nil
	}

	needsUpdate := false
	updateReq := client.UpdateIdentityProviderRequest{}

	if cr.Spec.DisplayName != nil && existing.DisplayName != *cr.Spec.DisplayName {
		updateReq.DisplayName = cr.Spec.DisplayName
		needsUpdate = true
	}
	if cr.Spec.IsAutoLinkEnabled != nil && existing.IsAutoLinkEnabled != *cr.Spec.IsAutoLinkEnabled {
		updateReq.IsAutoLinkEnabled = cr.Spec.IsAutoLinkEnabled
		needsUpdate = true
	}
	if cr.Spec.ClaimMappings != nil && (existing.ClaimMappings == nil || *existing.ClaimMappings != *cr.Spec.ClaimMappings) {
		updateReq.ClaimMappings = cr.Spec.ClaimMappings
		needsUpdate = true
	}

	if needsUpdate {
		if _, err := r.APIClient.UpdateIdentityProvider(cr.Status.ID, updateReq); err != nil {
			meta.SetStatusCondition(&cr.Status.Conditions, metav1.Condition{
				Type:    "Synced",
				Status:  metav1.ConditionFalse,
				Reason:  "UpdateFailed",
				Message: err.Error(),
			})
			r.Status().Update(ctx, &cr)
			return ctrl.Result{RequeueAfter: 30 * time.Second}, nil
		}
		logger.Info("updated identity provider", "id", cr.Status.ID)
	}

	now := metav1.Now()
	cr.Status.LastSyncedAt = &now
	meta.SetStatusCondition(&cr.Status.Conditions, metav1.Condition{
		Type:    "Ready",
		Status:  metav1.ConditionTrue,
		Reason:  "Synced",
		Message: "Identity provider synced",
	})
	meta.SetStatusCondition(&cr.Status.Conditions, metav1.Condition{
		Type:    "Synced",
		Status:  metav1.ConditionTrue,
		Reason:  "Synced",
		Message: "Resource synced with API",
	})
	r.Status().Update(ctx, &cr)
	return ctrl.Result{RequeueAfter: requeueInterval}, nil
}

func (r *GatekeeperIdentityProviderReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&gatekeeperv1alpha1.GatekeeperIdentityProvider{}).
		Complete(r)
}
