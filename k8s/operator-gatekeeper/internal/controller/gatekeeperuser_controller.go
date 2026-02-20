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

// GatekeeperUserReconciler reconciles a GatekeeperUser object.
type GatekeeperUserReconciler struct {
	ctrlclient.Client
	Scheme    *runtime.Scheme
	APIClient *client.GatekeeperClient
}

func NewGatekeeperUserReconciler(c ctrlclient.Client, s *runtime.Scheme, api *client.GatekeeperClient) *GatekeeperUserReconciler {
	return &GatekeeperUserReconciler{Client: c, Scheme: s, APIClient: api}
}

func (r *GatekeeperUserReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := log.FromContext(ctx)

	var cr gatekeeperv1alpha1.GatekeeperUser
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
				if err := r.APIClient.DeleteUser(cr.Status.ID); err != nil && !errors.Is(err, client.ErrNotFound) {
					logger.Error(err, "failed to delete user from API")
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
		createReq := client.CreateUserRequest{
			Username: cr.Spec.Username,
			Email:    cr.Spec.Email,
		}
		if cr.Spec.DisplayName != nil {
			createReq.DisplayName = cr.Spec.DisplayName
		}

		// Read password from Secret
		if cr.Spec.PasswordSecretRef != nil {
			var pwSecret corev1.Secret
			if err := r.Get(ctx, types.NamespacedName{Name: *cr.Spec.PasswordSecretRef, Namespace: cr.Namespace}, &pwSecret); err != nil {
				meta.SetStatusCondition(&cr.Status.Conditions, metav1.Condition{
					Type:    "Ready",
					Status:  metav1.ConditionFalse,
					Reason:  "SecretNotFound",
					Message: fmt.Sprintf("password secret %s not found", *cr.Spec.PasswordSecretRef),
				})
				r.Status().Update(ctx, &cr)
				return ctrl.Result{RequeueAfter: 30 * time.Second}, nil
			}
			pw, ok := pwSecret.Data["password"]
			if !ok {
				meta.SetStatusCondition(&cr.Status.Conditions, metav1.Condition{
					Type:    "Ready",
					Status:  metav1.ConditionFalse,
					Reason:  "SecretKeyMissing",
					Message: "password secret missing 'password' key",
				})
				r.Status().Update(ctx, &cr)
				return ctrl.Result{RequeueAfter: 30 * time.Second}, nil
			}
			createReq.Password = string(pw)
		} else {
			createReq.Password = "ChangeMe123!"
		}

		result, err := r.APIClient.CreateUser(createReq)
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
			Message: "User created successfully",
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

		logger.Info("created user", "id", result.ID, "username", result.Username)
		return ctrl.Result{RequeueAfter: requeueInterval}, nil
	}

	// READ + drift detection + UPDATE
	existing, err := r.APIClient.GetUser(cr.Status.ID)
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
	updateReq := client.UpdateUserRequest{}

	if existing.Email != cr.Spec.Email {
		updateReq.Email = &cr.Spec.Email
		needsUpdate = true
	}
	if cr.Spec.DisplayName != nil && (existing.DisplayName == nil || *existing.DisplayName != *cr.Spec.DisplayName) {
		updateReq.DisplayName = cr.Spec.DisplayName
		needsUpdate = true
	}

	if needsUpdate {
		if _, err := r.APIClient.UpdateUser(cr.Status.ID, updateReq); err != nil {
			meta.SetStatusCondition(&cr.Status.Conditions, metav1.Condition{
				Type:    "Synced",
				Status:  metav1.ConditionFalse,
				Reason:  "UpdateFailed",
				Message: err.Error(),
			})
			r.Status().Update(ctx, &cr)
			return ctrl.Result{RequeueAfter: 30 * time.Second}, nil
		}
		logger.Info("updated user", "id", cr.Status.ID)
	}

	now := metav1.Now()
	cr.Status.LastSyncedAt = &now
	meta.SetStatusCondition(&cr.Status.Conditions, metav1.Condition{
		Type:    "Ready",
		Status:  metav1.ConditionTrue,
		Reason:  "Synced",
		Message: "User synced",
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

func (r *GatekeeperUserReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&gatekeeperv1alpha1.GatekeeperUser{}).
		Complete(r)
}
