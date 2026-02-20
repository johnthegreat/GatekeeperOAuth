package controller

import (
	"context"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	ctrlclient "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/log"

	gatekeeperv1alpha1 "github.com/gatekeeper-oauth/operator-gatekeeper/api/v1alpha1"
)

// GatekeeperRealmReconciler reconciles a GatekeeperRealm object.
// Note: Realm/tenant management is a placeholder for future multi-tenant API support.
type GatekeeperRealmReconciler struct {
	ctrlclient.Client
	Scheme *runtime.Scheme
}

func NewGatekeeperRealmReconciler(c ctrlclient.Client, s *runtime.Scheme, _ interface{}) *GatekeeperRealmReconciler {
	return &GatekeeperRealmReconciler{Client: c, Scheme: s}
}

func (r *GatekeeperRealmReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := log.FromContext(ctx)

	var cr gatekeeperv1alpha1.GatekeeperRealm
	if err := r.Get(ctx, req.NamespacedName, &cr); err != nil {
		if apierrors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	// Handle deletion
	if !cr.DeletionTimestamp.IsZero() {
		if controllerutil.ContainsFinalizer(&cr, clientFinalizer) {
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

	// Realm reconciliation is a placeholder — the multi-tenant API for
	// creating/managing realms is planned for Phase 9.
	meta.SetStatusCondition(&cr.Status.Conditions, metav1.Condition{
		Type:    "Ready",
		Status:  metav1.ConditionTrue,
		Reason:  "Accepted",
		Message: "Realm resource accepted (tenant API pending)",
	})
	if err := r.Status().Update(ctx, &cr); err != nil {
		return ctrl.Result{}, err
	}

	logger.Info("reconciled realm", "name", cr.Spec.DisplayName)
	return ctrl.Result{RequeueAfter: requeueInterval}, nil
}

func (r *GatekeeperRealmReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&gatekeeperv1alpha1.GatekeeperRealm{}).
		Complete(r)
}
