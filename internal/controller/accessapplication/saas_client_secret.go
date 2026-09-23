// SPDX-License-Identifier: Apache-2.0
// Copyright 2025-2026 The Cloudflare Operator Authors

package accessapplication

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"reflect"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	apitypes "k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	networkingv1alpha2 "github.com/StringKe/cloudflare-operator/api/v1alpha2"
	"github.com/StringKe/cloudflare-operator/internal/clients/cf"
)

const (
	// ConditionClientSecretSynced reports whether the OIDC client credentials
	// requested by spec.saasApp.clientSecretRef are stored in their Secret.
	ConditionClientSecretSynced = "ClientSecretSynced"

	// ReasonClientSecretStored means the Secret holds this application's credentials.
	ReasonClientSecretStored = "Stored"
	// ReasonClientSecretNotReturned means Cloudflare created an application
	// without returning its client secret, so re-minting cannot help. The
	// operator stops re-minting until the spec changes (generation bump).
	ReasonClientSecretNotReturned = "NotReturnedByCloudflare"

	// AnnotationApplicationID records which Cloudflare application the stored
	// credentials belong to.
	AnnotationApplicationID = "cloudflare-operator.io/application-id"

	defaultClientIDKey     = "client-id"
	defaultClientSecretKey = "client-secret"
	defaultIssuerKey       = "issuer"
)

// errClientSecretNotReturned is returned when a freshly created application
// came back without a client secret.
var errClientSecretNotReturned = errors.New(
	"cloudflare did not return the OIDC client secret for a newly created application")

// saasSecretAPI is the subset of the Cloudflare client used to keep OIDC
// client credentials in sync.
type saasSecretAPI interface {
	CreateAccessApplication(ctx context.Context, params cf.AccessApplicationParams) (*cf.AccessApplicationResult, error)
	DeleteAccessApplication(ctx context.Context, applicationID string) error
}

// wantsClientSecret reports whether the application asks for its OIDC client
// credentials to be written to a Secret.
func wantsClientSecret(app *networkingv1alpha2.AccessApplication) bool {
	return app.Spec.SaasApp != nil &&
		app.Spec.SaasApp.AuthType == "oidc" &&
		app.Spec.SaasApp.ClientSecretRef != nil
}

// secretKeys resolves the Secret keys, applying defaults.
func secretKeys(ref *networkingv1alpha2.SaasClientSecretRef) (clientIDKey, clientSecretKey, issuerKey string) {
	clientIDKey, clientSecretKey, issuerKey = ref.ClientIDKey, ref.ClientSecretKey, ref.IssuerKey
	if clientIDKey == "" {
		clientIDKey = defaultClientIDKey
	}
	if clientSecretKey == "" {
		clientSecretKey = defaultClientSecretKey
	}
	if issuerKey == "" {
		issuerKey = defaultIssuerKey
	}
	return clientIDKey, clientSecretKey, issuerKey
}

// oidcIssuer builds the Cloudflare Access OIDC issuer URL for a client.
func oidcIssuer(authDomain, clientID string) string {
	return fmt.Sprintf("https://%s/cdn-cgi/access/sso/oidc/%s", authDomain, clientID)
}

// storedSecretMatches reports whether the existing Secret already holds
// credentials for this application and client.
func storedSecretMatches(
	secret *corev1.Secret,
	ref *networkingv1alpha2.SaasClientSecretRef,
	result *cf.AccessApplicationResult,
) bool {
	if secret == nil {
		return false
	}
	clientIDKey, clientSecretKey, _ := secretKeys(ref)
	return secret.Annotations[AnnotationApplicationID] == result.ID &&
		string(secret.Data[clientIDKey]) == result.SaasAppClientID &&
		len(secret.Data[clientSecretKey]) > 0
}

// notReturnedForGeneration reports whether a previous reconcile of this
// generation already found that Cloudflare does not return client secrets.
func notReturnedForGeneration(app *networkingv1alpha2.AccessApplication) bool {
	c := meta.FindStatusCondition(app.Status.Conditions, ConditionClientSecretSynced)
	return c != nil &&
		c.Status == metav1.ConditionFalse &&
		c.Reason == ReasonClientSecretNotReturned &&
		c.ObservedGeneration == app.Generation
}

// syncSaasClientSecret keeps spec.saasApp.clientSecretRef populated.
//
// Cloudflare returns the client secret on create only, so:
//   - a secret in the response is always written (create, or any response that carries it);
//   - a Secret that already holds this application's credentials is left alone;
//   - otherwise the credentials are unrecoverable, and the application is
//     re-minted (deleted and created again) to obtain new ones.
//
// created must be true when result comes from a create in this reconcile; it
// stops a re-mint loop if Cloudflare ever stops returning secrets.
//
// It returns the (possibly re-minted) application and the condition to record.
// A non-nil error with a nil result means nothing usable was created.
//
//nolint:revive // the branches mirror the documented decision table above
func (r *Reconciler) syncSaasClientSecret(
	ctx context.Context,
	logger logr.Logger,
	app *networkingv1alpha2.AccessApplication,
	api saasSecretAPI,
	params cf.AccessApplicationParams,
	result *cf.AccessApplicationResult,
	created bool,
	authDomain string,
) (*cf.AccessApplicationResult, metav1.Condition, error) {
	ref := app.Spec.SaasApp.ClientSecretRef

	existing := &corev1.Secret{}
	if err := r.Get(ctx, apitypes.NamespacedName{Name: ref.Name, Namespace: app.Namespace}, existing); err != nil {
		if !apierrors.IsNotFound(err) {
			return result, metav1.Condition{}, fmt.Errorf("failed to get client secret Secret: %w", err)
		}
		existing = nil
	}

	if result.SaasAppClientSecret != "" {
		if err := r.writeClientSecret(ctx, app, ref, existing, result, authDomain); err != nil {
			if created {
				// The secret exists only in memory. Delete the application rather
				// than leave one whose credentials nobody can ever read; the next
				// reconcile creates a fresh one.
				discardApplication(ctx, logger, api, result.ID)
				return nil, metav1.Condition{}, fmt.Errorf("failed to store client secret, discarded new application: %w", err)
			}
			return result, metav1.Condition{}, fmt.Errorf("failed to store client secret: %w", err)
		}
		return result, storedCondition(app), nil
	}

	if storedSecretMatches(existing, ref, result) {
		// Steady state. Only the issuer can drift (auth domain rename).
		if err := r.writeClientSecret(ctx, app, ref, existing, result, authDomain); err != nil {
			return result, metav1.Condition{}, fmt.Errorf("failed to refresh client secret Secret: %w", err)
		}
		return result, storedCondition(app), nil
	}

	if created || notReturnedForGeneration(app) {
		r.Recorder.Event(app, corev1.EventTypeWarning, "ClientSecretNotReturned",
			"Cloudflare did not return the OIDC client secret; not re-minting until the spec changes")
		return result, metav1.Condition{
			Type:               ConditionClientSecretSynced,
			Status:             metav1.ConditionFalse,
			ObservedGeneration: app.Generation,
			Reason:             ReasonClientSecretNotReturned,
			Message:            errClientSecretNotReturned.Error(),
			LastTransitionTime: metav1.Now(),
		}, errClientSecretNotReturned
	}

	// The stored credentials are missing or belong to another client, and
	// Cloudflare will not hand the secret out again: re-mint.
	logger.Info("OIDC client secret unavailable, re-minting SaaS application",
		"applicationID", result.ID, "secret", ref.Name)
	r.Recorder.Event(app, corev1.EventTypeNormal, "ReMinting",
		fmt.Sprintf("Client secret Secret %q missing or stale; recreating the application to obtain new credentials", ref.Name))

	if err := api.DeleteAccessApplication(ctx, result.ID); err != nil && !cf.IsNotFoundError(err) {
		return result, metav1.Condition{}, fmt.Errorf("failed to delete application for re-mint: %w", err)
	}
	minted, err := api.CreateAccessApplication(ctx, params)
	if err != nil {
		// The old application is gone; status still points at it, so the next
		// reconcile takes the not-found path and creates a new one.
		return nil, metav1.Condition{}, fmt.Errorf("failed to recreate application for re-mint: %w", err)
	}
	return r.syncSaasClientSecret(ctx, logger, app, api, params, minted, true, authDomain)
}

// writeClientSecret creates or updates the credentials Secret, writing only on change.
func (r *Reconciler) writeClientSecret(
	ctx context.Context,
	app *networkingv1alpha2.AccessApplication,
	ref *networkingv1alpha2.SaasClientSecretRef,
	existing *corev1.Secret,
	result *cf.AccessApplicationResult,
	authDomain string,
) error {
	clientIDKey, clientSecretKey, issuerKey := secretKeys(ref)

	clientSecret := []byte(result.SaasAppClientSecret)
	if len(clientSecret) == 0 && existing != nil {
		clientSecret = existing.Data[clientSecretKey]
	}
	data := map[string][]byte{
		clientIDKey:     []byte(result.SaasAppClientID),
		clientSecretKey: clientSecret,
		issuerKey:       []byte(oidcIssuer(authDomain, result.SaasAppClientID)),
	}

	secret := existing
	if secret == nil {
		secret = &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: ref.Name, Namespace: app.Namespace},
			Type:       corev1.SecretTypeOpaque,
		}
	}
	before := secret.DeepCopy()

	applyClientSecret(secret, app.Name, result.ID, data)
	if err := controllerutil.SetControllerReference(app, secret, r.Scheme); err != nil {
		return fmt.Errorf("failed to set owner reference: %w", err)
	}

	if existing == nil {
		return r.Create(ctx, secret)
	}
	if secretUnchanged(before, secret) {
		return nil
	}
	return r.Update(ctx, secret)
}

// applyClientSecret sets the labels, application annotation and credential
// keys, leaving any other keys in the Secret untouched.
func applyClientSecret(secret *corev1.Secret, appName, applicationID string, data map[string][]byte) {
	if secret.Labels == nil {
		secret.Labels = map[string]string{}
	}
	secret.Labels["cloudflare-operator.io/managed-by"] = "accessapplication"
	secret.Labels["cloudflare-operator.io/application-name"] = appName
	if secret.Annotations == nil {
		secret.Annotations = map[string]string{}
	}
	secret.Annotations[AnnotationApplicationID] = applicationID
	if secret.Data == nil {
		secret.Data = map[string][]byte{}
	}
	maps.Copy(secret.Data, data)
}

// secretUnchanged compares the fields writeClientSecret manages.
func secretUnchanged(before, after *corev1.Secret) bool {
	return reflect.DeepEqual(before.Data, after.Data) &&
		reflect.DeepEqual(before.Labels, after.Labels) &&
		reflect.DeepEqual(before.Annotations, after.Annotations) &&
		reflect.DeepEqual(before.OwnerReferences, after.OwnerReferences)
}

// discardApplication best-effort deletes an application created in this reconcile.
func discardApplication(ctx context.Context, logger logr.Logger, api saasSecretAPI, applicationID string) {
	if err := api.DeleteAccessApplication(ctx, applicationID); err != nil && !cf.IsNotFoundError(err) {
		logger.Error(err, "Failed to discard application whose client secret could not be stored",
			"applicationID", applicationID)
	}
}

func storedCondition(app *networkingv1alpha2.AccessApplication) metav1.Condition {
	return metav1.Condition{
		Type:               ConditionClientSecretSynced,
		Status:             metav1.ConditionTrue,
		ObservedGeneration: app.Generation,
		Reason:             ReasonClientSecretStored,
		Message:            "OIDC client credentials stored in Secret " + app.Spec.SaasApp.ClientSecretRef.Name,
		LastTransitionTime: metav1.Now(),
	}
}
