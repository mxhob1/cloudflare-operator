// SPDX-License-Identifier: Apache-2.0
// Copyright 2025-2026 The Cloudflare Operator Authors

package accessapplication

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	apitypes "k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	networkingv1alpha2 "github.com/StringKe/cloudflare-operator/api/v1alpha2"
	"github.com/StringKe/cloudflare-operator/internal/clients/cf"
)

const (
	testNS         = "managed-indigo"
	testSecretName = "s-netbox-oidc"
	testAuthDomain = "team.cloudflareaccess.com"
	testAppID      = "app-1"
	testAppType    = "saas"
	testClientID   = "client-1"
)

// fakeSaasAPI records Cloudflare calls. Each create mints a new client.
type fakeSaasAPI struct {
	creates      int
	deletes      []string
	returnSecret bool
	createErr    error
}

func (f *fakeSaasAPI) CreateAccessApplication(
	_ context.Context, _ cf.AccessApplicationParams,
) (*cf.AccessApplicationResult, error) {
	if f.createErr != nil {
		return nil, f.createErr
	}
	f.creates++
	res := &cf.AccessApplicationResult{
		ID:              fmt.Sprintf("app-%d", f.creates),
		Type:            testAppType,
		SaasAppClientID: fmt.Sprintf("client-%d", f.creates),
	}
	if f.returnSecret {
		res.SaasAppClientSecret = fmt.Sprintf("secret-%d", f.creates)
	}
	return res, nil
}

func (f *fakeSaasAPI) DeleteAccessApplication(_ context.Context, id string) error {
	f.deletes = append(f.deletes, id)
	return nil
}

func newOIDCApp() *networkingv1alpha2.AccessApplication {
	return &networkingv1alpha2.AccessApplication{
		ObjectMeta: metav1.ObjectMeta{
			Name: "netbox-oidc", Namespace: testNS, UID: "uid-1", Generation: 1,
		},
		Spec: networkingv1alpha2.AccessApplicationSpec{
			Type: testAppType,
			SaasApp: &networkingv1alpha2.SaasApplicationConfig{
				AuthType:        "oidc",
				ClientSecretRef: &networkingv1alpha2.SaasClientSecretRef{Name: testSecretName},
			},
		},
	}
}

func newTestReconciler(t *testing.T, funcs *interceptor.Funcs, objs ...client.Object) *Reconciler {
	t.Helper()
	scheme := runtime.NewScheme()
	require.NoError(t, corev1.AddToScheme(scheme))
	require.NoError(t, networkingv1alpha2.AddToScheme(scheme))
	b := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...)
	if funcs != nil {
		b = b.WithInterceptorFuncs(*funcs)
	}
	return &Reconciler{Client: b.Build(), Scheme: scheme, Recorder: record.NewFakeRecorder(20)}
}

func getSecret(t *testing.T, r *Reconciler) *corev1.Secret {
	t.Helper()
	s := &corev1.Secret{}
	require.NoError(t, r.Get(context.Background(), apitypes.NamespacedName{Name: testSecretName, Namespace: testNS}, s))
	return s
}

func storedSecret(appID, clientID, secret string) *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name: testSecretName, Namespace: testNS,
			Annotations: map[string]string{AnnotationApplicationID: appID},
		},
		Data: map[string][]byte{
			defaultClientIDKey:     []byte(clientID),
			defaultClientSecretKey: []byte(secret),
			defaultIssuerKey:       []byte(oidcIssuer(testAuthDomain, clientID)),
		},
	}
}

func TestWantsClientSecret(t *testing.T) {
	app := newOIDCApp()
	assert.True(t, wantsClientSecret(app))

	app.Spec.SaasApp.AuthType = "saml"
	assert.False(t, wantsClientSecret(app), "saml apps have no client secret")

	app = newOIDCApp()
	app.Spec.SaasApp.ClientSecretRef = nil
	assert.False(t, wantsClientSecret(app), "no ref means opt-out")

	app.Spec.SaasApp = nil
	assert.False(t, wantsClientSecret(app))
}

func TestOIDCIssuer(t *testing.T) {
	assert.Equal(t,
		"https://team.cloudflareaccess.com/cdn-cgi/access/sso/oidc/abc123",
		oidcIssuer("team.cloudflareaccess.com", "abc123"))
}

func TestSecretKeysDefaultsAndOverrides(t *testing.T) {
	id, sec, iss := secretKeys(&networkingv1alpha2.SaasClientSecretRef{Name: "x"})
	assert.Equal(t, []string{"client-id", "client-secret", "issuer"}, []string{id, sec, iss})

	id, sec, iss = secretKeys(&networkingv1alpha2.SaasClientSecretRef{
		Name: "x", ClientIDKey: "OIDC_ID", ClientSecretKey: "OIDC_SECRET", IssuerKey: "OIDC_ISSUER",
	})
	assert.Equal(t, []string{"OIDC_ID", "OIDC_SECRET", "OIDC_ISSUER"}, []string{id, sec, iss})
}

func TestSyncWritesSecretOnCreate(t *testing.T) {
	app := newOIDCApp()
	r := newTestReconciler(t, nil, app)
	api := &fakeSaasAPI{returnSecret: true}
	created, _ := api.CreateAccessApplication(context.Background(), cf.AccessApplicationParams{})

	res, cond, err := r.syncSaasClientSecret(context.Background(), logr.Discard(), app, api,
		cf.AccessApplicationParams{}, created, true, testAuthDomain)

	require.NoError(t, err)
	assert.Equal(t, testAppID, res.ID)
	assert.Equal(t, metav1.ConditionTrue, cond.Status)
	s := getSecret(t, r)
	assert.Equal(t, testClientID, string(s.Data["client-id"]))
	assert.Equal(t, "secret-1", string(s.Data["client-secret"]))
	assert.Equal(t, "https://team.cloudflareaccess.com/cdn-cgi/access/sso/oidc/client-1", string(s.Data["issuer"]))
	assert.Equal(t, testAppID, s.Annotations[AnnotationApplicationID])
	require.Len(t, s.OwnerReferences, 1, "Secret must be owned by the AccessApplication")
	assert.Equal(t, app.UID, s.OwnerReferences[0].UID)
	assert.Equal(t, 1, api.creates, "no extra Cloudflare create")
	assert.Empty(t, api.deletes)
}

// The core safety property: a steady reconcile (Cloudflare update/get returns
// no secret, Secret already holds this app's credentials) must never re-mint
// or rewrite anything.
func TestSyncSteadyStateNeverReMints(t *testing.T) {
	app := newOIDCApp()
	updates := 0
	funcs := &interceptor.Funcs{
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			updates++
			return c.Update(ctx, obj, opts...)
		},
	}
	r := newTestReconciler(t, funcs, app)
	api := &fakeSaasAPI{returnSecret: true}
	created, _ := api.CreateAccessApplication(context.Background(), cf.AccessApplicationParams{})
	_, _, err := r.syncSaasClientSecret(context.Background(), logr.Discard(), app, api,
		cf.AccessApplicationParams{}, created, true, testAuthDomain)
	require.NoError(t, err)

	// Subsequent reconciles: the update response carries the client ID only.
	for range 5 {
		steady := &cf.AccessApplicationResult{ID: testAppID, Type: testAppType, SaasAppClientID: testClientID}
		res, cond, err := r.syncSaasClientSecret(context.Background(), logr.Discard(), app, api,
			cf.AccessApplicationParams{}, steady, false, testAuthDomain)
		require.NoError(t, err)
		assert.Equal(t, testAppID, res.ID)
		assert.Equal(t, metav1.ConditionTrue, cond.Status)
	}

	assert.Equal(t, 1, api.creates, "steady state must not re-mint")
	assert.Empty(t, api.deletes, "steady state must not delete")
	assert.Equal(t, 0, updates, "steady state must not rewrite the Secret")
	assert.Equal(t, "secret-1", string(getSecret(t, r).Data["client-secret"]))
}

func TestSyncUpdatesSecretWhenCloudflareReturnsANewOne(t *testing.T) {
	app := newOIDCApp()
	r := newTestReconciler(t, nil, app, storedSecret(testAppID, testClientID, "old-secret"))

	rotated := &cf.AccessApplicationResult{
		ID: testAppID, Type: testAppType, SaasAppClientID: testClientID, SaasAppClientSecret: "new-secret",
	}
	_, cond, err := r.syncSaasClientSecret(context.Background(), logr.Discard(), app, &fakeSaasAPI{},
		cf.AccessApplicationParams{}, rotated, false, testAuthDomain)

	require.NoError(t, err)
	assert.Equal(t, metav1.ConditionTrue, cond.Status)
	assert.Equal(t, "new-secret", string(getSecret(t, r).Data["client-secret"]))
}

func TestSyncReMintsWhenSecretLost(t *testing.T) {
	app := newOIDCApp()
	r := newTestReconciler(t, nil, app) // no Secret: it was deleted
	api := &fakeSaasAPI{returnSecret: true, creates: 1}

	existing := &cf.AccessApplicationResult{ID: testAppID, Type: testAppType, SaasAppClientID: testClientID}
	res, cond, err := r.syncSaasClientSecret(context.Background(), logr.Discard(), app, api,
		cf.AccessApplicationParams{}, existing, false, testAuthDomain)

	require.NoError(t, err)
	assert.Equal(t, []string{testAppID}, api.deletes, "the old application is deleted")
	assert.Equal(t, "app-2", res.ID, "a new application is minted")
	assert.Equal(t, metav1.ConditionTrue, cond.Status)
	s := getSecret(t, r)
	assert.Equal(t, "client-2", string(s.Data["client-id"]))
	assert.Equal(t, "secret-2", string(s.Data["client-secret"]))
	assert.Equal(t, oidcIssuer(testAuthDomain, "client-2"), string(s.Data["issuer"]),
		"issuer follows the new client ID")
}

func TestSyncReMintsWhenSecretBelongsToAnotherApplication(t *testing.T) {
	app := newOIDCApp()
	r := newTestReconciler(t, nil, app, storedSecret("app-old", "client-old", "secret-old"))
	api := &fakeSaasAPI{returnSecret: true, creates: 1}

	existing := &cf.AccessApplicationResult{ID: testAppID, Type: testAppType, SaasAppClientID: testClientID}
	res, _, err := r.syncSaasClientSecret(context.Background(), logr.Discard(), app, api,
		cf.AccessApplicationParams{}, existing, false, testAuthDomain)

	require.NoError(t, err)
	assert.Equal(t, "app-2", res.ID)
	assert.Equal(t, "app-2", getSecret(t, r).Annotations[AnnotationApplicationID])
}

// If Cloudflare stops returning secrets, a re-mint yields another secret-less
// app. The operator must stop after one attempt instead of churning apps.
func TestSyncStopsWhenCloudflareNeverReturnsSecret(t *testing.T) {
	app := newOIDCApp()
	r := newTestReconciler(t, nil, app)
	api := &fakeSaasAPI{returnSecret: false, creates: 1}

	existing := &cf.AccessApplicationResult{ID: testAppID, Type: testAppType, SaasAppClientID: testClientID}
	res, cond, err := r.syncSaasClientSecret(context.Background(), logr.Discard(), app, api,
		cf.AccessApplicationParams{}, existing, false, testAuthDomain)

	require.ErrorIs(t, err, errClientSecretNotReturned)
	require.NotNil(t, res, "the new application is returned so its ID is recorded")
	assert.Equal(t, "app-2", res.ID)
	assert.Equal(t, 2, api.creates, "exactly one re-mint")
	assert.Equal(t, ReasonClientSecretNotReturned, cond.Reason)

	// Next reconcile of the same generation: condition recorded, no re-mint.
	meta.SetStatusCondition(&app.Status.Conditions, cond)
	_, _, err = r.syncSaasClientSecret(context.Background(), logr.Discard(), app, api,
		cf.AccessApplicationParams{}, res, false, testAuthDomain)
	require.ErrorIs(t, err, errClientSecretNotReturned)
	assert.Equal(t, 2, api.creates, "guard holds for the same generation")
	assert.Equal(t, []string{testAppID}, api.deletes)
}

func TestSyncFreshCreateWithoutSecretDoesNotReMint(t *testing.T) {
	app := newOIDCApp()
	r := newTestReconciler(t, nil, app)
	api := &fakeSaasAPI{returnSecret: false}
	created, _ := api.CreateAccessApplication(context.Background(), cf.AccessApplicationParams{})

	_, cond, err := r.syncSaasClientSecret(context.Background(), logr.Discard(), app, api,
		cf.AccessApplicationParams{}, created, true, testAuthDomain)

	require.ErrorIs(t, err, errClientSecretNotReturned)
	assert.Equal(t, metav1.ConditionFalse, cond.Status)
	assert.Equal(t, 1, api.creates)
	assert.Empty(t, api.deletes)
}

func TestSyncDiscardsNewApplicationWhenSecretCannotBeStored(t *testing.T) {
	app := newOIDCApp()
	funcs := &interceptor.Funcs{
		Create: func(_ context.Context, _ client.WithWatch, _ client.Object, _ ...client.CreateOption) error {
			return errors.New("apiserver unavailable")
		},
	}
	r := newTestReconciler(t, funcs, app)
	api := &fakeSaasAPI{returnSecret: true}
	created, _ := api.CreateAccessApplication(context.Background(), cf.AccessApplicationParams{})

	res, _, err := r.syncSaasClientSecret(context.Background(), logr.Discard(), app, api,
		cf.AccessApplicationParams{}, created, true, testAuthDomain)

	require.Error(t, err)
	assert.Nil(t, res)
	assert.Equal(t, []string{testAppID}, api.deletes,
		"an application whose secret was never stored is deleted, not orphaned")
}

func TestSyncRefusesSecretOwnedByAnotherController(t *testing.T) {
	app := newOIDCApp()
	foreign := storedSecret(testAppID, testClientID, "secret-1")
	isController := true
	foreign.OwnerReferences = []metav1.OwnerReference{{
		APIVersion: "external-secrets.io/v1", Kind: "ExternalSecret", Name: "x", UID: "other",
		Controller: &isController,
	}}
	r := newTestReconciler(t, nil, app, foreign)

	rotated := &cf.AccessApplicationResult{
		ID: testAppID, Type: testAppType, SaasAppClientID: testClientID, SaasAppClientSecret: "new",
	}
	_, _, err := r.syncSaasClientSecret(context.Background(), logr.Discard(), app, &fakeSaasAPI{},
		cf.AccessApplicationParams{}, rotated, false, testAuthDomain)

	require.Error(t, err, "must not hijack a Secret another controller owns")
	assert.Equal(t, "secret-1", string(getSecret(t, r).Data["client-secret"]))
}
