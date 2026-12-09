package controllers

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	v1 "github.com/quay/quay-operator/apis/quay/v1"
	quaycontext "github.com/quay/quay-operator/pkg/context"
)

// dbDeployment returns a database Deployment as the API server reports it: the pod template with or without the
// TLS volume and a status that is either settled or still rolling out.
func dbDeployment(name string, withTLS, rolledOut bool) *appsv1.Deployment {
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default", Generation: 2},
	}
	if withTLS {
		dep.Spec.Template.Spec.Volumes = []corev1.Volume{{Name: "postgres-tls-certs"}}
	}
	if rolledOut {
		dep.Status = appsv1.DeploymentStatus{ObservedGeneration: 2, Replicas: 1, UpdatedReplicas: 1, AvailableReplicas: 1}
	} else {
		dep.Status = appsv1.DeploymentStatus{ObservedGeneration: 1, Replicas: 1, UpdatedReplicas: 0, AvailableReplicas: 1}
	}
	return dep
}

func TestCheckPostgresTLSClients(t *testing.T) {
	managed := []v1.Component{
		{Kind: v1.ComponentPostgres, Managed: true},
		{Kind: v1.ComponentClairPostgres, Managed: true},
	}
	optOut := []v1.Component{
		{Kind: v1.ComponentPostgres, Managed: true, Overrides: &v1.Override{TLS: &v1.TLSOverride{Enabled: false}}},
		{Kind: v1.ComponentClairPostgres, Managed: true, Overrides: &v1.Override{TLS: &v1.TLSOverride{Enabled: false}}},
	}
	unmanaged := []v1.Component{
		{Kind: v1.ComponentPostgres, Managed: false},
		{Kind: v1.ComponentClairPostgres, Managed: false},
	}

	for _, tt := range []struct {
		name         string
		components   []v1.Component
		deployments  []*appsv1.Deployment
		latched      bool // both latches read from the managed keys Secret
		wantQuay     bool
		wantClair    bool
		wantQuayOnly bool // only the Quay database is expected, Clair stays plain
	}{
		{
			name:       "fresh install: no database Deployment yet, clients use TLS at once",
			components: managed,
			wantQuay:   true,
			wantClair:  true,
		},
		{
			name:        "upgrade, first reconcile: databases have no TLS volume yet, clients stay plain",
			components:  managed,
			deployments: []*appsv1.Deployment{dbDeployment("test-quay-database", false, true), dbDeployment("test-clair-postgres", false, true)},
		},
		{
			name:        "upgrade, TLS volume in the template but rollout not finished, clients stay plain",
			components:  managed,
			deployments: []*appsv1.Deployment{dbDeployment("test-quay-database", true, false), dbDeployment("test-clair-postgres", true, false)},
		},
		{
			name:        "upgrade, rollout finished with the TLS volume, clients switch to TLS",
			components:  managed,
			deployments: []*appsv1.Deployment{dbDeployment("test-quay-database", true, true), dbDeployment("test-clair-postgres", true, true)},
			wantQuay:    true,
			wantClair:   true,
		},
		{
			name:         "each database latches on its own",
			components:   managed,
			deployments:  []*appsv1.Deployment{dbDeployment("test-quay-database", true, true), dbDeployment("test-clair-postgres", true, false)},
			wantQuay:     true,
			wantQuayOnly: true,
		},
		{
			name:        "a database restart after the latch is set does not flip clients back",
			components:  managed,
			latched:     true,
			deployments: []*appsv1.Deployment{dbDeployment("test-quay-database", true, false), dbDeployment("test-clair-postgres", true, false)},
			wantQuay:    true,
			wantClair:   true,
		},
		{
			name:        "opt-out: TLS is off, so there is nothing to latch and a set latch is cleared",
			components:  optOut,
			latched:     true,
			deployments: []*appsv1.Deployment{dbDeployment("test-quay-database", false, true), dbDeployment("test-clair-postgres", false, true)},
		},
		{
			name:       "unmanaged databases: the latch stays unset",
			components: unmanaged,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			quay := &v1.QuayRegistry{
				ObjectMeta: metav1.ObjectMeta{Name: "test", Namespace: "default"},
				Spec:       v1.QuayRegistrySpec{Components: tt.components},
			}
			builder := fake.NewClientBuilder().WithScheme(scheme.Scheme)
			for _, dep := range tt.deployments {
				builder = builder.WithObjects(dep)
			}
			reconciler := &QuayRegistryReconciler{Client: builder.Build(), Log: testLogger}

			qctx := quaycontext.NewQuayRegistryContext()
			qctx.PostgresTLSClients = tt.latched
			qctx.ClairPostgresTLSClients = tt.latched

			require.NoError(t, reconciler.checkPostgresTLSClients(context.Background(), qctx, quay))
			assert.Equal(t, tt.wantQuay, qctx.PostgresTLSClients, "quay postgres latch")
			if !tt.wantQuayOnly {
				assert.Equal(t, tt.wantClair, qctx.ClairPostgresTLSClients, "clair postgres latch")
			} else {
				assert.False(t, qctx.ClairPostgresTLSClients, "clair postgres latch")
			}
		})
	}
}

func TestCheckManagedKeysReadsTLSClientLatches(t *testing.T) {
	quay := &v1.QuayRegistry{ObjectMeta: metav1.ObjectMeta{Name: "test", Namespace: "default"}}
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "test-" + v1.ManagedKeysName, Namespace: "default"},
		Data: map[string][]byte{
			"POSTGRES_TLS_CLIENTS":       []byte("true"),
			"CLAIR_POSTGRES_TLS_CLIENTS": []byte(""),
		},
	}
	reconciler := &QuayRegistryReconciler{
		Client: fake.NewClientBuilder().WithScheme(scheme.Scheme).WithObjects(secret).Build(),
		Log:    testLogger,
	}

	qctx := quaycontext.NewQuayRegistryContext()
	require.NoError(t, reconciler.checkManagedKeys(context.Background(), qctx, quay))
	assert.True(t, qctx.PostgresTLSClients)
	assert.False(t, qctx.ClairPostgresTLSClients)
}
