package kustomize

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
	"time"

	testlogr "github.com/go-logr/logr/testing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/quay/quay-operator/apis/quay/v1"
	quaycontext "github.com/quay/quay-operator/pkg/context"
)

// Certificate renewal (a leaf inside its renewal window is reissued under the stored CA) and the TLS clients
// latch (clients connect with TLS only after the managed database serves it) are separate mechanisms that meet in
// Inflate. A renewed certificate must not reset the latch, and the latch must not hold back the pod restart that
// delivers the renewed certificate.
func TestInflateCertRenewalWithTLSClientsLatch(t *testing.T) {
	const (
		namespace      = "test-ns"
		hashAnnotation = "quay.redhat.com/postgres-tls-hash"
	)
	log := testlogr.NewTestLogger(t)
	newQuay := func() *v1.QuayRegistry {
		return &v1.QuayRegistry{
			ObjectMeta: metav1.ObjectMeta{Name: "test", Namespace: namespace},
			Spec: v1.QuayRegistrySpec{Components: []v1.Component{
				{Kind: "postgres", Managed: true},
				{Kind: "clairpostgres", Managed: true},
				{Kind: "clair", Managed: true},
				{Kind: "redis", Managed: true},
				{Kind: "objectstorage", Managed: false},
			}},
		}
	}
	bundle := func() *corev1.Secret {
		return &corev1.Secret{
			Data: map[string][]byte{"config.yaml": encode(map[string]interface{}{"SERVER_HOSTNAME": "quay.io"})},
		}
	}
	managedKeys := func(t *testing.T, pieces []client.Object, quay *v1.QuayRegistry) *corev1.Secret {
		t.Helper()
		for _, obj := range pieces {
			if s, ok := obj.(*corev1.Secret); ok && strings.Contains(s.GetName(), v1.ManagedKeysSecretNameFor(quay)) {
				return s
			}
		}
		t.Fatal("managed keys Secret not found in Inflate output")
		return nil
	}
	hash := func(ca, cert string) string {
		return fmt.Sprintf("%x", sha256.Sum256([]byte(ca+"\n"+cert)))
	}
	// A leaf issued 340 days ago expires in about 25 days, inside the 30 day renewal window; its CA is
	// still good for years, so only the leaf is reissued.
	stale := func(t *testing.T, service string) postgresTLSMaterial {
		t.Helper()
		m, err := generatePostgresTLSCerts(service, namespace, time.Now().AddDate(0, 0, -340))
		require.NoError(t, err)
		return m
	}
	staleContext := func(t *testing.T, latched bool) (quaycontext.QuayRegistryContext, postgresTLSMaterial, postgresTLSMaterial) {
		t.Helper()
		pg, clair := stale(t, "test-quay-database"), stale(t, "test-clair-postgres")
		return quaycontext.QuayRegistryContext{
			PostgresTLSCA: pg.CACert, PostgresTLSCAKey: pg.CAKey, PostgresTLSCert: pg.ServerCert, PostgresTLSKey: pg.ServerKey,
			ClairPostgresTLSCA: clair.CACert, ClairPostgresTLSCAKey: clair.CAKey,
			ClairPostgresTLSCert: clair.ServerCert, ClairPostgresTLSKey: clair.ServerKey,
			PostgresTLSClients: latched, ClairPostgresTLSClients: latched,
		}, pg, clair
	}

	for _, latched := range []bool{true, false} {
		t.Run(fmt.Sprintf("renewal with latch=%v", latched), func(t *testing.T) {
			quay := newQuay()
			ctx, pg, clair := staleContext(t, latched)
			pieces, err := Inflate(&ctx, quay, bundle(), log, true)
			require.NoError(t, err)

			// The leaf is renewed under the stored CA, whatever the latch says.
			assert.NotEqual(t, pg.ServerCert, ctx.PostgresTLSCert)
			assert.Equal(t, pg.CACert, ctx.PostgresTLSCA)
			assert.NotEqual(t, clair.ServerCert, ctx.ClairPostgresTLSCert)
			assert.Equal(t, clair.CACert, ctx.ClairPostgresTLSCA)

			// The renewal reaches the pods: the template hash follows the new certificate, so the
			// database restarts and loads it. An unset latch does not hold that back.
			quayDB := findDeploymentByName(pieces, "test-quay-database")
			require.NotNil(t, quayDB)
			assert.Equal(t, hash(ctx.PostgresTLSCA, ctx.PostgresTLSCert), quayDB.Spec.Template.Annotations[hashAnnotation])
			assert.NotEqual(t, hash(pg.CACert, pg.ServerCert), quayDB.Spec.Template.Annotations[hashAnnotation])
			clairDB := findDeploymentByName(pieces, "test-clair-postgres")
			require.NotNil(t, clairDB)
			assert.Equal(t, hash(ctx.ClairPostgresTLSCA, ctx.ClairPostgresTLSCert), clairDB.Spec.Template.Annotations[hashAnnotation])

			// The renewal does not touch the latch: it is persisted as it was, and the clients follow it.
			keys := managedKeys(t, pieces, quay)
			assert.Equal(t, ctx.PostgresTLSCert, string(keys.Data["POSTGRES_TLS_CERT"]))
			if latched {
				assert.Equal(t, "true", string(keys.Data["POSTGRES_TLS_CLIENTS"]))
				assert.Equal(t, "true", string(keys.Data["CLAIR_POSTGRES_TLS_CLIENTS"]))
				assert.Contains(t, ctx.DbUri, "sslmode=verify-full")
			} else {
				assert.Empty(t, string(keys.Data["POSTGRES_TLS_CLIENTS"]))
				assert.Empty(t, string(keys.Data["CLAIR_POSTGRES_TLS_CLIENTS"]))
				assert.NotContains(t, ctx.DbUri, "sslmode")
			}
		})
	}

	t.Run("a reconcile after the renewal keeps the certificate and the latch", func(t *testing.T) {
		quay := newQuay()
		ctx, _, _ := staleContext(t, true)
		pieces, err := Inflate(&ctx, quay, bundle(), log, true)
		require.NoError(t, err)
		keys := managedKeys(t, pieces, quay)

		// What the controller reads back from the managed keys Secret at the next reconcile.
		next := quaycontext.QuayRegistryContext{
			DbUri:                   string(keys.Data["DB_URI"]),
			PostgresTLSCA:           string(keys.Data["POSTGRES_TLS_CA"]),
			PostgresTLSCAKey:        string(keys.Data["POSTGRES_TLS_CA_KEY"]),
			PostgresTLSCert:         string(keys.Data["POSTGRES_TLS_CERT"]),
			PostgresTLSKey:          string(keys.Data["POSTGRES_TLS_KEY"]),
			ClairPostgresTLSCA:      string(keys.Data["CLAIRPOSTGRES_TLS_CA"]),
			ClairPostgresTLSCAKey:   string(keys.Data["CLAIRPOSTGRES_TLS_CA_KEY"]),
			ClairPostgresTLSCert:    string(keys.Data["CLAIRPOSTGRES_TLS_CERT"]),
			ClairPostgresTLSKey:     string(keys.Data["CLAIRPOSTGRES_TLS_KEY"]),
			PostgresTLSClients:      string(keys.Data["POSTGRES_TLS_CLIENTS"]) == "true",
			ClairPostgresTLSClients: string(keys.Data["CLAIR_POSTGRES_TLS_CLIENTS"]) == "true",
		}
		renewedCert, renewedClairCert := ctx.PostgresTLSCert, ctx.ClairPostgresTLSCert
		require.True(t, next.PostgresTLSClients)

		nextPieces, err := Inflate(&next, quay, bundle(), log, true)
		require.NoError(t, err)

		assert.Equal(t, renewedCert, next.PostgresTLSCert, "a renewed certificate is stable until the next window")
		assert.Equal(t, renewedClairCert, next.ClairPostgresTLSCert)
		assert.True(t, next.PostgresTLSClients)
		assert.True(t, next.ClairPostgresTLSClients)
		assert.Contains(t, next.DbUri, "sslmode=verify-full")
		assert.Equal(t, "true", string(managedKeys(t, nextPieces, quay).Data["POSTGRES_TLS_CLIENTS"]))
	})
}
