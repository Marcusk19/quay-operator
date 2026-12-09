package controllers

import (
	"context"
	"testing"

	configv1 "github.com/openshift/api/config/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"

	quaycontext "github.com/quay/quay-operator/pkg/context"
)

func TestGroupsToECDHCurves(t *testing.T) {
	for _, tt := range []struct {
		name   string
		groups []string
		want   string
	}{
		{
			name:   "empty",
			groups: nil,
			want:   "",
		},
		{
			name:   "every OpenShift group name maps to its OpenSSL name, order kept, each with a ? prefix",
			groups: []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "X25519", "secp256r1", "secp384r1", "secp521r1"},
			want:   "?X25519MLKEM768:?SecP256r1MLKEM768:?SecP384r1MLKEM1024:?X25519:?prime256v1:?secp384r1:?secp521r1",
		},
		{
			name:   "secp256r1 becomes prime256v1",
			groups: []string{"secp256r1"},
			want:   "?prime256v1",
		},
		{
			name:   "unknown names are skipped",
			groups: []string{"X25519MLKEM768", "ffdhe2048", "X25519"},
			want:   "?X25519MLKEM768:?X25519",
		},
		{
			name:   "only unknown names gives empty",
			groups: []string{"ffdhe2048", ""},
			want:   "",
		},
		{
			name:   "names are case sensitive like the OpenShift enum",
			groups: []string{"x25519", "SECP256R1"},
			want:   "",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := groupsToECDHCurves(tt.groups, zap.New(zap.UseDevMode(true)))
			if got != tt.want {
				t.Errorf("groupsToECDHCurves(%v) = %q, want %q", tt.groups, got, tt.want)
			}
		})
	}
}

// newAPIServerWithProfile builds the cluster APIServer as unstructured. The
// vendored typed API has no field for groups, so the fake client would drop
// them when it stores the object; runCheckTLSSecurityProfile therefore serves
// the unstructured Get from this object, as the real API server would.
func newAPIServerWithProfile(profileType string, custom map[string]interface{}) *unstructured.Unstructured {
	profile := map[string]interface{}{"type": profileType}
	if custom != nil {
		profile["custom"] = custom
	}
	return &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "config.openshift.io/v1",
		"kind":       "APIServer",
		"metadata":   map[string]interface{}{"name": "cluster"},
		"spec":       map[string]interface{}{"tlsSecurityProfile": profile},
	}}
}

func runCheckTLSSecurityProfile(
	t *testing.T, apiServer *unstructured.Unstructured, configYAML string,
) *quaycontext.QuayRegistryContext {
	t.Helper()
	scheme := runtime.NewScheme()
	_ = configv1.Install(scheme)
	_ = corev1.AddToScheme(scheme)

	cl := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(apiServer).
		WithInterceptorFuncs(interceptor.Funcs{
			Get: func(
				ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object,
				opts ...client.GetOption,
			) error {
				if u, ok := obj.(*unstructured.Unstructured); ok {
					apiServer.DeepCopyInto(u)
					return nil
				}
				return c.Get(ctx, key, obj, opts...)
			},
		}).
		Build()
	r := &QuayRegistryReconciler{
		Client: cl,
		Log:    zap.New(zap.UseDevMode(true)),
	}
	qctx := quaycontext.NewQuayRegistryContext()
	bundle := &corev1.Secret{Data: map[string][]byte{"config.yaml": []byte(configYAML)}}

	if err := r.checkTLSSecurityProfile(context.Background(), qctx, bundle); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	return qctx
}

func TestCheckTLSSecurityProfile_CustomGroups(t *testing.T) {
	custom := func(groups ...interface{}) map[string]interface{} {
		c := map[string]interface{}{
			"minTLSVersion": "VersionTLS13",
			"ciphers":       []interface{}{"TLS_AES_128_GCM_SHA256"},
		}
		if groups != nil {
			c["groups"] = groups
		}
		return c
	}

	for _, tt := range []struct {
		name   string
		custom map[string]interface{}
		want   string
	}{
		{
			name:   "groups reach SSL_ECDH_CURVES",
			custom: custom("X25519MLKEM768", "X25519", "secp256r1"),
			want:   "?X25519MLKEM768:?X25519:?prime256v1",
		},
		{
			name:   "unknown group is skipped, not an error",
			custom: custom("X25519MLKEM768", "ffdhe2048"),
			want:   "?X25519MLKEM768",
		},
		{
			name:   "empty groups keep today's behaviour",
			custom: custom(),
			want:   "",
		},
		{
			name:   "empty groups list keeps today's behaviour",
			custom: custom([]interface{}{}...),
			want:   "",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			qctx := runCheckTLSSecurityProfile(t, newAPIServerWithProfile("Custom", tt.custom), "FEATURE_USER_INITIALIZE: true")
			if qctx.SSLECDHCurves != tt.want {
				t.Errorf("SSLECDHCurves = %q, want %q", qctx.SSLECDHCurves, tt.want)
			}
			// The groups change must not disturb the protocol and cipher handling.
			if qctx.SSLProtocols != "TLSv1.3" {
				t.Errorf("SSLProtocols = %q, want %q", qctx.SSLProtocols, "TLSv1.3")
			}
			if qctx.SSLCiphersuites != "TLS_AES_128_GCM_SHA256" {
				t.Errorf("SSLCiphersuites = %q, want %q", qctx.SSLCiphersuites, "TLS_AES_128_GCM_SHA256")
			}
		})
	}
}

func TestCheckTLSSecurityProfile_CustomGroupsUserOverrideWins(t *testing.T) {
	for _, configYAML := range []string{
		"SSL_ECDH_CURVES:\n- X25519",
		"SSL_PROTOCOLS:\n- TLSv1.3",
		"SSL_CIPHERS:\n- ECDHE-RSA-AES128-GCM-SHA256",
		"SSL_CIPHERSUITES:\n- TLS_AES_128_GCM_SHA256",
	} {
		t.Run(configYAML, func(t *testing.T) {
			apiServer := newAPIServerWithProfile("Custom", map[string]interface{}{
				"minTLSVersion": "VersionTLS13",
				"ciphers":       []interface{}{"TLS_AES_128_GCM_SHA256"},
				"groups":        []interface{}{"X25519MLKEM768"},
			})
			qctx := runCheckTLSSecurityProfile(t, apiServer, configYAML)
			if qctx.SSLECDHCurves != "" {
				t.Errorf("SSLECDHCurves should be empty when the user set an SSL_* key, got %q", qctx.SSLECDHCurves)
			}
		})
	}
}
