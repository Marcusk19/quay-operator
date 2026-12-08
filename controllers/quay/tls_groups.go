package controllers

import (
	"context"
	"fmt"
	"strings"

	"github.com/go-logr/logr"
	configv1 "github.com/openshift/api/config/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
)

// openShiftGroupToOpenSSL maps the TLSGroup names that OpenShift accepts in
// spec.tlsSecurityProfile.custom.groups to the group names OpenSSL accepts in
// nginx's ssl_ecdh_curve. Only secp256r1 differs: OpenSSL's canonical name for
// it is prime256v1.
var openShiftGroupToOpenSSL = map[string]string{
	"X25519":             "X25519",
	"secp256r1":          "prime256v1",
	"secp384r1":          "secp384r1",
	"secp521r1":          "secp521r1",
	"X25519MLKEM768":     "X25519MLKEM768",
	"SecP256r1MLKEM768":  "SecP256r1MLKEM768",
	"SecP384r1MLKEM1024": "SecP384r1MLKEM1024",
}

// customTLSECDHCurves returns the SSL_ECDH_CURVES value for a Custom TLS
// profile that lists groups, or "" when the profile is not Custom or lists no
// usable group.
//
// The vendored openshift/api predates TLSProfileSpec.Groups and the typed
// APIServer drops the field, so the groups are read from an unstructured copy
// of the APIServer "cluster" resource.
func (r *QuayRegistryReconciler) customTLSECDHCurves(
	ctx context.Context, profile *configv1.TLSSecurityProfile,
) (string, error) {
	if profile == nil || profile.Type != configv1.TLSProfileCustomType {
		return "", nil
	}

	apiServer := &unstructured.Unstructured{}
	apiServer.SetGroupVersionKind(configv1.GroupVersion.WithKind("APIServer"))
	if err := r.Get(ctx, types.NamespacedName{Name: "cluster"}, apiServer); err != nil {
		return "", fmt.Errorf("fetching APIServer groups: %w", err)
	}

	groups, found, err := unstructured.NestedStringSlice(
		apiServer.Object, "spec", "tlsSecurityProfile", "custom", "groups",
	)
	if err != nil {
		r.Log.Info("ignoring malformed TLS profile groups", "error", err.Error())
		return "", nil
	}
	if !found {
		return "", nil
	}
	return groupsToECDHCurves(groups, r.Log), nil
}

// groupsToECDHCurves converts OpenShift TLS group names into a colon-separated
// OpenSSL group list. Each group gets a "?" prefix so that nginx ignores a
// group the Quay image's OpenSSL does not know (for example an ML-KEM hybrid on
// an older OpenSSL) instead of failing to start. Unknown names are skipped.
func groupsToECDHCurves(groups []string, log logr.Logger) string {
	curves := make([]string, 0, len(groups))
	for _, g := range groups {
		name, ok := openShiftGroupToOpenSSL[g]
		if !ok {
			log.Info("skipping unknown TLS group in cluster TLS profile", "group", g)
			continue
		}
		curves = append(curves, "?"+name)
	}
	return strings.Join(curves, ":")
}
