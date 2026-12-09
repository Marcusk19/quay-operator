package kustomize

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
	_ "time/tzdata" // zone rules for the daylight saving tests, independent of the host

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGeneratePostgresTLSCerts(t *testing.T) {
	material, err := generatePostgresTLSCerts("test-quay-database", "test-ns", time.Now())
	require.NoError(t, err)
	caCertPEM, serverCertPEM, serverKeyPEM := material.CACert, material.ServerCert, material.ServerKey

	assert.NotEmpty(t, caCertPEM)
	assert.NotEmpty(t, serverCertPEM)
	assert.NotEmpty(t, serverKeyPEM)

	caCert := parseCert(t, caCertPEM)
	serverCert := parseCert(t, serverCertPEM)
	serverKey := parseECKey(t, serverKeyPEM)

	t.Run("CA is self-signed CA certificate", func(t *testing.T) {
		assert.True(t, caCert.IsCA)
		assert.Equal(t, "test-quay-database-ca", caCert.Subject.CommonName)
		assert.Equal(t, caCert.Issuer.CommonName, caCert.Subject.CommonName)
	})

	t.Run("server cert is signed by CA", func(t *testing.T) {
		roots := x509.NewCertPool()
		roots.AddCert(caCert)
		_, err := serverCert.Verify(x509.VerifyOptions{
			Roots: roots,
			KeyUsages: []x509.ExtKeyUsage{
				x509.ExtKeyUsageServerAuth,
			},
		})
		assert.NoError(t, err)
	})

	t.Run("server cert has correct SANs", func(t *testing.T) {
		expectedSANs := []string{
			"test-quay-database",
			"test-quay-database.test-ns",
			"test-quay-database.test-ns.svc",
			"test-quay-database.test-ns.svc.cluster.local",
			"localhost",
		}
		assert.Equal(t, expectedSANs, serverCert.DNSNames)
	})

	t.Run("uses ECDSA P-256 keys", func(t *testing.T) {
		caKey, ok := caCert.PublicKey.(*ecdsa.PublicKey)
		require.True(t, ok, "CA cert should use ECDSA key")
		assert.Equal(t, elliptic.P256(), caKey.Curve)

		serverPubKey, ok := serverCert.PublicKey.(*ecdsa.PublicKey)
		require.True(t, ok, "server cert should use ECDSA key")
		assert.Equal(t, elliptic.P256(), serverPubKey.Curve)

		assert.Equal(t, elliptic.P256(), serverKey.Curve)
	})

	t.Run("CA is valid for 5 years and server cert for 1 year", func(t *testing.T) {
		assert.WithinDuration(t, time.Now().AddDate(5, 0, 0), caCert.NotAfter, 2*time.Hour)
		assert.WithinDuration(t, time.Now().AddDate(1, 0, 0), serverCert.NotAfter, 2*time.Hour)
	})

	t.Run("CA key is returned and matches the CA cert", func(t *testing.T) {
		caKey := parseECKey(t, material.CAKey)
		caPub, ok := caCert.PublicKey.(*ecdsa.PublicKey)
		require.True(t, ok)
		assert.True(t, caKey.PublicKey.Equal(caPub))
		assert.Equal(t, elliptic.P256(), caKey.Curve)
	})

	t.Run("server cert has ServerAuth extended key usage", func(t *testing.T) {
		assert.Contains(t, serverCert.ExtKeyUsage, x509.ExtKeyUsageServerAuth)
	})

	t.Run("server key matches server cert", func(t *testing.T) {
		certPubKey, ok := serverCert.PublicKey.(*ecdsa.PublicKey)
		require.True(t, ok)
		assert.True(t, serverKey.PublicKey.Equal(certPubKey))
	})
}

func TestGeneratePostgresTLSCerts_UniqueSerials(t *testing.T) {
	m1, err := generatePostgresTLSCerts("svc1", "ns1", time.Now())
	require.NoError(t, err)
	m2, err := generatePostgresTLSCerts("svc1", "ns1", time.Now())
	require.NoError(t, err)

	cert1 := parseCert(t, m1.ServerCert)
	cert2 := parseCert(t, m2.ServerCert)
	assert.NotEqual(t, cert1.SerialNumber, cert2.SerialNumber)
}

func TestPostgresSANs(t *testing.T) {
	sans := postgresSANs("myquay-quay-database", "quay-enterprise")
	expected := []string{
		"myquay-quay-database",
		"myquay-quay-database.quay-enterprise",
		"myquay-quay-database.quay-enterprise.svc",
		"myquay-quay-database.quay-enterprise.svc.cluster.local",
		"localhost",
	}
	assert.Equal(t, expected, sans)
}

func TestEnsurePostgresTLSCerts(t *testing.T) {
	const svc, ns = "test-quay-database", "test-ns"
	start := time.Now()
	day := 24 * time.Hour

	initial, err := generatePostgresTLSCerts(svc, ns, start)
	require.NoError(t, err)

	t.Run("generates everything when nothing is stored", func(t *testing.T) {
		got, err := ensurePostgresTLSCerts(svc, ns, postgresTLSMaterial{}, start)
		require.NoError(t, err)
		assert.NotEmpty(t, got.CACert)
		assert.NotEmpty(t, got.CAKey)
		assert.NotEmpty(t, got.ServerCert)
		assert.NotEmpty(t, got.ServerKey)
	})

	t.Run("keeps valid certificates unchanged", func(t *testing.T) {
		got, err := ensurePostgresTLSCerts(svc, ns, initial, start.Add(200*day))
		require.NoError(t, err)
		assert.Equal(t, initial, got)
	})

	t.Run("keeps certificates just outside the renewal window", func(t *testing.T) {
		now := parseCert(t, initial.ServerCert).NotAfter.Add(-certRenewBefore - day)
		got, err := ensurePostgresTLSCerts(svc, ns, initial, now)
		require.NoError(t, err)
		assert.Equal(t, initial, got)
	})

	t.Run("reissues a leaf inside the renewal window and keeps the CA", func(t *testing.T) {
		now := parseCert(t, initial.ServerCert).NotAfter.Add(-10 * day)
		got, err := ensurePostgresTLSCerts(svc, ns, initial, now)
		require.NoError(t, err)

		assert.Equal(t, initial.CACert, got.CACert, "CA must be kept so existing clients keep trusting the server")
		assert.Equal(t, initial.CAKey, got.CAKey)
		assert.NotEqual(t, initial.ServerCert, got.ServerCert)
		assert.NotEqual(t, initial.ServerKey, got.ServerKey)

		leaf := parseCert(t, got.ServerCert)
		assert.WithinDuration(t, now.AddDate(1, 0, 0), leaf.NotAfter, 2*time.Hour)
		assert.Equal(t, postgresSANs(svc, ns), leaf.DNSNames)

		roots := x509.NewCertPool()
		roots.AddCert(parseCert(t, initial.CACert))
		_, err = leaf.Verify(x509.VerifyOptions{
			Roots:       roots,
			CurrentTime: now,
			KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		})
		assert.NoError(t, err)

		key := parseECKey(t, got.ServerKey)
		pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
		require.True(t, ok)
		assert.True(t, key.PublicKey.Equal(pub))
	})

	t.Run("reissues an expired leaf", func(t *testing.T) {
		now := parseCert(t, initial.ServerCert).NotAfter.Add(day)
		got, err := ensurePostgresTLSCerts(svc, ns, initial, now)
		require.NoError(t, err)
		assert.Equal(t, initial.CACert, got.CACert)
		assert.NotEqual(t, initial.ServerCert, got.ServerCert)
	})

	t.Run("regenerates CA and leaf when the CA key was never stored", func(t *testing.T) {
		legacy := initial
		legacy.CAKey = ""
		now := parseCert(t, initial.ServerCert).NotAfter.Add(-10 * day)
		got, err := ensurePostgresTLSCerts(svc, ns, legacy, now)
		require.NoError(t, err)
		assert.NotEqual(t, initial.CACert, got.CACert)
		assert.NotEmpty(t, got.CAKey)

		roots := x509.NewCertPool()
		roots.AddCert(parseCert(t, got.CACert))
		_, err = parseCert(t, got.ServerCert).Verify(x509.VerifyOptions{
			Roots:       roots,
			CurrentTime: now,
			KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		})
		assert.NoError(t, err)
	})

	t.Run("keeps legacy certificates without a CA key while they are valid", func(t *testing.T) {
		legacy := initial
		legacy.CAKey = ""
		got, err := ensurePostgresTLSCerts(svc, ns, legacy, start.Add(100*day))
		require.NoError(t, err)
		assert.Equal(t, legacy, got)
	})

	t.Run("rotates the CA when it cannot cover a fresh leaf", func(t *testing.T) {
		now := parseCert(t, initial.CACert).NotAfter.Add(-200 * day)
		got, err := ensurePostgresTLSCerts(svc, ns, initial, now)
		require.NoError(t, err)
		assert.NotEqual(t, initial.CACert, got.CACert)
		assert.True(t, parseCert(t, got.ServerCert).NotAfter.Before(parseCert(t, got.CACert).NotAfter))
	})

	t.Run("rotates a 10 year CA and leaf from older operators once", func(t *testing.T) {
		legacy := legacyMaterial(t, svc, ns, start, 10, 10, true)
		got, err := ensurePostgresTLSCerts(svc, ns, legacy, start)
		require.NoError(t, err)
		assert.NotEqual(t, legacy.CACert, got.CACert)
		assert.NotEqual(t, legacy.ServerCert, got.ServerCert)
		assertWithinPolicy(t, got, start)

		again, err := ensurePostgresTLSCerts(svc, ns, got, start.Add(day))
		require.NoError(t, err)
		assert.Equal(t, got, again, "a second reconcile must not reissue again")
	})

	t.Run("rotates a 10 year CA that has no stored key", func(t *testing.T) {
		legacy := legacyMaterial(t, svc, ns, start, 10, 10, false)
		got, err := ensurePostgresTLSCerts(svc, ns, legacy, start)
		require.NoError(t, err)
		assert.NotEqual(t, legacy.CACert, got.CACert)
		assertWithinPolicy(t, got, start)
	})

	t.Run("reissues a 10 year leaf under a CA that is within policy and keeps the CA", func(t *testing.T) {
		long := initial
		long.ServerCert, long.ServerKey = longLeaf(t, svc, ns, initial, start, 10)
		got, err := ensurePostgresTLSCerts(svc, ns, long, start)
		require.NoError(t, err)
		assert.Equal(t, initial.CACert, got.CACert)
		assert.Equal(t, initial.CAKey, got.CAKey)
		assert.NotEqual(t, long.ServerCert, got.ServerCert)
		assertWithinPolicy(t, got, start)
	})

	t.Run("rotates CA and leaf instead of signing with a CA key that does not match the CA", func(t *testing.T) {
		other, err := generatePostgresTLSCerts(svc, ns, start)
		require.NoError(t, err)
		mismatched := initial
		mismatched.CAKey = other.CAKey
		now := parseCert(t, initial.ServerCert).NotAfter.Add(-10 * day)

		got, err := ensurePostgresTLSCerts(svc, ns, mismatched, now)
		require.NoError(t, err)
		assert.NotEqual(t, initial.CACert, got.CACert)
		assert.NotEqual(t, other.CACert, got.CACert)
		assert.True(t, parseECKey(t, got.CAKey).PublicKey.Equal(parseCert(t, got.CACert).PublicKey))

		roots := x509.NewCertPool()
		roots.AddCert(parseCert(t, got.CACert))
		_, err = parseCert(t, got.ServerCert).Verify(x509.VerifyOptions{
			Roots:       roots,
			CurrentTime: now,
			KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		})
		assert.NoError(t, err, "the new leaf must chain to the CA clients trust")
	})

	t.Run("reissues a leaf whose key does not belong to the leaf and keeps the CA", func(t *testing.T) {
		other, err := generatePostgresTLSCerts(svc, ns, start)
		require.NoError(t, err)
		mismatched := initial
		mismatched.ServerKey = other.ServerKey

		got, err := ensurePostgresTLSCerts(svc, ns, mismatched, start)
		require.NoError(t, err)
		assert.Equal(t, initial.CACert, got.CACert)
		assert.Equal(t, initial.CAKey, got.CAKey)
		assert.NotEqual(t, initial.ServerCert, got.ServerCert)
		assertServes(t, got, start)
	})

	t.Run("reissues a leaf that was not signed by the stored CA and keeps the CA", func(t *testing.T) {
		other, err := generatePostgresTLSCerts(svc, ns, start)
		require.NoError(t, err)
		foreign := initial
		foreign.ServerCert, foreign.ServerKey = other.ServerCert, other.ServerKey

		got, err := ensurePostgresTLSCerts(svc, ns, foreign, start)
		require.NoError(t, err)
		assert.Equal(t, initial.CACert, got.CACert)
		assert.Equal(t, initial.CAKey, got.CAKey)
		assert.NotEqual(t, other.ServerCert, got.ServerCert)
		assertServes(t, got, start)
	})

	t.Run("rotates the CA when a mismatched leaf cannot be reissued under it", func(t *testing.T) {
		other, err := generatePostgresTLSCerts(svc, ns, start)
		require.NoError(t, err)
		foreign := initial
		foreign.CAKey = ""
		foreign.ServerCert, foreign.ServerKey = other.ServerCert, other.ServerKey

		got, err := ensurePostgresTLSCerts(svc, ns, foreign, start)
		require.NoError(t, err)
		assert.NotEqual(t, initial.CACert, got.CACert)
		assertServes(t, got, start)
	})

	t.Run("regenerates when stored material is unparseable", func(t *testing.T) {
		broken := initial
		broken.ServerCert = "not a certificate"
		got, err := ensurePostgresTLSCerts(svc, ns, broken, start)
		require.NoError(t, err)
		assert.NotEqual(t, initial.CACert, got.CACert)
		parseCert(t, got.ServerCert)
	})
}

func parseCert(t *testing.T, pemData string) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode([]byte(pemData))
	require.NotNil(t, block, "failed to decode PEM block")
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	return cert
}

func parseECKey(t *testing.T, pemData string) *ecdsa.PrivateKey {
	t.Helper()
	block, _ := pem.Decode([]byte(pemData))
	require.NotNil(t, block, "failed to decode PEM block")
	key, err := x509.ParseECPrivateKey(block.Bytes)
	require.NoError(t, err)
	return key
}

// assertWithinPolicy checks the CA and leaf lifetimes are no longer than the
// operator generates today and that the leaf chains to the CA.
func assertWithinPolicy(t *testing.T, m postgresTLSMaterial, now time.Time) {
	t.Helper()
	ca, leaf := parseCert(t, m.CACert), parseCert(t, m.ServerCert)
	assert.WithinDuration(t, now.AddDate(caValidityYears, 0, 0), ca.NotAfter, 2*time.Hour)
	assert.WithinDuration(t, now.AddDate(serverValidityYears, 0, 0), leaf.NotAfter, 2*time.Hour)
	assert.True(t, parseECKey(t, m.CAKey).PublicKey.Equal(ca.PublicKey))
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	_, err := leaf.Verify(x509.VerifyOptions{
		Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	assert.NoError(t, err)
}

// legacyMaterial builds a CA and leaf with the given lifetimes in years, like the
// 10 year certificates older operator versions generated. Those versions did not
// store the CA key, so withCAKey=false is the shape found on real upgrades.
func legacyMaterial(t *testing.T, svc, ns string, now time.Time, caYears, leafYears int, withCAKey bool) postgresTLSMaterial {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	caTmpl := &x509.Certificate{
		SerialNumber: bigSerial(t), Subject: pkix.Name{CommonName: svc + "-ca"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(caYears, 0, 0),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	caPEM, err := encodeCertPEM(caDER)
	require.NoError(t, err)
	caKeyPEM, err := encodeECKeyPEM(caKey)
	require.NoError(t, err)
	m := postgresTLSMaterial{CACert: caPEM}
	if withCAKey {
		m.CAKey = caKeyPEM
	}
	m.ServerCert, m.ServerKey = longLeaf(t, svc, ns, postgresTLSMaterial{CACert: caPEM, CAKey: caKeyPEM}, now, leafYears)
	return m
}

// longLeaf issues a leaf with the given lifetime in years under the CA in m.
func longLeaf(t *testing.T, svc, ns string, m postgresTLSMaterial, now time.Time, years int) (string, string) {
	t.Helper()
	ca, caKey := parseCert(t, m.CACert), parseECKey(t, m.CAKey)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: bigSerial(t), Subject: pkix.Name{CommonName: svc},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(years, 0, 0),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    postgresSANs(svc, ns),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	require.NoError(t, err)
	certPEM, err := encodeCertPEM(der)
	require.NoError(t, err)
	keyPEM, err := encodeECKeyPEM(key)
	require.NoError(t, err)
	return certPEM, keyPEM
}

func bigSerial(t *testing.T) *big.Int {
	t.Helper()
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	require.NoError(t, err)
	return n
}

// TestEnsurePostgresTLSCertsAcrossDaylightSaving pins instants whose wall clock
// date one year (or five) later has a different UTC offset. A certificate issued
// then must be kept by the next reconcile: the lifetime check runs in UTC, so
// issuing must not depend on the zone of the caller's clock.
func TestEnsurePostgresTLSCertsAcrossDaylightSaving(t *testing.T) {
	const svc, ns = "test-quay-database", "test-ns"
	cases := []struct {
		zone string
		at   [6]int // year, month, day, hour, minute, second in the zone
	}{
		{"America/New_York", [6]int{2026, 3, 10, 12, 0, 0}}, // leaf: EDT now, EST a year later
		{"America/New_York", [6]int{2026, 3, 8, 12, 0, 0}},  // CA: EDT now, EST five years later
		{"America/New_York", [6]int{2027, 11, 5, 12, 0, 0}}, // leaf: EDT now, EST a year later
		{"Australia/Sydney", [6]int{2026, 4, 4, 12, 0, 0}},  // AEDT now, AEST a year later (daylight saving ends 5 Apr 2026, 4 Apr 2027)
		{"Europe/London", [6]int{2027, 10, 30, 12, 0, 0}},   // BST now, GMT a year later (BST ends 31 Oct 2027, 29 Oct 2028)
	}
	for _, tc := range cases {
		loc, err := time.LoadLocation(tc.zone)
		require.NoError(t, err)
		a := tc.at
		now := time.Date(a[0], time.Month(a[1]), a[2], a[3], a[4], a[5], 0, loc)

		t.Run(tc.zone+" "+now.Format("2006-01-02"), func(t *testing.T) {
			issued, err := ensurePostgresTLSCerts(svc, ns, postgresTLSMaterial{}, now)
			require.NoError(t, err)

			again, err := ensurePostgresTLSCerts(svc, ns, issued, now.Add(time.Minute))
			require.NoError(t, err)
			assert.Equal(t, issued, again, "a second reconcile must not reissue what was just issued")
			assert.False(t, exceedsValidity(parseCert(t, issued.ServerCert), serverValidityYears))
			assert.False(t, exceedsValidity(parseCert(t, issued.CACert), caValidityYears))
		})
	}
}

// assertServes checks the leaf and its key belong together and that the leaf
// chains to the CA stored with it.
func assertServes(t *testing.T, m postgresTLSMaterial, now time.Time) {
	t.Helper()
	leaf := parseCert(t, m.ServerCert)
	assert.True(t, parseECKey(t, m.ServerKey).PublicKey.Equal(leaf.PublicKey), "server key must match the server certificate")
	roots := x509.NewCertPool()
	roots.AddCert(parseCert(t, m.CACert))
	_, err := leaf.Verify(x509.VerifyOptions{
		Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	assert.NoError(t, err, "server certificate must chain to the stored CA")
}
