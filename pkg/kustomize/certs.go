package kustomize

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"time"
)

const (
	// caValidityYears is how long a generated CA is valid. Five years limits how
	// long a classical signature key stays trusted while giving the CA room to
	// outlive several leaf renewals.
	caValidityYears = 5
	// serverValidityYears is how long a generated server certificate is valid.
	serverValidityYears = 1
	// certRenewBefore is the window before expiry in which the operator reissues
	// the server certificate on reconcile. 30 days leaves time to recover from an
	// operator outage or a failed rollout before the certificate really expires.
	certRenewBefore = 30 * 24 * time.Hour
)

// postgresTLSMaterial is the PEM encoded CA and server certificate set for a
// managed PostgreSQL service. The CA key is kept so the server certificate can be
// renewed under the same CA: clients that already trust the CA keep working.
type postgresTLSMaterial struct {
	CACert     string
	CAKey      string
	ServerCert string
	ServerKey  string
}

// ensurePostgresTLSCerts returns the stored certificates when they are still good
// and reissues what is needed when they are not:
//   - nothing stored or unparseable: new CA and server certificate;
//   - CA unable to cover a fresh server certificate, or valid for longer than the
//     CA lifetime generated today (certificates from older operator versions are
//     valid for 10 years): new CA and server certificate;
//   - server certificate inside the renewal window, expired, valid for longer
//     than the server lifetime generated today, signed by another CA, or issued
//     for another key than the stored one: new server certificate under the
//     stored CA. When the stored CA key is missing (secrets written by earlier
//     operator versions) or does not belong to the stored CA, nothing is signed
//     with it and the CA is rotated too.
//
// A reissued certificate is within policy, so each rule fires once.
func ensurePostgresTLSCerts(serviceName, namespace string, current postgresTLSMaterial, now time.Time) (postgresTLSMaterial, error) {
	// Lifetimes are issued and checked in UTC, the zone certificates carry. In a
	// zone with daylight saving, a year added to local time is an hour longer or
	// shorter in UTC, which exceedsValidity would take for an over-long lifetime.
	now = now.UTC()
	caCert, err := parseCertPEM(current.CACert)
	if err != nil {
		return generatePostgresTLSCerts(serviceName, namespace, now)
	}
	serverCert, err := parseCertPEM(current.ServerCert)
	if err != nil {
		return generatePostgresTLSCerts(serviceName, namespace, now)
	}
	serverKey, err := parseECKeyPEM(current.ServerKey)
	if err != nil {
		return generatePostgresTLSCerts(serviceName, namespace, now)
	}

	// The CA must outlive a server certificate issued now plus the renewal window,
	// and must not be valid for longer than a CA generated now.
	if now.AddDate(serverValidityYears, 0, 0).Add(certRenewBefore).After(caCert.NotAfter) ||
		exceedsValidity(caCert, caValidityYears) {
		return generatePostgresTLSCerts(serviceName, namespace, now)
	}

	// Stored material is kept only while it is usable as it is: the leaf is out of
	// the renewal window and within policy, and the Secret holds a key that belongs
	// to the leaf and a leaf signed by the stored CA. Anything else is reissued
	// under the stored CA below, which also covers a hand-edited or partly
	// restored Secret. Signature and CA flags are checked here, not expiry, so an
	// expired leaf is renewed under its CA instead of rotating the CA.
	if now.Add(certRenewBefore).Before(serverCert.NotAfter) && !exceedsValidity(serverCert, serverValidityYears) &&
		serverKey.PublicKey.Equal(serverCert.PublicKey) && serverCert.CheckSignatureFrom(caCert) == nil {
		return current, nil
	}

	caKey, err := parseECKeyPEM(current.CAKey)
	if err != nil || !caKey.PublicKey.Equal(caCert.PublicKey) {
		return generatePostgresTLSCerts(serviceName, namespace, now)
	}
	serverDER, serverKeyPEM, err := issueServerCert(serviceName, namespace, caCert, caKey, now)
	if err != nil {
		return postgresTLSMaterial{}, err
	}
	serverCertPEM, err := encodeCertPEM(serverDER)
	if err != nil {
		return postgresTLSMaterial{}, err
	}
	current.ServerCert = serverCertPEM
	current.ServerKey = serverKeyPEM
	return current, nil
}

// exceedsValidity reports whether cert is valid for longer than a certificate the
// operator generates with the given lifetime in years. Generated certificates
// start an hour in the past; a minute of slack absorbs second truncation.
func exceedsValidity(cert *x509.Certificate, years int) bool {
	return cert.NotAfter.After(cert.NotBefore.Add(time.Hour).AddDate(years, 0, 0).Add(time.Minute))
}

// generatePostgresTLSCerts generates a self-signed CA and server certificate for
// a PostgreSQL service. The server certificate includes SANs for all in-cluster
// DNS names.
func generatePostgresTLSCerts(serviceName, namespace string, now time.Time) (postgresTLSMaterial, error) {
	now = now.UTC() // see ensurePostgresTLSCerts
	caKeyPair, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return postgresTLSMaterial{}, fmt.Errorf("generating CA key: %w", err)
	}

	caTemplate := &x509.Certificate{
		Subject: pkix.Name{
			CommonName: serviceName + "-ca",
		},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(caValidityYears, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKeyPair.PublicKey, caKeyPair)
	if err != nil {
		return postgresTLSMaterial{}, fmt.Errorf("creating CA certificate: %w", err)
	}

	caParsed, err := x509.ParseCertificate(caDER)
	if err != nil {
		return postgresTLSMaterial{}, fmt.Errorf("parsing CA certificate: %w", err)
	}

	serverDER, serverKeyPEM, err := issueServerCert(serviceName, namespace, caParsed, caKeyPair, now)
	if err != nil {
		return postgresTLSMaterial{}, err
	}

	caCertPEM, err := encodeCertPEM(caDER)
	if err != nil {
		return postgresTLSMaterial{}, err
	}

	caKeyPEM, err := encodeECKeyPEM(caKeyPair)
	if err != nil {
		return postgresTLSMaterial{}, err
	}

	serverCertPEM, err := encodeCertPEM(serverDER)
	if err != nil {
		return postgresTLSMaterial{}, err
	}

	return postgresTLSMaterial{
		CACert:     caCertPEM,
		CAKey:      caKeyPEM,
		ServerCert: serverCertPEM,
		ServerKey:  serverKeyPEM,
	}, nil
}

// issueServerCert creates a new server key pair and a certificate for it signed by
// the given CA. It returns the DER certificate and the PEM encoded server key.
func issueServerCert(
	serviceName, namespace string, caCert *x509.Certificate, caKey *ecdsa.PrivateKey, now time.Time,
) ([]byte, string, error) {
	serverKeyPair, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", fmt.Errorf("generating server key: %w", err)
	}

	serverTemplate := &x509.Certificate{
		Subject: pkix.Name{
			CommonName: serviceName,
		},
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.AddDate(serverValidityYears, 0, 0),
		KeyUsage:  x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageServerAuth,
		},
		DNSNames: postgresSANs(serviceName, namespace),
	}

	serverDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, caCert, &serverKeyPair.PublicKey, caKey)
	if err != nil {
		return nil, "", fmt.Errorf("creating server certificate: %w", err)
	}

	serverKeyPEM, err := encodeECKeyPEM(serverKeyPair)
	if err != nil {
		return nil, "", err
	}
	return serverDER, serverKeyPEM, nil
}

// postgresSANs returns the DNS Subject Alternative Names for a PostgreSQL
// service running in the given namespace.
func postgresSANs(serviceName, namespace string) []string {
	return []string{
		serviceName,
		serviceName + "." + namespace,
		serviceName + "." + namespace + ".svc",
		serviceName + "." + namespace + ".svc.cluster.local",
		"localhost",
	}
}

func encodeCertPEM(derBytes []byte) (string, error) {
	var buf bytes.Buffer
	if err := pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: derBytes}); err != nil {
		return "", fmt.Errorf("encoding certificate PEM: %w", err)
	}
	return buf.String(), nil
}

func encodeECKeyPEM(key *ecdsa.PrivateKey) (string, error) {
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return "", fmt.Errorf("marshaling EC private key: %w", err)
	}
	var buf bytes.Buffer
	if err := pem.Encode(&buf, &pem.Block{Type: "EC PRIVATE KEY", Bytes: der}); err != nil {
		return "", fmt.Errorf("encoding key PEM: %w", err)
	}
	return buf.String(), nil
}

func parseCertPEM(data string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(data))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("no PEM certificate found")
	}
	return x509.ParseCertificate(block.Bytes)
}

func parseECKeyPEM(data string) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(data))
	if block == nil || block.Type != "EC PRIVATE KEY" {
		return nil, fmt.Errorf("no PEM EC private key found")
	}
	return x509.ParseECPrivateKey(block.Bytes)
}
