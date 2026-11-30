package testcerts

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// RSAPair is a self-signed RSA certificate and its private key, both written
// to files, for OAuth2 client-assertion tests.
type RSAPair struct {
	CertFile string
	KeyFile  string
	Cert     *x509.Certificate
	Key      *rsa.PrivateKey
}

// NewRSA writes a self-signed certificate for a fresh RSA key of the given
// size. pkcs1 writes the key as "RSA PRIVATE KEY"; otherwise it is PKCS#8.
func NewRSA(t testing.TB, bits int, pkcs1 bool) *RSAPair {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(10),
		Subject:      pkix.Name{CommonName: "oauth2 client"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	certFile := filepath.Join(t.TempDir(), "client.crt")
	writeCert(t, certFile, der)
	return &RSAPair{CertFile: certFile, KeyFile: WriteRSAKey(t, key, pkcs1), Cert: cert, Key: key}
}

// WriteRSAKey writes key to a new file and returns its path. pkcs1 selects
// the "RSA PRIVATE KEY" encoding; otherwise it is PKCS#8 "PRIVATE KEY".
func WriteRSAKey(t testing.TB, key *rsa.PrivateKey, pkcs1 bool) string {
	t.Helper()
	block := &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}
	if !pkcs1 {
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		block = &pem.Block{Type: "PRIVATE KEY", Bytes: der}
	}
	path := filepath.Join(t.TempDir(), "client.key")
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
