package oauth2

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

const (
	// minRSABits is the smallest key accepted for signing assertions.
	minRSABits = 2048
	// assertionLifetime is how long a signed client assertion is valid.
	assertionLifetime = 5 * time.Minute
)

// Certificate is a client certificate's RSA key and the thumbprints a token
// server uses to find the certificate it registered.
type Certificate struct {
	key     *rsa.PrivateKey
	x5t     string // base64url SHA-1 of the DER certificate
	x5tS256 string // base64url SHA-256 of the DER certificate
}

// LoadCertificate reads a PEM certificate and its PEM RSA private key
// (PKCS#1 or PKCS#8). The key must be at least 2048 bits and match the
// certificate. Errors name the file, never its contents.
func LoadCertificate(certFile, keyFile string) (*Certificate, error) {
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		return nil, fmt.Errorf("client_cert_file %s cannot be read", certFile)
	}
	der := firstBlock(certPEM, func(typ string) bool { return typ == "CERTIFICATE" })
	if der == nil {
		return nil, fmt.Errorf("client_cert_file %s holds no PEM certificate", certFile)
	}
	cert, err := x509.ParseCertificate(der.Bytes)
	if err != nil {
		return nil, fmt.Errorf("client_cert_file %s holds an invalid certificate", certFile)
	}
	certKey, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("client_cert_file %s is not an RSA certificate", certFile)
	}

	keyPEM, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, fmt.Errorf("client_key_file %s cannot be read", keyFile)
	}
	key, err := parseRSAKey(keyPEM)
	if err != nil {
		return nil, fmt.Errorf("client_key_file %s is not an unencrypted RSA private key", keyFile)
	}
	if bits := key.N.BitLen(); bits < minRSABits {
		return nil, fmt.Errorf("client_key_file %s holds a %d-bit key; at least 2048 bits are required", keyFile, bits)
	}
	if !key.PublicKey.Equal(certKey) {
		return nil, fmt.Errorf("client_key_file %s does not match client_cert_file %s", keyFile, certFile)
	}
	sha1Sum := sha1.Sum(der.Bytes)
	sha256Sum := sha256.Sum256(der.Bytes)
	return &Certificate{key: key, x5t: b64(sha1Sum[:]), x5tS256: b64(sha256Sum[:])}, nil
}

// firstBlock returns the first PEM block whose type matches.
func firstBlock(data []byte, match func(string) bool) *pem.Block {
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return nil
		}
		if match(block.Type) {
			return block
		}
	}
}

// parseRSAKey parses the first private-key block as PKCS#1 or PKCS#8 RSA.
func parseRSAKey(data []byte) (*rsa.PrivateKey, error) {
	block := firstBlock(data, func(typ string) bool { return strings.HasSuffix(typ, "PRIVATE KEY") })
	if block == nil {
		return nil, errors.New("no private key")
	}
	switch block.Type {
	case "RSA PRIVATE KEY":
		return x509.ParsePKCS1PrivateKey(block.Bytes)
	case "PRIVATE KEY":
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		key, ok := parsed.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("not RSA")
		}
		return key, nil
	}
	return nil, errors.New("unsupported key type")
}

// assertion returns a client assertion for clientID, addressed to audience
// (the token URL), signed with RS256 and valid for assertionLifetime.
func (c *Certificate) assertion(clientID, audience string, now time.Time) (string, error) {
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return "", errors.New("generating the assertion ID failed")
	}
	header, err := json.Marshal(map[string]string{
		"alg": "RS256", "typ": "JWT", "x5t": c.x5t, "x5t#S256": c.x5tS256,
	})
	if err != nil {
		return "", errors.New("encoding the assertion failed")
	}
	claims, err := json.Marshal(map[string]any{
		"aud": audience,
		"iss": clientID,
		"sub": clientID,
		"jti": hex.EncodeToString(id),
		"iat": now.Unix(),
		"nbf": now.Unix(),
		"exp": now.Add(assertionLifetime).Unix(),
	})
	if err != nil {
		return "", errors.New("encoding the assertion failed")
	}
	signing := b64(header) + "." + b64(claims)
	digest := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, c.key, crypto.SHA256, digest[:])
	if err != nil {
		return "", errors.New("signing the assertion failed")
	}
	return signing + "." + b64(sig), nil
}

// b64 is unpadded base64url, as JWTs use.
func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
