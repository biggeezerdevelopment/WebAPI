package oauth2

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"webapi/internal/testcerts"
)

// decodeJWT checks token's RS256 signature against pub and returns its
// header and claims.
func decodeJWT(t *testing.T, token string, pub *rsa.PublicKey) (header, claims map[string]any) {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("assertion has %d parts, want 3", len(parts))
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
		t.Fatalf("signature does not verify: %v", err)
	}
	for i, dst := range []*map[string]any{&header, &claims} {
		raw, err := base64.RawURLEncoding.DecodeString(parts[i])
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, dst); err != nil {
			t.Fatal(err)
		}
	}
	return header, claims
}

func mustLoad(t *testing.T, pair *testcerts.RSAPair) *Certificate {
	t.Helper()
	cert, err := LoadCertificate(pair.CertFile, pair.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestAssertionHeadersAndClaims(t *testing.T) {
	pair := testcerts.NewRSA(t, 2048, false)
	cert := mustLoad(t, pair)
	now := time.Unix(1_800_000_000, 0)
	jwt, err := cert.assertion("client-1", "https://login.example/token", now)
	if err != nil {
		t.Fatal(err)
	}
	header, claims := decodeJWT(t, jwt, &pair.Key.PublicKey)

	sha1Sum := sha1.Sum(pair.Cert.Raw)
	sha256Sum := sha256.Sum256(pair.Cert.Raw)
	wantHeader := map[string]any{
		"alg":      "RS256",
		"typ":      "JWT",
		"x5t":      base64.RawURLEncoding.EncodeToString(sha1Sum[:]),
		"x5t#S256": base64.RawURLEncoding.EncodeToString(sha256Sum[:]),
	}
	if !reflect.DeepEqual(header, wantHeader) {
		t.Fatalf("header = %v, want %v", header, wantHeader)
	}
	wantClaims := map[string]any{
		"aud": "https://login.example/token",
		"iss": "client-1",
		"sub": "client-1",
		"iat": float64(now.Unix()),
		"nbf": float64(now.Unix()),
		"exp": float64(now.Add(5 * time.Minute).Unix()),
	}
	for key, want := range wantClaims {
		if claims[key] != want {
			t.Errorf("claim %s = %v, want %v", key, claims[key], want)
		}
	}
	if jti, _ := claims["jti"].(string); len(jti) != 32 {
		t.Errorf("jti = %q, want 32 hex characters", jti)
	}
}

func TestAssertionIDsAreUnique(t *testing.T) {
	pair := testcerts.NewRSA(t, 2048, false)
	cert := mustLoad(t, pair)
	now := time.Unix(1_800_000_000, 0)
	seen := map[any]bool{}
	for i := 0; i < 2; i++ {
		jwt, err := cert.assertion("client-1", "https://login.example/token", now)
		if err != nil {
			t.Fatal(err)
		}
		_, claims := decodeJWT(t, jwt, &pair.Key.PublicKey)
		if seen[claims["jti"]] {
			t.Fatalf("jti %v repeated", claims["jti"])
		}
		seen[claims["jti"]] = true
	}
}

func TestLoadCertificateAcceptsPKCS1(t *testing.T) {
	pair := testcerts.NewRSA(t, 2048, true)
	cert := mustLoad(t, pair)
	jwt, err := cert.assertion("client-1", "https://login.example/token", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	decodeJWT(t, jwt, &pair.Key.PublicKey)
}

func TestLoadCertificateRejects(t *testing.T) {
	good := testcerts.NewRSA(t, 2048, false)
	other := testcerts.WriteRSAKey(t, testcerts.NewRSA(t, 2048, false).Key, false)
	small := testcerts.NewRSA(t, 1024, false)
	ec := testcerts.New(t)
	missing := filepath.Join(t.TempDir(), "missing.pem")
	cases := []struct {
		name, cert, key, want, file string
	}{
		{"missing certificate", missing, good.KeyFile, "cannot be read", missing},
		{"no certificate block", good.KeyFile, good.KeyFile, "holds no PEM certificate", good.KeyFile},
		{"EC certificate", ec.ClientCertFile, good.KeyFile, "is not an RSA certificate", ec.ClientCertFile},
		{"missing key", good.CertFile, missing, "cannot be read", missing},
		{"EC key", good.CertFile, ec.ClientKeyFile, "is not an unencrypted RSA private key", ec.ClientKeyFile},
		{"mismatched key", good.CertFile, other, "does not match", other},
		{"small key", small.CertFile, small.KeyFile, "at least 2048 bits", small.KeyFile},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := LoadCertificate(c.cert, c.key)
			if err == nil {
				t.Fatal("LoadCertificate succeeded")
			}
			msg := err.Error()
			if !strings.Contains(msg, c.want) || !strings.Contains(msg, c.file) {
				t.Fatalf("err = %q, want it to contain %q and name %s", msg, c.want, c.file)
			}
			if strings.Contains(msg, "BEGIN") || strings.Contains(msg, "MII") {
				t.Fatalf("err quotes file contents: %q", msg)
			}
		})
	}
}
