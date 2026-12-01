// Typvia sync server
// Copyright (C) 2026 Typvia contributors
//
// This program is free software: you can redistribute it and/or modify it
// under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or (at
// your option) any later version.
//
// This program is distributed in the hope that it will be useful, but
// WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU Affero
// General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
package issuer

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var testNow = time.Unix(1_800_000_000, 0)

func TestEmbeddedRootIsApplesG3(t *testing.T) {
	t.Parallel()
	const want = "63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179"
	sum := sha256.Sum256(appleRootCAG3)
	if got := hexOf(sum[:]); got != want {
		t.Fatalf("embedded root fingerprint %s, want %s", got, want)
	}
}

func hexOf(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2)
	for _, v := range b {
		out = append(out, digits[v>>4], digits[v&15])
	}
	return string(out)
}

// --- Polar ---

func polarServer(t *testing.T, status int, body string, seen *map[string]any) *Polar {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/customer-portal/license-keys/validate" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		if seen != nil {
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, seen)
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return NewPolar(srv.URL, "FAKE_ORG", "FAKE_BENEFIT")
}

func TestPolarGrantedKeyWithoutAnEndIsOpenEnded(t *testing.T) {
	t.Parallel()
	var seen map[string]any
	p := polarServer(t, 200, `{"id":"FAKE_KEY_ID","status":"granted","expires_at":null}`, &seen)
	v, err := p.Check(context.Background(), "  FAKE-CODE  ")
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if v.Ref != "FAKE_KEY_ID" || v.Keep != "FAKE-CODE" || v.ExpiresAt != 0 {
		t.Fatalf("unexpected verdict: %+v", v)
	}
	if seen["key"] != "FAKE-CODE" || seen["organization_id"] != "FAKE_ORG" || seen["benefit_id"] != "FAKE_BENEFIT" {
		t.Fatalf("unexpected request body: %v", seen)
	}
}

func TestPolarCarriesAStatedEnd(t *testing.T) {
	t.Parallel()
	p := polarServer(t, 200, `{"id":"FAKE_KEY_ID","status":"granted","expires_at":"2027-01-02T03:04:05Z"}`, nil)
	v, err := p.Check(context.Background(), "FAKE-CODE")
	want := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC).UnixMilli()
	if err != nil || v.ExpiresAt != want {
		t.Fatalf("want end %d, got %+v (%v)", want, v, err)
	}
}

func TestPolarRefusals(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		status int
		body   string
	}{
		"unknown":     {404, `{"error":"ResourceNotFound","detail":"x"}`},
		"not a key":   {422, `{"detail":[]}`},
		"not granted": {200, `{"id":"FAKE_KEY_ID","status":"revoked"}`},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := polarServer(t, c.status, c.body, nil).Check(context.Background(), "FAKE-CODE")
			if !errors.Is(err, ErrNotEntitled) {
				t.Fatalf("want ErrNotEntitled, got %v", err)
			}
		})
	}
}

func TestPolarOutageIsNotARefusalAndNamesNoCode(t *testing.T) {
	t.Parallel()
	_, err := polarServer(t, 503, ``, nil).Check(context.Background(), "FAKE-CODE")
	if err == nil || errors.Is(err, ErrNotEntitled) {
		t.Fatalf("an outage must be its own error, got %v", err)
	}
	down := NewPolar("http://127.0.0.1:1", "FAKE_ORG", "")
	_, err = down.Check(context.Background(), "FAKE-CODE")
	if err == nil || errors.Is(err, ErrNotEntitled) || strings.Contains(err.Error(), "FAKE-CODE") {
		t.Fatalf("unreachable issuer: %v", err)
	}
}

// --- App Store ---

// fakeApple is a stand-in certificate chain shaped like Apple's.
type fakeApple struct {
	root    *x509.Certificate
	interm  *x509.Certificate
	leaf    *x509.Certificate
	leafKey *ecdsa.PrivateKey
}

func newFakeApple(t *testing.T, leafOID, intermOID asn1.ObjectIdentifier) fakeApple {
	t.Helper()
	mk := func(cn string, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, ca bool, oid asn1.ObjectIdentifier) (*x509.Certificate, *ecdsa.PrivateKey) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate key: %v", err)
		}
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(time.Now().UnixNano()),
			Subject:               pkix.Name{CommonName: cn},
			NotBefore:             testNow.Add(-time.Hour),
			NotAfter:              testNow.Add(24 * time.Hour),
			IsCA:                  ca,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		}
		if oid != nil {
			tmpl.ExtraExtensions = []pkix.Extension{{Id: oid, Value: []byte{0x05, 0x00}}}
		}
		signer, signerKey := tmpl, key
		if parent != nil {
			signer, signerKey = parent, parentKey
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signerKey)
		if err != nil {
			t.Fatalf("create certificate: %v", err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("parse certificate: %v", err)
		}
		return cert, key
	}
	root, rootKey := mk("FAKE ROOT", nil, nil, true, nil)
	interm, intermKey := mk("FAKE INTERMEDIATE", root, rootKey, true, intermOID)
	leaf, leafKey := mk("FAKE LEAF", interm, intermKey, false, leafOID)
	return fakeApple{root: root, interm: interm, leaf: leaf, leafKey: leafKey}
}

func (f fakeApple) sign(t *testing.T, payload map[string]any) string {
	t.Helper()
	header, _ := json.Marshal(map[string]any{"alg": "ES256", "x5c": []string{
		base64.StdEncoding.EncodeToString(f.leaf.Raw),
		base64.StdEncoding.EncodeToString(f.interm.Raw),
		base64.StdEncoding.EncodeToString(f.root.Raw),
	}})
	body, _ := json.Marshal(payload)
	signing := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(body)
	digest := sha256.Sum256([]byte(signing))
	r, s, err := ecdsa.Sign(rand.Reader, f.leafKey, digest[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return signing + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func (f fakeApple) issuer(allowSandbox bool) *AppStore {
	pool := x509.NewCertPool()
	pool.AddCert(f.root)
	return &AppStore{
		BundleID:     "dev.fake.app",
		Products:     set([]string{"FAKE_MONTHLY", "FAKE_YEARLY"}),
		AllowSandbox: allowSandbox,
		roots:        pool,
		now:          func() time.Time { return testNow },
	}
}

func goodTransaction() map[string]any {
	return map[string]any{
		"bundleId":              "dev.fake.app",
		"productId":             "FAKE_MONTHLY",
		"originalTransactionId": "FAKE_ORIGINAL_TX",
		"expiresDate":           testNow.Add(24 * time.Hour).UnixMilli(),
		"environment":           "Production",
	}
}

func TestAppStoreAcceptsAGenuineTransaction(t *testing.T) {
	t.Parallel()
	f := newFakeApple(t, oidAppleReceiptLeaf, oidAppleIntermediate)
	v, err := f.issuer(false).Check(context.Background(), f.sign(t, goodTransaction()))
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	want := testNow.Add(24 * time.Hour).UnixMilli()
	if v.Ref != "FAKE_ORIGINAL_TX" || v.Keep != "FAKE_ORIGINAL_TX" || v.ExpiresAt != want {
		t.Fatalf("unexpected verdict: %+v", v)
	}
}

func TestAppStoreRefusals(t *testing.T) {
	t.Parallel()
	f := newFakeApple(t, oidAppleReceiptLeaf, oidAppleIntermediate)
	with := func(k string, v any) map[string]any {
		tx := goodTransaction()
		tx[k] = v
		return tx
	}
	stranger := newFakeApple(t, oidAppleReceiptLeaf, oidAppleIntermediate)
	unmarked := newFakeApple(t, nil, oidAppleIntermediate)
	tampered := func() string {
		parts := strings.Split(f.sign(t, goodTransaction()), ".")
		body, _ := json.Marshal(with("expiresDate", testNow.Add(999*time.Hour).UnixMilli()))
		parts[1] = base64.RawURLEncoding.EncodeToString(body)
		return strings.Join(parts, ".")
	}
	cases := map[string]string{
		"another app":          f.sign(t, with("bundleId", "dev.other.app")),
		"another product":      f.sign(t, with("productId", "FAKE_OTHER")),
		"run out":              f.sign(t, with("expiresDate", testNow.UnixMilli())),
		"refunded":             f.sign(t, with("revocationDate", testNow.UnixMilli())),
		"sandbox":              f.sign(t, with("environment", "Sandbox")),
		"no transaction id":    f.sign(t, with("originalTransactionId", "")),
		"payload changed":      tampered(),
		"signed by a stranger": stranger.sign(t, goodTransaction()),
		"leaf without marker":  unmarked.sign(t, goodTransaction()),
		"not a JWS":            "FAKE.NOT",
	}
	for name, jws := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := f.issuer(false).Check(context.Background(), jws); !errors.Is(err, ErrNotEntitled) {
				t.Fatalf("want ErrNotEntitled, got %v", err)
			}
		})
	}
}

func TestAppStoreSandboxOnlyWhenAllowed(t *testing.T) {
	t.Parallel()
	f := newFakeApple(t, oidAppleReceiptLeaf, oidAppleIntermediate)
	tx := goodTransaction()
	tx["environment"] = "Sandbox"
	if _, err := f.issuer(true).Check(context.Background(), f.sign(t, tx)); err != nil {
		t.Fatalf("a test server takes sandbox purchases: %v", err)
	}
}

func TestAppStoreRecheck(t *testing.T) {
	t.Parallel()
	f := newFakeApple(t, oidAppleReceiptLeaf, oidAppleIntermediate)
	a := f.issuer(false)
	if _, err := a.Recheck(context.Background(), "FAKE_ORIGINAL_TX"); !errors.Is(err, ErrCannotRecheck) {
		t.Fatalf("without API access there is nothing to ask, got %v", err)
	}

	renewed := goodTransaction()
	renewed["expiresDate"] = testNow.Add(48 * time.Hour).UnixMilli()
	lapsed := goodTransaction()
	lapsed["expiresDate"] = testNow.Add(-time.Hour).UnixMilli()
	answer := map[string]any{"data": []any{map[string]any{"lastTransactions": []any{
		map[string]any{"originalTransactionId": "FAKE_ORIGINAL_TX", "signedTransactionInfo": f.sign(t, lapsed)},
		map[string]any{"originalTransactionId": "FAKE_ORIGINAL_TX", "signedTransactionInfo": f.sign(t, renewed)},
	}}}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/inApps/v1/subscriptions/FAKE_ORIGINAL_TX" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if parts := strings.Split(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), "."); len(parts) != 3 {
			t.Errorf("request must carry a signed bearer")
		}
		_ = json.NewEncoder(w).Encode(answer)
	}))
	t.Cleanup(srv.Close)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	a.API = &AppStoreAPI{BaseURL: srv.URL, IssuerID: "FAKE_ISSUER", KeyID: "FAKE_KID", Key: key, client: newClient()}

	v, err := a.Recheck(context.Background(), "FAKE_ORIGINAL_TX")
	if err != nil || v.ExpiresAt != testNow.Add(48*time.Hour).UnixMilli() || v.Ref != "FAKE_ORIGINAL_TX" {
		t.Fatalf("want the renewed end, got %+v (%v)", v, err)
	}
	if _, err := a.Recheck(context.Background(), "FAKE_UNKNOWN_TX"); !errors.Is(err, ErrNotEntitled) {
		t.Fatalf("an unknown subscription is not entitled, got %v", err)
	}
}

// --- Play ---

func playIssuer(t *testing.T, subscription string, status int) (*Play, *int) {
	t.Helper()
	tokenCalls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			tokenCalls++
			_ = r.ParseForm()
			if r.Form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" || strings.Count(r.Form.Get("assertion"), ".") != 2 {
				t.Errorf("unexpected token request")
			}
			_, _ = io.WriteString(w, `{"access_token":"FAKE_ACCESS","expires_in":3600}`)
		case r.URL.Path == "/androidpublisher/v3/applications/dev.fake.app/purchases/subscriptionsv2/tokens/FAKE_PURCHASE_TOKEN":
			if r.Header.Get("Authorization") != "Bearer FAKE_ACCESS" {
				t.Errorf("request must carry the access token")
			}
			w.WriteHeader(status)
			_, _ = io.WriteString(w, subscription)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	file, _ := json.Marshal(map[string]string{
		"client_email": "fake@example.invalid",
		"private_key":  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		"token_uri":    srv.URL + "/token",
	})
	path := filepath.Join(t.TempDir(), "account.json")
	if err := os.WriteFile(path, file, 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}
	p, err := LoadPlay(srv.URL, "dev.fake.app", []string{"FAKE_SUB"}, false, path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	p.now = func() time.Time { return testNow }
	return p, &tokenCalls
}

func playSubscription(state, product string, expiry time.Time, extra string) string {
	return `{"subscriptionState":"` + state + `","lineItems":[{"productId":"` + product + `","expiryTime":"` + expiry.UTC().Format(time.RFC3339) + `"}]` + extra + `}`
}

func TestPlayAcceptsARunningSubscriptionAndReusesItsAccessToken(t *testing.T) {
	t.Parallel()
	end := testNow.Add(72 * time.Hour)
	p, tokenCalls := playIssuer(t, playSubscription("SUBSCRIPTION_STATE_ACTIVE", "FAKE_SUB", end, ""), 200)
	for range 2 {
		v, err := p.Check(context.Background(), "FAKE_PURCHASE_TOKEN")
		if err != nil || v.ExpiresAt != end.UnixMilli() || v.Ref != "FAKE_PURCHASE_TOKEN" {
			t.Fatalf("unexpected verdict: %+v (%v)", v, err)
		}
	}
	if *tokenCalls != 1 {
		t.Fatalf("the access token must be reused, got %d token requests", *tokenCalls)
	}
}

func TestPlayRefusals(t *testing.T) {
	t.Parallel()
	future, past := testNow.Add(time.Hour), testNow.Add(-time.Hour)
	cases := map[string]struct {
		body   string
		status int
	}{
		"expired state":   {playSubscription("SUBSCRIPTION_STATE_EXPIRED", "FAKE_SUB", future, ""), 200},
		"on hold":         {playSubscription("SUBSCRIPTION_STATE_ON_HOLD", "FAKE_SUB", future, ""), 200},
		"another product": {playSubscription("SUBSCRIPTION_STATE_ACTIVE", "FAKE_OTHER", future, ""), 200},
		"period over":     {playSubscription("SUBSCRIPTION_STATE_CANCELED", "FAKE_SUB", past, ""), 200},
		"tester purchase": {playSubscription("SUBSCRIPTION_STATE_ACTIVE", "FAKE_SUB", future, `,"testPurchase":{}`), 200},
		"unknown token":   {`{}`, 404},
		"token gone":      {`{}`, 410},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p, _ := playIssuer(t, c.body, c.status)
			if _, err := p.Check(context.Background(), "FAKE_PURCHASE_TOKEN"); !errors.Is(err, ErrNotEntitled) {
				t.Fatalf("want ErrNotEntitled, got %v", err)
			}
		})
	}
}

func TestPlayOutageIsNotARefusalAndNamesNoToken(t *testing.T) {
	t.Parallel()
	p, _ := playIssuer(t, ``, 500)
	_, err := p.Check(context.Background(), "FAKE_PURCHASE_TOKEN")
	if err == nil || errors.Is(err, ErrNotEntitled) || strings.Contains(err.Error(), "FAKE_PURCHASE_TOKEN") {
		t.Fatalf("an outage must be its own error without the token: %v", err)
	}
}
