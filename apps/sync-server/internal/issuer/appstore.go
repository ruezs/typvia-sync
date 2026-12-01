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
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

//go:embed apple_root_ca_g3.cer
var appleRootCAG3 []byte

// Extensions Apple puts on the certificates that sign App Store receipts:
// the intermediate and the leaf each carry their own marker.
var (
	oidAppleIntermediate = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 6, 2, 1}
	oidAppleReceiptLeaf  = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 6, 11, 1}
)

// App Store Server API hosts.
const (
	AppStoreURL        = "https://api.storekit.itunes.apple.com"
	AppStoreSandboxURL = "https://api.storekit-sandbox.itunes.apple.com"
)

// AppStore confirms subscriptions bought in the iOS app. A client shows the
// transaction as Apple signed it; the signature is checked against Apple's
// root here, with no call to Apple.
type AppStore struct {
	BundleID string
	// Products are the subscription product ids that count.
	Products map[string]bool
	// AllowSandbox accepts sandbox purchases, which cost nothing; test
	// servers only.
	AllowSandbox bool
	// API, when set, lets the server ask Apple about a subscription on its
	// own. Without it, renewals reach the server when the app shows them.
	API *AppStoreAPI

	roots *x509.CertPool
	now   func() time.Time
}

// AppStoreAPI holds what signs requests to the App Store Server API.
type AppStoreAPI struct {
	BaseURL  string
	IssuerID string
	KeyID    string
	Key      *ecdsa.PrivateKey
	client   *http.Client
}

// NewAppStore builds the issuer trusting Apple's root.
func NewAppStore(bundleID string, products []string, allowSandbox bool) (*AppStore, error) {
	root, err := x509.ParseCertificate(appleRootCAG3)
	if err != nil {
		return nil, fmt.Errorf("parse embedded root: %w", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	return &AppStore{BundleID: bundleID, Products: set(products), AllowSandbox: allowSandbox, roots: pool, now: time.Now}, nil
}

// LoadAppStoreAPI reads the private key Apple issued for the App Store
// Server API from a PKCS#8 PEM file.
func LoadAppStoreAPI(baseURL, issuerID, keyID, keyFile string) (*AppStoreAPI, error) {
	raw, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, errors.New("read app store key file")
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("app store key file is not PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("app store key is not PKCS#8")
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, errors.New("app store key must be a P-256 key")
	}
	return &AppStoreAPI{BaseURL: strings.TrimRight(baseURL, "/"), IssuerID: issuerID, KeyID: keyID, Key: key, client: newClient()}, nil
}

// appStoreTransaction is the part of a signed transaction that decides.
type appStoreTransaction struct {
	BundleID              string `json:"bundleId"`
	ProductID             string `json:"productId"`
	OriginalTransactionID string `json:"originalTransactionId"`
	ExpiresDate           int64  `json:"expiresDate"`
	RevocationDate        int64  `json:"revocationDate"`
	Environment           string `json:"environment"`
}

// Check verifies a signed transaction a client submitted. Everything wrong
// with it reads the same from outside.
func (a *AppStore) Check(_ context.Context, jws string) (Verdict, error) {
	return a.judge(jws)
}

func (a *AppStore) judge(jws string) (Verdict, error) {
	payload, err := a.verify(strings.TrimSpace(jws))
	if err != nil {
		return Verdict{}, ErrNotEntitled
	}
	var tx appStoreTransaction
	if err := json.Unmarshal(payload, &tx); err != nil {
		return Verdict{}, ErrNotEntitled
	}
	sandbox := tx.Environment != "Production"
	switch {
	case tx.BundleID != a.BundleID, !a.Products[tx.ProductID], tx.OriginalTransactionID == "":
		return Verdict{}, ErrNotEntitled
	case sandbox && !a.AllowSandbox:
		return Verdict{}, ErrNotEntitled
	case tx.RevocationDate > 0, tx.ExpiresDate <= a.now().UnixMilli():
		return Verdict{}, ErrNotEntitled
	}
	return Verdict{Ref: tx.OriginalTransactionID, Keep: tx.OriginalTransactionID, ExpiresAt: tx.ExpiresDate}, nil
}

// verify checks a compact JWS against the certificate chain it carries,
// which must end at the trusted root, and returns its payload.
func (a *AppStore) verify(jws string) ([]byte, error) {
	parts := strings.Split(jws, ".")
	if len(parts) != 3 {
		return nil, errors.New("not a compact JWS")
	}
	headerRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, err
	}
	var header struct {
		Alg string   `json:"alg"`
		X5c []string `json:"x5c"`
	}
	if err := json.Unmarshal(headerRaw, &header); err != nil {
		return nil, err
	}
	if header.Alg != "ES256" || len(header.X5c) < 2 {
		return nil, errors.New("unexpected JWS header")
	}
	certs := make([]*x509.Certificate, 0, len(header.X5c))
	for _, enc := range header.X5c {
		der, err := base64.StdEncoding.DecodeString(enc)
		if err != nil {
			return nil, err
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		certs = append(certs, c)
	}
	leaf, intermediate := certs[0], certs[1]
	if !hasExtension(leaf, oidAppleReceiptLeaf) || !hasExtension(intermediate, oidAppleIntermediate) {
		return nil, errors.New("certificates are not for App Store receipts")
	}
	// Apple's own extensions are not ones the verifier knows; where they
	// are marked critical they would fail the chain for no reason.
	leaf.UnhandledCriticalExtensions = withoutApple(leaf.UnhandledCriticalExtensions)
	intermediate.UnhandledCriticalExtensions = withoutApple(intermediate.UnhandledCriticalExtensions)
	intermediates := x509.NewCertPool()
	intermediates.AddCert(intermediate)
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         a.roots,
		Intermediates: intermediates,
		CurrentTime:   a.now(),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return nil, err
	}
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("leaf key is not ECDSA")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		return nil, errors.New("bad signature encoding")
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(pub, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return nil, errors.New("signature does not verify")
	}
	return base64.RawURLEncoding.DecodeString(parts[1])
}

// withoutApple drops identifiers under Apple's arc.
func withoutApple(ids []asn1.ObjectIdentifier) []asn1.ObjectIdentifier {
	apple := asn1.ObjectIdentifier{1, 2, 840, 113635}
	var out []asn1.ObjectIdentifier
	for _, id := range ids {
		if len(id) < len(apple) || !id[:len(apple)].Equal(apple) {
			out = append(out, id)
		}
	}
	return out
}

func hasExtension(c *x509.Certificate, oid asn1.ObjectIdentifier) bool {
	for _, ext := range c.Extensions {
		if ext.Id.Equal(oid) {
			return true
		}
	}
	return false
}

// Recheck asks Apple for the subscription's latest transaction and judges
// that. kept is the original transaction id.
func (a *AppStore) Recheck(ctx context.Context, kept string) (Verdict, error) {
	if a.API == nil {
		return Verdict{}, ErrCannotRecheck
	}
	token, err := a.API.token(a.BundleID, a.now())
	if err != nil {
		return Verdict{}, err
	}
	status, raw, err := getJSON(ctx, a.API.client, a.API.BaseURL+"/inApps/v1/subscriptions/"+url.PathEscape(kept), token)
	if err != nil {
		return Verdict{}, err
	}
	switch status {
	case http.StatusOK:
	case http.StatusNotFound, http.StatusBadRequest:
		return Verdict{}, ErrNotEntitled
	default:
		return Verdict{}, fmt.Errorf("issuer answered %d", status)
	}
	var answer struct {
		Data []struct {
			LastTransactions []struct {
				OriginalTransactionID string `json:"originalTransactionId"`
				SignedTransactionInfo string `json:"signedTransactionInfo"`
			} `json:"lastTransactions"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &answer); err != nil {
		return Verdict{}, errors.New("issuer answer not understood")
	}
	// A subscription that was upgraded or crossgraded shows up as several
	// entries; any one still running counts.
	for _, group := range answer.Data {
		for _, last := range group.LastTransactions {
			if v, err := a.judge(last.SignedTransactionInfo); err == nil {
				v.Ref, v.Keep = kept, kept
				return v, nil
			}
		}
	}
	return Verdict{}, ErrNotEntitled
}

// token signs the short-lived bearer the App Store Server API expects.
func (api *AppStoreAPI) token(bundleID string, now time.Time) (string, error) {
	header, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": api.KeyID, "typ": "JWT"})
	claims, _ := json.Marshal(map[string]any{
		"iss": api.IssuerID,
		"iat": now.Unix(),
		"exp": now.Add(5 * time.Minute).Unix(),
		"aud": "appstoreconnect-v1",
		"bid": bundleID,
	})
	signing := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(claims)
	digest := sha256.Sum256([]byte(signing))
	r, s, err := ecdsa.Sign(rand.Reader, api.Key, digest[:])
	if err != nil {
		return "", errors.New("sign app store token")
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return signing + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func set(items []string) map[string]bool {
	out := make(map[string]bool, len(items))
	for _, item := range items {
		if item = strings.TrimSpace(item); item != "" {
			out[item] = true
		}
	}
	return out
}
