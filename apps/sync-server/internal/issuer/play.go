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
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// PlayURL is the Google Play Developer API.
const PlayURL = "https://androidpublisher.googleapis.com"

const playScope = "https://www.googleapis.com/auth/androidpublisher"

// Play confirms subscriptions bought in the Android app by asking Google
// about the purchase token, as a service account.
type Play struct {
	BaseURL string
	Package string
	// Products are the subscription product ids that count.
	Products map[string]bool
	// AllowTest accepts licence-tester purchases, which cost nothing; test
	// servers only.
	AllowTest bool

	account playAccount
	client  *http.Client
	now     func() time.Time

	mu           sync.Mutex
	access       string
	accessExpiry time.Time
}

// playAccount is the part of a service account key file that is used.
type playAccount struct {
	Email    string
	TokenURL string
	Key      *rsa.PrivateKey
}

// LoadPlay reads a service account key file as downloaded from Google
// Cloud and builds the issuer.
func LoadPlay(baseURL, pkg string, products []string, allowTest bool, keyFile string) (*Play, error) {
	raw, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, errors.New("read play service account file")
	}
	var file struct {
		ClientEmail string `json:"client_email"`
		PrivateKey  string `json:"private_key"`
		TokenURI    string `json:"token_uri"`
	}
	if err := json.Unmarshal(raw, &file); err != nil || file.ClientEmail == "" || file.TokenURI == "" {
		return nil, errors.New("play service account file is not a key file")
	}
	block, _ := pem.Decode([]byte(file.PrivateKey))
	if block == nil {
		return nil, errors.New("play service account key is not PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("play service account key is not PKCS#8")
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("play service account key must be RSA")
	}
	return &Play{
		BaseURL:   strings.TrimRight(baseURL, "/"),
		Package:   pkg,
		Products:  set(products),
		AllowTest: allowTest,
		account:   playAccount{Email: file.ClientEmail, TokenURL: file.TokenURI, Key: key},
		client:    newClient(),
		now:       time.Now,
	}, nil
}

// States in which a subscription still gives access. A cancelled one runs
// to the end of the period already paid for.
var playEntitledStates = map[string]bool{
	"SUBSCRIPTION_STATE_ACTIVE":          true,
	"SUBSCRIPTION_STATE_IN_GRACE_PERIOD": true,
	"SUBSCRIPTION_STATE_CANCELED":        true,
}

// Check asks Google about a purchase token.
func (p *Play) Check(ctx context.Context, purchaseToken string) (Verdict, error) {
	purchaseToken = strings.TrimSpace(purchaseToken)
	access, err := p.accessToken(ctx)
	if err != nil {
		return Verdict{}, err
	}
	endpoint := p.BaseURL + "/androidpublisher/v3/applications/" + url.PathEscape(p.Package) +
		"/purchases/subscriptionsv2/tokens/" + url.PathEscape(purchaseToken)
	status, raw, err := getJSON(ctx, p.client, endpoint, access)
	if err != nil {
		return Verdict{}, err
	}
	switch status {
	case http.StatusOK:
	case http.StatusBadRequest, http.StatusNotFound, http.StatusGone:
		return Verdict{}, ErrNotEntitled
	default:
		return Verdict{}, fmt.Errorf("issuer answered %d", status)
	}
	var sub struct {
		State        string          `json:"subscriptionState"`
		TestPurchase json.RawMessage `json:"testPurchase"`
		LineItems    []struct {
			ProductID  string    `json:"productId"`
			ExpiryTime time.Time `json:"expiryTime"`
		} `json:"lineItems"`
	}
	if err := json.Unmarshal(raw, &sub); err != nil {
		return Verdict{}, errors.New("issuer answer not understood")
	}
	if !playEntitledStates[sub.State] || (len(sub.TestPurchase) > 0 && !p.AllowTest) {
		return Verdict{}, ErrNotEntitled
	}
	var expires int64
	for _, item := range sub.LineItems {
		if p.Products[item.ProductID] {
			expires = max(expires, item.ExpiryTime.UnixMilli())
		}
	}
	if expires <= p.now().UnixMilli() {
		return Verdict{}, ErrNotEntitled
	}
	return Verdict{Ref: purchaseToken, Keep: purchaseToken, ExpiresAt: expires}, nil
}

// Recheck shows the same token again.
func (p *Play) Recheck(ctx context.Context, kept string) (Verdict, error) {
	return p.Check(ctx, kept)
}

// accessToken trades a signed assertion for a bearer token, reusing it
// until shortly before it runs out.
func (p *Play) accessToken(ctx context.Context) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	if p.access != "" && now.Before(p.accessExpiry) {
		return p.access, nil
	}
	header, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT"})
	claims, _ := json.Marshal(map[string]any{
		"iss":   p.account.Email,
		"scope": playScope,
		"aud":   p.account.TokenURL,
		"iat":   now.Unix(),
		"exp":   now.Add(30 * time.Minute).Unix(),
	})
	signing := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(claims)
	digest := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, p.account.Key, crypto.SHA256, digest[:])
	if err != nil {
		return "", errors.New("sign play assertion")
	}
	form := url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
		"assertion":  {signing + "." + base64.RawURLEncoding.EncodeToString(sig)},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.account.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", errors.New("build token request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	status, raw, err := call(p.client, req)
	if err != nil {
		return "", err
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("token endpoint answered %d", status)
	}
	var granted struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(raw, &granted); err != nil || granted.AccessToken == "" {
		return "", errors.New("token answer not understood")
	}
	p.access = granted.AccessToken
	p.accessExpiry = now.Add(time.Duration(granted.ExpiresIn)*time.Second - time.Minute)
	return p.access, nil
}
