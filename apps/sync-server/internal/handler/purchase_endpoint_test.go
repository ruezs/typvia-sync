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
package handler_test

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"typvia.com/sync-server/internal/issuer"
	"typvia.com/sync-server/internal/service"
)

// fakeIssuer stands in for a seller: it knows some credentials and can be
// taken down.
type fakeIssuer struct {
	mu       sync.Mutex
	verdicts map[string]issuer.Verdict
	down     bool
}

func (f *fakeIssuer) Check(_ context.Context, credential string) (issuer.Verdict, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		return issuer.Verdict{}, errors.New("FAKE_OUTAGE")
	}
	v, ok := f.verdicts[credential]
	if !ok {
		return issuer.Verdict{}, issuer.ErrNotEntitled
	}
	return v, nil
}

func (f *fakeIssuer) Recheck(ctx context.Context, kept string) (issuer.Verdict, error) {
	return f.Check(ctx, kept)
}

func (f *fakeIssuer) set(credential string, v *issuer.Verdict) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if v == nil {
		delete(f.verdicts, credential)
		return
	}
	f.verdicts[credential] = *v
}

func (f *fakeIssuer) setDown(down bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.down = down
}

const fakeCode = "FAKE-CODE-0001"

// shopEnv is a one-free-device server selling licence codes.
func shopEnv(t *testing.T) (*env, *fakeIssuer) {
	t.Helper()
	codes := &fakeIssuer{verdicts: map[string]issuer.Verdict{
		fakeCode: {Ref: "FAKE_KEY_ID", Keep: fakeCode},
	}}
	e, _ := envWithStore(t,
		service.WithQuota(service.Quota{FreeDevices: 1, Trial: trialLength}),
		service.WithIssuers(map[string]service.Issuer{service.SourceCode: codes}),
	)
	return e, codes
}

func newAccount(t *testing.T, e *env, id string) (*device, string) {
	t.Helper()
	d := newDeviceKeys(t, id)
	createAccount(t, e, d)
	return d, authenticate(t, e, d)
}

func putCode(t *testing.T, e *env, token, code string) *http.Response {
	t.Helper()
	return doJSON(t, e.srv, http.MethodPut, "/v1/entitlement/code", token, map[string]any{"code": code})
}

func mustPutCode(t *testing.T, e *env, token, code string) entitlementBody {
	t.Helper()
	resp := putCode(t, e, token, code)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("bind code: want 200, got %d", resp.StatusCode)
	}
	var body entitlementBody
	decodeBody(t, resp, &body)
	return body
}

func unlimited(b entitlementBody) bool {
	return b.DeviceLimit == nil && b.Source == "code" && b.ExpiresAt == nil
}

func TestACodeLiftsTheDeviceCeiling(t *testing.T) {
	t.Parallel()
	e, _ := shopEnv(t)
	root, token := newAccount(t, e, "FAKE_DEV_ROOT")
	mustPair(t, e, token, root, newDeviceKeys(t, "FAKE_DEV_2"))
	wantError(t, pair(t, e, token, root, newDeviceKeys(t, "FAKE_DEV_3")), http.StatusPaymentRequired, "SUBSCRIPTION_REQUIRED")

	if got := mustPutCode(t, e, token, fakeCode); !unlimited(got) || got.Devices != 2 {
		t.Fatalf("a bound code must lift the ceiling: %+v", got)
	}
	mustPair(t, e, token, root, newDeviceKeys(t, "FAKE_DEV_3"))

	// Showing it again from the same account is a refresh, not a conflict.
	if got := mustPutCode(t, e, token, fakeCode); !unlimited(got) {
		t.Fatalf("binding twice must stay bound: %+v", got)
	}
}

func TestCodeRefusals(t *testing.T) {
	t.Parallel()
	e, codes := shopEnv(t)
	_, token := newAccount(t, e, "FAKE_DEV_ROOT")

	wantError(t, putCode(t, e, token, "FAKE-CODE-UNKNOWN"), http.StatusUnprocessableEntity, "ENTITLEMENT_INVALID")
	wantError(t, putCode(t, e, token, ""), http.StatusBadRequest, "MALFORMED")
	codes.setDown(true)
	wantError(t, putCode(t, e, token, fakeCode), http.StatusServiceUnavailable, "ISSUER_UNAVAILABLE")

	// No store is configured here, and a made-up one is not a store.
	storeBody := func(store string) *http.Response {
		return doJSON(t, e.srv, http.MethodPut, "/v1/entitlement/store", token, map[string]any{"store": store, "token": "FAKE_TOKEN"})
	}
	wantError(t, storeBody("app_store"), http.StatusNotFound, "NOT_FOUND")
	wantError(t, storeBody("FAKE_STORE"), http.StatusBadRequest, "MALFORMED")
}

func TestCodesAreUnknownWithoutAQuota(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	_, token := newAccount(t, e, "FAKE_DEV_ROOT")
	wantError(t, putCode(t, e, token, fakeCode), http.StatusNotFound, "NOT_FOUND")
}

func TestACodeMovesToAnotherAccountOnlyAfterThirtyDays(t *testing.T) {
	t.Parallel()
	e, _ := shopEnv(t)
	devA, first := newAccount(t, e, "FAKE_DEV_A")
	devB, second := newAccount(t, e, "FAKE_DEV_B")
	mustPutCode(t, e, first, fakeCode)

	wantError(t, putCode(t, e, second, fakeCode), http.StatusConflict, "ENTITLEMENT_IN_USE")

	e.clock.Advance(30*24*time.Hour + time.Minute)
	first, second = authenticate(t, e, devA), authenticate(t, e, devB)
	if got := mustPutCode(t, e, second, fakeCode); !unlimited(got) {
		t.Fatalf("after thirty days the code moves: %+v", got)
	}
	if got := readEntitlement(t, e, first); got.DeviceLimit == nil || *got.DeviceLimit != 1 || got.Source != "" {
		t.Fatalf("the account it left must be back on the free count: %+v", got)
	}
	// And it does not bounce straight back.
	wantError(t, putCode(t, e, first, fakeCode), http.StatusConflict, "ENTITLEMENT_IN_USE")
}

func TestRecheckEndsARevokedCodeAndRidesOutAnOutage(t *testing.T) {
	t.Parallel()
	e, codes := shopEnv(t)
	dev, token := newAccount(t, e, "FAKE_DEV_ROOT")
	mustPutCode(t, e, token, fakeCode)

	// The issuer cannot be reached for days: the purchase is not dropped.
	codes.setDown(true)
	e.clock.Advance(5 * 24 * time.Hour)
	if n, err := e.svc.RecheckPurchases(context.Background()); err != nil || n != 0 {
		t.Fatalf("an outage settles nothing: %d, %v", n, err)
	}
	token = authenticate(t, e, dev)
	if got := readEntitlement(t, e, token); !unlimited(got) {
		t.Fatalf("an outage must not end a purchase: %+v", got)
	}

	// Back up, and the code has been revoked meanwhile.
	codes.setDown(false)
	codes.set(fakeCode, nil)
	if n, err := e.svc.RecheckPurchases(context.Background()); err != nil || n != 1 {
		t.Fatalf("a revoked code is settled: %d, %v", n, err)
	}
	if got := readEntitlement(t, e, token); got.DeviceLimit == nil || got.Source != "" {
		t.Fatalf("a revoked code ends at once: %+v", got)
	}

	// Checked within the day: nothing is due.
	if n, err := e.svc.RecheckPurchases(context.Background()); err != nil || n != 0 {
		t.Fatalf("nothing is due right after a check: %d, %v", n, err)
	}
}

func TestCodeAttemptsAreLimited(t *testing.T) {
	t.Parallel()
	e, _ := shopEnv(t)
	_, token := newAccount(t, e, "FAKE_DEV_ROOT")
	for i := range 6 {
		resp := putCode(t, e, token, "FAKE-CODE-UNKNOWN")
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnprocessableEntity {
			t.Fatalf("attempt %d: want 422, got %d", i+1, resp.StatusCode)
		}
	}
	wantError(t, putCode(t, e, token, "FAKE-CODE-UNKNOWN"), http.StatusTooManyRequests, "RATE_LIMITED")
}
