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
	"fmt"
	"net/http"
	"testing"
	"time"

	"typvia.com/sync-server/internal/service"
)

const trialLength = 14 * 24 * time.Hour

// quotaEnv is a server that lets an account have one device for free.
func quotaEnv(t *testing.T) *env {
	t.Helper()
	e, _ := envWithStore(t, service.WithQuota(service.Quota{FreeDevices: 1, Trial: trialLength}))
	return e
}

// pair posts the offer that registers subject, returning the response.
func pair(t *testing.T, e *env, token string, issuer, subject *device) *http.Response {
	t.Helper()
	sessionID := beginPairing(t, e, issuer.accountID)
	return postJSON(t, e.srv, "/v1/pair/"+sessionID+"/offer", token, offerBody(certBody(issuer, subject)))
}

func mustPair(t *testing.T, e *env, token string, issuer, subject *device) {
	t.Helper()
	resp := pair(t, e, token, issuer, subject)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("pair %s: want 200, got %d", subject.id, resp.StatusCode)
	}
}

type entitlementBody struct {
	FreeDevices int    `json:"free_devices"`
	DeviceLimit *int   `json:"device_limit"`
	Devices     int    `json:"devices"`
	ExpiresAt   *int64 `json:"expires_at"`
	Source      string `json:"source"`
}

func readEntitlement(t *testing.T, e *env, token string) entitlementBody {
	t.Helper()
	resp := getPath(t, e.srv, "/v1/entitlement", token)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("entitlement: want 200, got %d", resp.StatusCode)
	}
	var body entitlementBody
	decodeBody(t, resp, &body)
	return body
}

func pushOne(t *testing.T, e *env, token string, d *device, n int) *http.Response {
	t.Helper()
	id := fmt.Sprintf("FAKE_REC_%d", n)
	rec := d.signedRecord(id, "snippet", id, 1, []byte("FAKE_CIPHERTEXT"), nil)
	return postJSON(t, e.srv, "/v1/records", token, map[string]any{"records": []any{rec}})
}

func TestEntitlementIsUnknownWithoutAQuota(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	root := newDeviceKeys(t, "FAKE_DEV_ROOT")
	createAccount(t, e, root)
	token := authenticate(t, e, root)

	wantError(t, getPath(t, e.srv, "/v1/entitlement", token), http.StatusNotFound, "NOT_FOUND")

	// No ceiling: devices keep joining.
	mustPair(t, e, token, root, newDeviceKeys(t, "FAKE_DEV_2"))
	mustPair(t, e, token, root, newDeviceKeys(t, "FAKE_DEV_3"))
}

func TestSecondDeviceStartsTheTrialAndAThirdIsRefused(t *testing.T) {
	t.Parallel()
	e := quotaEnv(t)
	root := newDeviceKeys(t, "FAKE_DEV_ROOT")
	createAccount(t, e, root)
	token := authenticate(t, e, root)

	before := readEntitlement(t, e, token)
	if before.Devices != 1 || before.DeviceLimit == nil || *before.DeviceLimit != 1 || before.Source != "" || before.ExpiresAt != nil {
		t.Fatalf("a fresh account sits on the free count: %+v", before)
	}

	mustPair(t, e, token, root, newDeviceKeys(t, "FAKE_DEV_2"))

	got := readEntitlement(t, e, token)
	wantExpiry := e.clock.Now().Add(trialLength).UnixMilli()
	if got.FreeDevices != 1 || got.Devices != 2 || got.DeviceLimit == nil || *got.DeviceLimit != 2 {
		t.Fatalf("trial must raise the ceiling to two: %+v", got)
	}
	if got.Source != "trial" || got.ExpiresAt == nil || *got.ExpiresAt != wantExpiry {
		t.Fatalf("want a trial ending at %d, got %+v", wantExpiry, got)
	}

	wantError(t, pair(t, e, token, root, newDeviceKeys(t, "FAKE_DEV_3")), http.StatusPaymentRequired, "SUBSCRIPTION_REQUIRED")
	if after := readEntitlement(t, e, token); after.Devices != 2 {
		t.Fatalf("a refused device must not be registered, got %d devices", after.Devices)
	}
}

func TestAfterTheTrialWritesStopUntilADeviceIsRemoved(t *testing.T) {
	t.Parallel()
	e := quotaEnv(t)
	root := newDeviceKeys(t, "FAKE_DEV_ROOT")
	createAccount(t, e, root)
	token := authenticate(t, e, root)
	second := newDeviceKeys(t, "FAKE_DEV_2")
	mustPair(t, e, token, root, second)

	resp := pushOne(t, e, token, root, 1)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("push during the trial: want 200, got %d", resp.StatusCode)
	}

	e.clock.Advance(trialLength + time.Minute)
	token = authenticate(t, e, root)

	wantError(t, pushOne(t, e, token, root, 2), http.StatusPaymentRequired, "SUBSCRIPTION_REQUIRED")

	// Reading stays open.
	resp = getPath(t, e.srv, "/v1/records?since=0", token)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("pull after the trial: want 200, got %d", resp.StatusCode)
	}
	over := readEntitlement(t, e, token)
	if over.Devices != 2 || over.DeviceLimit == nil || *over.DeviceLimit != 1 || over.Source != "" {
		t.Fatalf("an ended trial leaves the free count: %+v", over)
	}

	revokedAt := e.clock.Now().UnixMilli()
	resp = postJSON(t, e.srv, "/v1/devices/"+second.id+"/revoke", token, map[string]any{
		"revoked_at": revokedAt,
		"signature":  root.revokeSig(second.id, revokedAt),
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("revoke: want 200, got %d", resp.StatusCode)
	}

	resp = pushOne(t, e, token, root, 2)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("push once back under the ceiling: want 200, got %d", resp.StatusCode)
	}

	// The trial was the only one: a second device no longer gets in.
	wantError(t, pair(t, e, token, root, newDeviceKeys(t, "FAKE_DEV_3")), http.StatusPaymentRequired, "SUBSCRIPTION_REQUIRED")
}

func TestTrialIsNotRestartedByRemovingADeviceWhileItRuns(t *testing.T) {
	t.Parallel()
	e := quotaEnv(t)
	root := newDeviceKeys(t, "FAKE_DEV_ROOT")
	createAccount(t, e, root)
	token := authenticate(t, e, root)
	second := newDeviceKeys(t, "FAKE_DEV_2")
	mustPair(t, e, token, root, second)
	started := readEntitlement(t, e, token)

	e.clock.Advance(time.Minute)
	revokedAt := e.clock.Now().UnixMilli()
	resp := postJSON(t, e.srv, "/v1/devices/"+second.id+"/revoke", token, map[string]any{
		"revoked_at": revokedAt,
		"signature":  root.revokeSig(second.id, revokedAt),
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("revoke: want 200, got %d", resp.StatusCode)
	}

	// Still inside the trial, so the slot can be used again, on the same clock.
	mustPair(t, e, token, root, newDeviceKeys(t, "FAKE_DEV_3"))
	again := readEntitlement(t, e, token)
	if again.ExpiresAt == nil || started.ExpiresAt == nil || *again.ExpiresAt != *started.ExpiresAt {
		t.Fatalf("the trial end must not move: %+v then %+v", started, again)
	}
}
