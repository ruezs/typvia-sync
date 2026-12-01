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
	"bytes"
	"net/http"
	"testing"
	"time"
)

const fakeLookup = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"

func openInvite(t *testing.T, e *env, token, lookup string) *http.Response {
	t.Helper()
	return postJSON(t, e.srv, "/v1/pair/invites", token, map[string]any{"lookup": lookup})
}

type inviteHelloResponse struct {
	Status string `json:"status"`
	Hello  []byte `json:"hello"`
	Tag    []byte `json:"tag"`
}

func TestInviteCarriesTheHelloFromTheJoinerToTheInviter(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	d := newDeviceKeys(t, "FAKE_DEV_ROOT")
	createAccount(t, e, d)
	token := authenticate(t, e, d)

	resp := openInvite(t, e, token, fakeLookup)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("open invite: want 200, got %d", resp.StatusCode)
	}

	// Nothing posted yet: pending.
	resp = getPath(t, e.srv, "/v1/pair/invites/"+fakeLookup, token)
	var pending inviteHelloResponse
	decodeBody(t, resp, &pending)
	if pending.Status != "pending" {
		t.Fatalf("before the hello: want pending, got %+v", pending)
	}

	// The joiner learns the account and gets a relay session.
	resp = postJSON(t, e.srv, "/v1/pair/invites/"+fakeLookup+"/join", "", nil)
	var joined struct {
		AccountID string `json:"account_id"`
		SessionID string `json:"session_id"`
	}
	decodeBody(t, resp, &joined)
	if joined.AccountID != d.accountID || joined.SessionID == "" {
		t.Fatalf("join: unexpected answer %+v", joined)
	}
	if status, body := claimPairing(t, e, joined.SessionID); status != http.StatusOK || body.Status != "pending" {
		t.Fatalf("the joined session must be a live relay session: %d %+v", status, body)
	}

	hello := []byte("FAKE_PUBLIC_HELLO")
	tag := bytes.Repeat([]byte{7}, 32)
	resp = postJSON(t, e.srv, "/v1/pair/invites/"+fakeLookup+"/hello", "", map[string]any{"hello": hello, "tag": tag})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("put hello: want 200, got %d", resp.StatusCode)
	}

	resp = getPath(t, e.srv, "/v1/pair/invites/"+fakeLookup, token)
	var ready inviteHelloResponse
	decodeBody(t, resp, &ready)
	if ready.Status != "ready" || !bytes.Equal(ready.Hello, hello) || !bytes.Equal(ready.Tag, tag) {
		t.Fatalf("the hello must relay opaquely: %+v", ready)
	}

	// One invite admits one device: a second hello and a second join are refused.
	resp = postJSON(t, e.srv, "/v1/pair/invites/"+fakeLookup+"/hello", "", map[string]any{"hello": hello, "tag": tag})
	wantError(t, resp, http.StatusNotFound, "NOT_FOUND")
	resp = postJSON(t, e.srv, "/v1/pair/invites/"+fakeLookup+"/join", "", nil)
	wantError(t, resp, http.StatusNotFound, "NOT_FOUND")
}

func TestInviteIsInvisibleToAnotherAccountAndAfterItsLifetime(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	d := newDeviceKeys(t, "FAKE_DEV_ROOT")
	createAccount(t, e, d)
	token := authenticate(t, e, d)
	other := newDeviceKeys(t, "FAKE_DEV_OTHER_ACCOUNT")
	createAccount(t, e, other)
	otherToken := authenticate(t, e, other)

	resp := openInvite(t, e, token, fakeLookup)
	resp.Body.Close()

	resp = getPath(t, e.srv, "/v1/pair/invites/"+fakeLookup, otherToken)
	wantError(t, resp, http.StatusNotFound, "NOT_FOUND")

	e.clock.Advance(10*time.Minute + time.Second)
	resp = postJSON(t, e.srv, "/v1/pair/invites/"+fakeLookup+"/join", "", nil)
	wantError(t, resp, http.StatusNotFound, "NOT_FOUND")
}

func TestInviteRejectsAMalformedLookupAndAnUnknownOne(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	d := newDeviceKeys(t, "FAKE_DEV_ROOT")
	createAccount(t, e, d)
	token := authenticate(t, e, d)

	resp := openInvite(t, e, token, "too-short")
	wantError(t, resp, http.StatusBadRequest, "MALFORMED")

	resp = postJSON(t, e.srv, "/v1/pair/invites/"+fakeLookup+"/join", "", nil)
	wantError(t, resp, http.StatusNotFound, "NOT_FOUND")

	resp = postJSON(t, e.srv, "/v1/pair/invites", "", map[string]any{"lookup": fakeLookup})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("opening an invite needs a session: got %d", resp.StatusCode)
	}
	resp.Body.Close()
}

func TestAClosedInviteStopsWorkingAndOnlyItsAccountCanCloseIt(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	d := newDeviceKeys(t, "FAKE_DEV_ROOT")
	createAccount(t, e, d)
	token := authenticate(t, e, d)
	other := newDeviceKeys(t, "FAKE_DEV_OTHER_ACCOUNT")
	createAccount(t, e, other)
	otherToken := authenticate(t, e, other)

	resp := openInvite(t, e, token, fakeLookup)
	resp.Body.Close()

	// Another account's close is answered the same way and changes nothing.
	resp = doJSON(t, e.srv, http.MethodDelete, "/v1/pair/invites/"+fakeLookup, otherToken, nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("foreign close: want 200, got %d", resp.StatusCode)
	}
	resp = getPath(t, e.srv, "/v1/pair/invites/"+fakeLookup, token)
	var pending inviteHelloResponse
	decodeBody(t, resp, &pending)
	if pending.Status != "pending" {
		t.Fatalf("a foreign close must leave the invite open, got %+v", pending)
	}

	resp = doJSON(t, e.srv, http.MethodDelete, "/v1/pair/invites/"+fakeLookup, token, nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("close: want 200, got %d", resp.StatusCode)
	}
	resp = postJSON(t, e.srv, "/v1/pair/invites/"+fakeLookup+"/join", "", nil)
	wantError(t, resp, http.StatusNotFound, "NOT_FOUND")

	// Closing twice is as safe as closing once.
	resp = doJSON(t, e.srv, http.MethodDelete, "/v1/pair/invites/"+fakeLookup, token, nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("second close: want 200, got %d", resp.StatusCode)
	}

	resp = doJSON(t, e.srv, http.MethodDelete, "/v1/pair/invites/"+fakeLookup, "", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous close: want 401, got %d", resp.StatusCode)
	}
}
