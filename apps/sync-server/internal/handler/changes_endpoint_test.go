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
	"bufio"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

// changeStream reads the data lines of one open /v1/changes stream.
type changeStream struct {
	lines chan string
}

func openChanges(t *testing.T, e *env, token string, since int) *changeStream {
	t.Helper()
	resp := getPath(t, e.srv, "/v1/changes?since="+strconv.Itoa(since), token)
	t.Cleanup(func() { resp.Body.Close() })
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("changes: want 200, got %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Content-Type"); got != "text/event-stream" {
		t.Fatalf("changes: want an event stream, got %q", got)
	}
	s := &changeStream{lines: make(chan string, 16)}
	go func() {
		scanner := bufio.NewScanner(resp.Body)
		for scanner.Scan() {
			if data, ok := strings.CutPrefix(scanner.Text(), "data: "); ok {
				s.lines <- data
			}
		}
		close(s.lines)
	}()
	return s
}

func (s *changeStream) next(t *testing.T) string {
	t.Helper()
	select {
	case data, ok := <-s.lines:
		if !ok {
			t.Fatal("change stream ended early")
		}
		return data
	case <-time.After(5 * time.Second):
		t.Fatal("no change arrived")
		return ""
	}
}

func TestChangesAnnouncesAHeadPastTheCursorAtOnce(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	d := newDeviceKeys(t, "FAKE_DEV_ROOT")
	createAccount(t, e, d)
	token := authenticate(t, e, d)
	resp := pushRecords(t, e, token,
		d.signedRecord("FAKE_REC_1", "snippet", "FAKE_E1", 1, []byte("FAKE_CT_1"), nil),
		d.signedRecord("FAKE_REC_2", "snippet", "FAKE_E2", 1, []byte("FAKE_CT_2"), nil),
	)
	resp.Body.Close()

	stream := openChanges(t, e, token, 1)
	if got := stream.next(t); got != `{"seq":2}` {
		t.Fatalf("want the head announced, got %s", got)
	}
}

func TestChangesCarriesOtherDevicesPushesButNotTheListenersOwn(t *testing.T) {
	t.Parallel()
	e, st := envWithStore(t)
	root, second := twoDeviceFixture(t, e, st)
	rootToken := authenticate(t, e, root)
	secondToken := authenticate(t, e, second)

	stream := openChanges(t, e, rootToken, 0)
	own := pushRecords(t, e, rootToken,
		root.signedRecord("FAKE_REC_OWN", "snippet", "FAKE_E1", 1, []byte("FAKE_CT_OWN"), nil))
	own.Body.Close()
	other := pushRecords(t, e, secondToken,
		second.signedRecord("FAKE_REC_OTHER", "snippet", "FAKE_E2", 1, []byte("FAKE_CT_OTHER"), nil))
	other.Body.Close()

	if got := stream.next(t); got != `{"seq":2}` {
		t.Fatalf("want only the other device's push, got %s", got)
	}
}

func TestChangesRequiresASession(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	wantError(t, getPath(t, e.srv, "/v1/changes?since=0", ""), http.StatusUnauthorized, "SESSION_EXPIRED")
}

func TestChangesCapsOpenStreamsPerAccount(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	d := newDeviceKeys(t, "FAKE_DEV_ROOT")
	createAccount(t, e, d)
	token := authenticate(t, e, d)
	for range 32 {
		openChanges(t, e, token, 0)
	}
	wantError(t, getPath(t, e.srv, "/v1/changes?since=0", token), http.StatusTooManyRequests, "RATE_LIMITED")
}
