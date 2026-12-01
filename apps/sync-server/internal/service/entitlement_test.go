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
package service

import (
	"testing"

	"typvia.com/sync-server/internal/store"
)

func TestAllowanceOf(t *testing.T) {
	t.Parallel()
	const now = int64(1_000)
	q := Quota{FreeDevices: 1}
	trial := func(expires int64) store.Entitlement {
		return store.Entitlement{Source: store.SourceTrial, ExpiresAt: expires}
	}
	paid := func(expires int64) store.Entitlement {
		return store.Entitlement{Source: "code", ExpiresAt: expires}
	}
	cases := []struct {
		name          string
		ents          []store.Entitlement
		wantLimit     int
		wantUnlimited bool
		wantSource    string
		wantExpires   int64
		wantTrialUsed bool
	}{
		{name: "nothing", wantLimit: 1},
		{name: "running trial", ents: []store.Entitlement{trial(now + 1)}, wantLimit: 2, wantSource: "trial", wantExpires: now + 1, wantTrialUsed: true},
		{name: "trial ending now is over", ents: []store.Entitlement{trial(now)}, wantLimit: 1, wantTrialUsed: true},
		{name: "running paid", ents: []store.Entitlement{paid(now + 5)}, wantUnlimited: true, wantSource: "code", wantExpires: now + 5},
		{name: "lapsed paid, issuer asked since", ents: []store.Entitlement{{Source: "code", ExpiresAt: now - 1, CheckedAt: now - 1}}, wantLimit: 1},
		{name: "lapsed paid, issuer not reached since", ents: []store.Entitlement{{Source: "code", ExpiresAt: now - 1, CheckedAt: now - 5}}, wantUnlimited: true, wantSource: "code", wantExpires: now - 1},
		{name: "lapsed paid, grace run out", ents: []store.Entitlement{{Source: "code", ExpiresAt: now - unreachableGrace.Milliseconds(), CheckedAt: 1}}, wantLimit: 1},
		{name: "paid beats trial", ents: []store.Entitlement{trial(now + 9), paid(now + 5)}, wantUnlimited: true, wantSource: "code", wantExpires: now + 5, wantTrialUsed: true},
		{name: "latest paid wins", ents: []store.Entitlement{paid(now + 5), paid(now + 50)}, wantUnlimited: true, wantSource: "code", wantExpires: now + 50},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			a := q.allowanceOf(store.Standing{Devices: 1, Entitlements: c.ents}, now)
			if a.unlimited != c.wantUnlimited || a.trialUsed != c.wantTrialUsed {
				t.Fatalf("unlimited=%v trialUsed=%v", a.unlimited, a.trialUsed)
			}
			if !c.wantUnlimited && a.limit != c.wantLimit {
				t.Fatalf("want limit %d, got %d", c.wantLimit, a.limit)
			}
			if c.wantSource == "" {
				if a.active != nil {
					t.Fatalf("want no entitlement in force, got %+v", *a.active)
				}
				return
			}
			if a.active == nil || a.active.Source != c.wantSource || a.active.ExpiresAt != c.wantExpires {
				t.Fatalf("want %s until %d, got %+v", c.wantSource, c.wantExpires, a.active)
			}
		})
	}
}
