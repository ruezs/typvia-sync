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

package handler

import (
	"net/http"

	"typvia.com/sync-server/internal/service"
)

// openInvite handles POST /v1/pair/invites: a device already in the account
// opens a rendezvous slot under a lookup derived from its short code.
func (a *api) openInvite(w http.ResponseWriter, r *http.Request, sess service.Session) {
	var body struct {
		Lookup string `json:"lookup"`
	}
	if err := decodeJSON(w, r, maxSmallBody, &body); err != nil {
		writeError(w, err)
		return
	}
	expiresIn, err := a.svc.OpenInvite(r.Context(), sess, body.Lookup)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"expires_in": expiresIn})
}

// joinInvite handles POST /v1/pair/invites/{lookup}/join: the joining device
// learns the account and receives its relay session. Unauthenticated, so it
// shares the challenge limit per client address.
func (a *api) joinInvite(w http.ResponseWriter, r *http.Request) {
	if !a.challengeLimit.Allow(clientIP(r) + "|invite") {
		writeError(w, service.RateLimitedErr("too many pairing attempts"))
		return
	}
	out, err := a.svc.JoinInvite(r.Context(), r.PathValue("lookup"))
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"account_id": out.AccountID,
		"session_id": out.Session.SessionID,
		"expires_in": out.Session.ExpiresIn,
	})
}

// putInviteHello handles POST /v1/pair/invites/{lookup}/hello: the joining
// device leaves its public hello and the tag that binds it to the code.
func (a *api) putInviteHello(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Hello []byte `json:"hello"`
		Tag   []byte `json:"tag"`
	}
	if err := decodeJSON(w, r, maxSmallBody, &body); err != nil {
		writeError(w, err)
		return
	}
	if err := a.svc.PutInviteHello(r.Context(), r.PathValue("lookup"), body.Hello, body.Tag); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{})
}

// inviteHello handles GET /v1/pair/invites/{lookup}: the inviter collects the
// hello, pending until the joining device has posted it.
func (a *api) inviteHello(w http.ResponseWriter, r *http.Request, sess service.Session) {
	out, err := a.svc.InviteHello(r.Context(), sess, r.PathValue("lookup"))
	if err != nil {
		writeError(w, err)
		return
	}
	if out.Pending {
		writeJSON(w, http.StatusOK, map[string]any{"status": "pending"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ready", "hello": out.Hello, "tag": out.Tag})
}

// closeInvite handles DELETE /v1/pair/invites/{lookup}: the inviter withdraws
// its invite.
func (a *api) closeInvite(w http.ResponseWriter, r *http.Request, sess service.Session) {
	if err := a.svc.CloseInvite(r.Context(), sess, r.PathValue("lookup")); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{})
}
