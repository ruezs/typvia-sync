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

// entitlement handles GET /v1/entitlement: the account's device allowance.
func (a *api) entitlement(w http.ResponseWriter, r *http.Request, sess service.Session) {
	out, err := a.svc.Entitlement(r.Context(), sess)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// bindCode handles PUT /v1/entitlement/code: a licence code bought on the
// web. The code travels in the body only.
func (a *api) bindCode(w http.ResponseWriter, r *http.Request, sess service.Session) {
	var body struct {
		Code string `json:"code"`
	}
	a.bindPurchase(w, r, sess, &body, func() (string, string) { return service.SourceCode, body.Code })
}

// bindStorePurchase handles PUT /v1/entitlement/store: a signed purchase
// from an app store.
func (a *api) bindStorePurchase(w http.ResponseWriter, r *http.Request, sess service.Session) {
	var body struct {
		Store string `json:"store"`
		Token string `json:"token"`
	}
	a.bindPurchase(w, r, sess, &body, func() (string, string) {
		switch body.Store {
		case service.SourceAppStore, service.SourcePlay:
			return body.Store, body.Token
		}
		return "", ""
	})
}

// bindPurchase is the shared tail of both: limit, decode, bind, answer with
// the allowance as it now stands.
func (a *api) bindPurchase(w http.ResponseWriter, r *http.Request, sess service.Session, body any, pick func() (source, credential string)) {
	if !a.purchaseLimit.Allow("account|"+sess.AccountID) || !a.purchaseLimit.Allow("ip|"+clientIP(r)) {
		writeError(w, service.RateLimitedErr("too many attempts; retry later"))
		return
	}
	if err := decodeJSON(w, r, maxSmallBody, body); err != nil {
		writeError(w, err)
		return
	}
	source, credential := pick()
	if source == "" {
		writeError(w, service.MalformedErr("store must be app_store or play"))
		return
	}
	out, err := a.svc.BindPurchase(r.Context(), sess, source, credential)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}
