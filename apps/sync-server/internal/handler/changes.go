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
	"fmt"
	"net/http"
	"time"

	"typvia.com/sync-server/internal/service"
)

// changesHeartbeat keeps idle streams alive through proxies and lets clients
// tell a quiet stream from a dead one.
const changesHeartbeat = 25 * time.Second

// watchChanges handles GET /v1/changes?since= (server-sent events). Each
// event carries only the account's newest server_seq; clients answer it with
// an ordinary pull.
func (a *api) watchChanges(w http.ResponseWriter, r *http.Request, sess service.Session) {
	if !a.recordsLimit.Allow(sess.DeviceID) {
		writeError(w, service.RateLimitedErr("too many record requests; retry later"))
		return
	}
	since, err := queryInt(r, "since", 0)
	if err != nil {
		writeError(w, err)
		return
	}
	watch, err := a.svc.WatchChanges(r.Context(), sess, since)
	if err != nil {
		writeError(w, err)
		return
	}
	defer watch.Close()

	flush := http.NewResponseController(w)
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	// Stops nginx-style proxies from buffering the stream into silence.
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	send := func(chunk string) bool {
		if _, err := fmt.Fprint(w, chunk); err != nil {
			return false
		}
		return flush.Flush() == nil
	}
	change := func(seq int64) string {
		return fmt.Sprintf("event: change\ndata: {\"seq\":%d}\n\n", seq)
	}

	if !send(": open\n\n") {
		return
	}
	if watch.Pending > 0 && !send(change(watch.Pending)) {
		return
	}
	beat := time.NewTicker(changesHeartbeat)
	defer beat.Stop()
	end := time.NewTimer(watch.Lifetime)
	defer end.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-end.C:
			return
		case seq := <-watch.Changes:
			if seq > since && !send(change(seq)) {
				return
			}
		case <-beat.C:
			if !send(": ping\n\n") {
				return
			}
		}
	}
}
