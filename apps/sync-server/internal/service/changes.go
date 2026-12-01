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
	"context"
	"fmt"
	"sync"
	"time"
)

// maxWatchersPerAccount bounds the open change streams of one account, so a
// misbehaving client cannot pin server memory with idle connections.
const maxWatchersPerAccount = 32

// Watch is one open change stream: it carries only the account's newest
// server_seq, never records or anything about them.
type Watch struct {
	// Pending is the head to announce at once when it is past the client's
	// cursor, 0 otherwise.
	Pending int64
	// Changes receives the newest head after another device's push. It holds
	// one value; a slow reader sees only the latest.
	Changes <-chan int64
	// Lifetime is how long the session behind the stream stays valid; the
	// stream must end by then.
	Lifetime time.Duration
	close    func()
}

// Close detaches the stream from the account.
func (w *Watch) Close() { w.close() }

// watcher is the hub's side of a Watch.
type watcher struct {
	deviceID string
	ch       chan int64
}

// changeHub fans pushes out to the account's open streams. In memory only: a
// restart drops every stream and clients reconnect with their cursor, which
// is all the state the protocol needs.
type changeHub struct {
	mu       sync.Mutex
	accounts map[string]map[*watcher]struct{}
}

func newChangeHub() *changeHub {
	return &changeHub{accounts: map[string]map[*watcher]struct{}{}}
}

func (h *changeHub) add(accountID, deviceID string) (*watcher, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	set := h.accounts[accountID]
	if len(set) >= maxWatchersPerAccount {
		return nil, false
	}
	if set == nil {
		set = map[*watcher]struct{}{}
		h.accounts[accountID] = set
	}
	w := &watcher{deviceID: deviceID, ch: make(chan int64, 1)}
	set[w] = struct{}{}
	return w, true
}

func (h *changeHub) remove(accountID string, w *watcher) {
	h.mu.Lock()
	defer h.mu.Unlock()
	set := h.accounts[accountID]
	delete(set, w)
	if len(set) == 0 {
		delete(h.accounts, accountID)
	}
}

// publish tells every stream of the account except the pusher's own that the
// head moved to seq. Never blocks: a full slot is replaced by the newer head.
func (h *changeHub) publish(accountID, pusherID string, seq int64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for w := range h.accounts[accountID] {
		if w.deviceID == pusherID {
			continue
		}
		select {
		case <-w.ch:
		default:
		}
		w.ch <- seq
	}
}

// WatchChanges opens a change stream for the session's account. The stream
// is attached before the head is read, so a push landing in between is seen
// either as Pending or on Changes, never lost.
func (s *Service) WatchChanges(ctx context.Context, sess Session, since int64) (*Watch, error) {
	if since < 0 {
		return nil, MalformedErr("since must be non-negative")
	}
	w, ok := s.changes.add(sess.AccountID, sess.DeviceID)
	if !ok {
		return nil, RateLimitedErr("too many open change streams; retry later")
	}
	detach := func() { s.changes.remove(sess.AccountID, w) }
	head, err := s.store.HeadSeq(ctx, sess.AccountID)
	if err != nil {
		detach()
		return nil, systemErr(fmt.Errorf("head seq: %w", err))
	}
	watch := &Watch{Changes: w.ch, Lifetime: sess.ExpiresAt.Sub(s.now()), close: detach}
	if head > since {
		watch.Pending = head
	}
	return watch, nil
}

// announcePush publishes the highest newly stored server_seq of a batch;
// a batch of only duplicates changes nothing others need to fetch.
func (s *Service) announcePush(sess Session, results []PushResultOut) {
	var top int64
	for _, r := range results {
		if !r.Duplicate && r.ServerSeq > top {
			top = r.ServerSeq
		}
	}
	if top > 0 {
		s.changes.publish(sess.AccountID, sess.DeviceID, top)
	}
}
