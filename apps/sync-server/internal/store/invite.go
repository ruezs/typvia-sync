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

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// PairingInvite is a short-lived rendezvous slot opened by a device that is
// already in an account. The joining device finds it by Lookup — a digest of
// a short code the server never sees — and leaves its hello there for the
// inviter to collect. Hello and Tag are opaque public material.
type PairingInvite struct {
	Lookup    string
	AccountID string
	CreatedAt int64
	ExpiresAt int64
	// Hello is nil until the joining device posts it.
	Hello []byte
	Tag   []byte
}

// CreatePairingInvite inserts an invite. Returns ErrConflict on a duplicate
// lookup, ErrInvalid on blank fields or a non-positive lifetime.
func (s *Store) CreatePairingInvite(ctx context.Context, p PairingInvite) error {
	if strings.TrimSpace(p.Lookup) == "" || strings.TrimSpace(p.AccountID) == "" {
		return fmt.Errorf("%w: pairing invite requires lookup and account", ErrInvalid)
	}
	if p.ExpiresAt <= p.CreatedAt {
		return fmt.Errorf("%w: pairing invite must expire after creation", ErrInvalid)
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO pairing_invite (lookup, account_id, created_at, expires_at, hello, tag)
VALUES (?, ?, ?, ?, NULL, NULL)`,
		p.Lookup, p.AccountID, p.CreatedAt, p.ExpiresAt,
	)
	if err != nil {
		return mapConstraintErr(err)
	}
	return nil
}

// GetPairingInvite fetches an invite by lookup. Returns ErrNotFound if absent.
func (s *Store) GetPairingInvite(ctx context.Context, lookup string) (PairingInvite, error) {
	var p PairingInvite
	err := s.db.QueryRowContext(ctx, `
SELECT lookup, account_id, created_at, expires_at, hello, tag
FROM pairing_invite WHERE lookup = ?`, lookup,
	).Scan(&p.Lookup, &p.AccountID, &p.CreatedAt, &p.ExpiresAt, &p.Hello, &p.Tag)
	if errors.Is(err, sql.ErrNoRows) {
		return PairingInvite{}, fmt.Errorf("%w: pairing invite", ErrNotFound)
	}
	if err != nil {
		return PairingInvite{}, fmt.Errorf("get pairing invite: %w", err)
	}
	return p, nil
}

// SetPairingInviteHello stores the joining device's hello on an invite that
// has none yet. Returns ErrNotFound if the invite is absent, ErrConflict if a
// hello was already posted (an invite admits one device).
func (s *Store) SetPairingInviteHello(ctx context.Context, lookup string, hello, tag []byte) error {
	if len(hello) == 0 || len(tag) == 0 {
		return fmt.Errorf("%w: pairing hello and tag must not be empty", ErrInvalid)
	}
	return s.singleShotUpdate(ctx,
		"UPDATE pairing_invite SET hello = ?, tag = ? WHERE lookup = ? AND hello IS NULL",
		"SELECT COUNT(*) FROM pairing_invite WHERE lookup = ?",
		"pairing invite", "hello already posted",
		hello, tag, lookup,
	)
}

// DeletePairingInvite removes one account's invite. Deleting one that is
// absent, or that belongs to another account, removes nothing and is not an
// error: the caller learns nothing about lookups it does not own.
func (s *Store) DeletePairingInvite(ctx context.Context, lookup, accountID string) error {
	_, err := s.db.ExecContext(ctx,
		"DELETE FROM pairing_invite WHERE lookup = ? AND account_id = ?", lookup, accountID)
	if err != nil {
		return fmt.Errorf("delete pairing invite: %w", err)
	}
	return nil
}

// DeleteExpiredPairingInvites removes invites whose lifetime passed before
// now. Returns the number removed.
func (s *Store) DeleteExpiredPairingInvites(ctx context.Context, now int64) (int64, error) {
	res, err := s.db.ExecContext(ctx, "DELETE FROM pairing_invite WHERE expires_at <= ?", now)
	if err != nil {
		return 0, fmt.Errorf("delete expired pairing invites: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("delete expired pairing invites: %w", err)
	}
	return n, nil
}
