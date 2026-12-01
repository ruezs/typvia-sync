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
)

// SourceTrial marks the one free trial an account gets; every other source
// is a paid entitlement.
const SourceTrial = "trial"

// Entitlement lets an account go past the free device count until it
// expires. Nothing here identifies a person or a payment.
type Entitlement struct {
	ID        int64
	AccountID string
	Source    string
	ExpiresAt int64
	BoundAt   int64
	// CheckedAt is when the issuer last confirmed a paid entitlement; zero
	// for a trial.
	CheckedAt int64
	// Credential is what the issuer is shown to confirm it again. Only
	// loaded for that purpose, and never logged.
	Credential string
}

// Standing is what the device allowance of an account is decided from.
type Standing struct {
	// Devices counts the devices that are not revoked.
	Devices      int
	Entitlements []Entitlement
}

// Admit decides inside the registering transaction whether one more device
// may join. A positive trialUntil records the account's trial with that
// expiry; an error leaves nothing registered.
type Admit func(Standing) (trialUntil int64, err error)

// AccountStanding reads the active device count and every entitlement of an
// account.
func (s *Store) AccountStanding(ctx context.Context, accountID string) (Standing, error) {
	var out Standing
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		st, err := standingTx(ctx, tx, accountID)
		out = st
		return err
	})
	return out, err
}

func standingTx(ctx context.Context, tx *sql.Tx, accountID string) (Standing, error) {
	var st Standing
	err := tx.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM device WHERE account_id = ? AND revoked_at IS NULL", accountID,
	).Scan(&st.Devices)
	if err != nil {
		return Standing{}, fmt.Errorf("count devices: %w", err)
	}
	rows, err := tx.QueryContext(ctx,
		"SELECT id, account_id, source, expires_at, bound_at, COALESCE(checked_at, 0) FROM entitlement WHERE account_id = ? ORDER BY id", accountID)
	if err != nil {
		return Standing{}, fmt.Errorf("list entitlements: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var e Entitlement
		if err := rows.Scan(&e.ID, &e.AccountID, &e.Source, &e.ExpiresAt, &e.BoundAt, &e.CheckedAt); err != nil {
			return Standing{}, fmt.Errorf("list entitlements: %w", err)
		}
		st.Entitlements = append(st.Entitlements, e)
	}
	if err := rows.Err(); err != nil {
		return Standing{}, fmt.Errorf("list entitlements: %w", err)
	}
	return st, nil
}

// admitTx runs the allowance decision and records a granted trial. The
// unique index makes a second trial for the same account a conflict.
func admitTx(ctx context.Context, tx *sql.Tx, accountID string, now int64, admit Admit) error {
	st, err := standingTx(ctx, tx, accountID)
	if err != nil {
		return err
	}
	trialUntil, err := admit(st)
	if err != nil {
		return err
	}
	if trialUntil <= 0 {
		return nil
	}
	_, err = tx.ExecContext(ctx,
		"INSERT INTO entitlement (account_id, source, expires_at, bound_at) VALUES (?, ?, ?, ?)",
		accountID, SourceTrial, trialUntil, now,
	)
	if err != nil {
		return mapConstraintErr(err)
	}
	return nil
}

// Purchase is a confirmed paid entitlement about to be attached to an
// account.
type Purchase struct {
	AccountID string
	Source    string
	// Ref identifies the purchase at its issuer; a digest, not the value.
	Ref []byte
	// Credential is kept so the issuer can be asked again later.
	Credential string
	ExpiresAt  int64
	Now        int64
}

// BindPurchase attaches a purchase to an account. Showing it again from the
// same account refreshes it. From another account it moves over only once
// moveAfter milliseconds have passed since it was last bound, and the
// account it leaves loses it; before that it is ErrConflict.
func (s *Store) BindPurchase(ctx context.Context, p Purchase, moveAfter int64) error {
	if p.AccountID == "" || p.Source == "" || p.Source == SourceTrial || len(p.Ref) == 0 {
		return fmt.Errorf("%w: purchase requires account, paid source and reference", ErrInvalid)
	}
	return s.inTx(ctx, func(tx *sql.Tx) error {
		var id, boundAt int64
		var holder string
		err := tx.QueryRowContext(ctx,
			"SELECT id, account_id, bound_at FROM entitlement WHERE source = ? AND source_ref = ?",
			p.Source, p.Ref,
		).Scan(&id, &holder, &boundAt)
		if errors.Is(err, sql.ErrNoRows) {
			_, err = tx.ExecContext(ctx, `
INSERT INTO entitlement (account_id, source, source_ref, credential, expires_at, bound_at, checked_at)
VALUES (?, ?, ?, ?, ?, ?, ?)`,
				p.AccountID, p.Source, p.Ref, p.Credential, p.ExpiresAt, p.Now, p.Now,
			)
			if err != nil {
				return mapConstraintErr(err)
			}
			return nil
		}
		if err != nil {
			return fmt.Errorf("find purchase: %w", err)
		}
		if holder != p.AccountID {
			if p.Now-boundAt < moveAfter {
				return fmt.Errorf("%w: purchase is bound to another account", ErrConflict)
			}
			boundAt = p.Now
		}
		_, err = tx.ExecContext(ctx, `
UPDATE entitlement SET account_id = ?, credential = ?, expires_at = ?, bound_at = ?, checked_at = ?
WHERE id = ?`,
			p.AccountID, p.Credential, p.ExpiresAt, boundAt, p.Now, id,
		)
		if err != nil {
			return mapConstraintErr(err)
		}
		return nil
	})
}

// PurchasesDue lists paid entitlements not confirmed since before, oldest
// first, with their credentials.
func (s *Store) PurchasesDue(ctx context.Context, before int64, limit int) ([]Entitlement, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT id, account_id, source, expires_at, bound_at, COALESCE(checked_at, 0), COALESCE(credential, '')
FROM entitlement
WHERE source <> ? AND COALESCE(checked_at, 0) < ?
ORDER BY COALESCE(checked_at, 0), id LIMIT ?`, SourceTrial, before, limit)
	if err != nil {
		return nil, fmt.Errorf("list purchases due: %w", err)
	}
	defer rows.Close()
	var out []Entitlement
	for rows.Next() {
		var e Entitlement
		if err := rows.Scan(&e.ID, &e.AccountID, &e.Source, &e.ExpiresAt, &e.BoundAt, &e.CheckedAt, &e.Credential); err != nil {
			return nil, fmt.Errorf("list purchases due: %w", err)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list purchases due: %w", err)
	}
	return out, nil
}

// ConfirmPurchase records the outcome of asking the issuer again.
func (s *Store) ConfirmPurchase(ctx context.Context, id, expiresAt, checkedAt int64) error {
	_, err := s.db.ExecContext(ctx,
		"UPDATE entitlement SET expires_at = ?, checked_at = ? WHERE id = ?", expiresAt, checkedAt, id)
	if err != nil {
		return fmt.Errorf("confirm purchase: %w", err)
	}
	return nil
}
