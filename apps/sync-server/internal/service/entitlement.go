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
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"typvia.com/sync-server/internal/issuer"
	"typvia.com/sync-server/internal/store"
)

// Paid entitlement sources.
const (
	SourceCode     = "code"
	SourceAppStore = "app_store"
	SourcePlay     = "play"
)

const (
	// purchaseMoveAfter is how long a purchase stays with the account it
	// was bound to before another account may take it.
	purchaseMoveAfter = 30 * 24 * time.Hour
	// recheckEvery is how often the issuer is asked again.
	recheckEvery = 24 * time.Hour
	// openEndedFor is how far past a check a purchase with no stated end
	// is taken on trust.
	openEndedFor = 2 * 24 * time.Hour
	// unreachableGrace keeps a purchase alive past its end while the
	// issuer has not been reached since: an outage there must not lock
	// out people who paid.
	unreachableGrace = 7 * 24 * time.Hour
	// maxCredentialLen bounds what a client may submit; a signed store
	// transaction is a few kilobytes.
	maxCredentialLen = 16 * 1024
	recheckBatch     = 200
)

// Issuer confirms purchases of one source.
type Issuer interface {
	// Check judges a credential a client submitted.
	Check(ctx context.Context, credential string) (issuer.Verdict, error)
	// Recheck asks again about a purchase confirmed earlier, given what
	// its verdict said to keep.
	Recheck(ctx context.Context, kept string) (issuer.Verdict, error)
}

// WithIssuers sets who confirms each paid source. A source without an
// issuer cannot be bound.
func WithIssuers(issuers map[string]Issuer) Option {
	return func(s *Service) { s.issuers = issuers }
}

// Quota is the device allowance a hosted server puts on its accounts. The
// zero value sets none, which is what a self-hosted server runs with.
type Quota struct {
	// FreeDevices is how many devices an account may have without an
	// entitlement; zero means no limit at all.
	FreeDevices int
	// Trial is how long an account may use one device more than that,
	// counted from the moment that device joins. Granted once per account.
	Trial time.Duration
}

// WithQuota turns the device allowance on.
func WithQuota(q Quota) Option {
	return func(s *Service) { s.quota = q }
}

// allowance is what an account may have right now.
type allowance struct {
	// limit is the device ceiling; ignored when unlimited.
	limit     int
	unlimited bool
	// active is the entitlement the ceiling comes from, nil on the free
	// count alone.
	active *store.Entitlement
	// trialUsed says the one trial has been handed out, running or not.
	trialUsed bool
}

// allowanceOf reads the ceiling off an account's entitlements: a running
// paid one lifts it entirely, a running trial raises it by one.
func (q Quota) allowanceOf(st store.Standing, now int64) allowance {
	a := allowance{limit: q.FreeDevices}
	var paid, trial *store.Entitlement
	for i := range st.Entitlements {
		e := &st.Entitlements[i]
		if e.Source == store.SourceTrial {
			a.trialUsed = true
			if e.ExpiresAt > now {
				trial = e
			}
			continue
		}
		// Past its end, a purchase the issuer has not been asked about
		// since still counts for a while.
		pending := e.CheckedAt < e.ExpiresAt && e.ExpiresAt+unreachableGrace.Milliseconds() > now
		if (e.ExpiresAt > now || pending) && (paid == nil || e.ExpiresAt > paid.ExpiresAt) {
			paid = e
		}
	}
	switch {
	case paid != nil:
		a.unlimited = true
		a.active = paid
	case trial != nil:
		a.limit = q.FreeDevices + 1
		a.active = trial
	}
	return a
}

// admitDevice is the decision run while a new device is being registered.
// The device that first takes an account past the free count starts the
// trial; no request is needed for it.
func (s *Service) admitDevice() store.Admit {
	if s.quota.FreeDevices <= 0 {
		return nil
	}
	return func(st store.Standing) (int64, error) {
		now := s.nowMillis()
		a := s.quota.allowanceOf(st, now)
		after := st.Devices + 1
		if a.unlimited || after <= a.limit {
			return 0, nil
		}
		if !a.trialUsed && s.quota.Trial > 0 && after == s.quota.FreeDevices+1 {
			return now + s.quota.Trial.Milliseconds(), nil
		}
		return 0, SubscriptionRequiredErr()
	}
}

// requireWithinAllowance refuses writes from an account holding more
// devices than it may. Reading and revoking stay open, so such an account
// can always get back under the ceiling.
func (s *Service) requireWithinAllowance(ctx context.Context, accountID string) error {
	if s.quota.FreeDevices <= 0 {
		return nil
	}
	st, err := s.store.AccountStanding(ctx, accountID)
	if err != nil {
		return systemErr(fmt.Errorf("load account standing: %w", err))
	}
	a := s.quota.allowanceOf(st, s.nowMillis())
	if !a.unlimited && st.Devices > a.limit {
		return SubscriptionRequiredErr()
	}
	return nil
}

// EntitlementOut is what a client shows its allowance from.
type EntitlementOut struct {
	FreeDevices int `json:"free_devices"`
	// DeviceLimit is absent when the account has no ceiling.
	DeviceLimit *int `json:"device_limit,omitempty"`
	Devices     int  `json:"devices"`
	// Source names the entitlement in force, if any.
	Source string `json:"source,omitempty"`
	// ExpiresAt is when the trial ends. A paid entitlement carries none:
	// it renews, and its stored end is only how long it is trusted.
	ExpiresAt *int64 `json:"expires_at,omitempty"`
}

// Entitlement reports the account's allowance. A server without a quota
// answers as it would for any unknown endpoint: that is how a client learns
// there is nothing to buy here.
func (s *Service) Entitlement(ctx context.Context, sess Session) (EntitlementOut, error) {
	if s.quota.FreeDevices <= 0 {
		return EntitlementOut{}, NotFoundErr("unknown endpoint")
	}
	st, err := s.store.AccountStanding(ctx, sess.AccountID)
	if err != nil {
		return EntitlementOut{}, systemErr(fmt.Errorf("load account standing: %w", err))
	}
	a := s.quota.allowanceOf(st, s.nowMillis())
	out := EntitlementOut{FreeDevices: s.quota.FreeDevices, Devices: st.Devices}
	if !a.unlimited {
		limit := a.limit
		out.DeviceLimit = &limit
	}
	if a.active != nil {
		out.Source = a.active.Source
		if a.active.Source == store.SourceTrial {
			expires := a.active.ExpiresAt
			out.ExpiresAt = &expires
		}
	}
	return out, nil
}

// BindPurchase attaches what the client bought to its account: the issuer
// of that source is asked first, and only its verdict is stored.
func (s *Service) BindPurchase(ctx context.Context, sess Session, source, credential string) (EntitlementOut, error) {
	iss, ok := s.issuers[source]
	if s.quota.FreeDevices <= 0 || !ok {
		return EntitlementOut{}, NotFoundErr("unknown endpoint")
	}
	if credential == "" {
		return EntitlementOut{}, MalformedErr("credential is required")
	}
	if len(credential) > maxCredentialLen {
		return EntitlementOut{}, PayloadTooLargeErr(fmt.Sprintf("credential exceeds %d bytes", maxCredentialLen))
	}
	v, err := iss.Check(ctx, credential)
	if errors.Is(err, issuer.ErrNotEntitled) {
		return EntitlementOut{}, businessErr(CodeEntitlementInvalid, "this does not unlock more devices")
	}
	if err != nil {
		return EntitlementOut{}, &Error{Kind: KindSystem, Code: CodeIssuerUnavailable, Message: "could not confirm the purchase; try again later", cause: err}
	}
	now := s.nowMillis()
	err = s.store.BindPurchase(ctx, store.Purchase{
		AccountID:  sess.AccountID,
		Source:     source,
		Ref:        purchaseRef(source, v.Ref),
		Credential: v.Keep,
		ExpiresAt:  trustedUntil(v, now),
		Now:        now,
	}, purchaseMoveAfter.Milliseconds())
	if errors.Is(err, store.ErrConflict) {
		return EntitlementOut{}, businessErr(CodeEntitlementInUse, "this purchase is in use on another account")
	}
	if err != nil {
		return EntitlementOut{}, systemErr(fmt.Errorf("bind purchase: %w", err))
	}
	return s.Entitlement(ctx, sess)
}

// RecheckPurchases asks issuers again about purchases not confirmed for a
// day. One that no longer stands ends now; one that cannot be asked about
// is left as it is. Returns how many were settled.
func (s *Service) RecheckPurchases(ctx context.Context) (int, error) {
	now := s.nowMillis()
	due, err := s.store.PurchasesDue(ctx, now-recheckEvery.Milliseconds(), recheckBatch)
	if err != nil {
		return 0, systemErr(fmt.Errorf("list purchases due: %w", err))
	}
	settled := 0
	for _, e := range due {
		iss, ok := s.issuers[e.Source]
		if !ok {
			continue
		}
		v, err := iss.Recheck(ctx, e.Credential)
		expires := e.ExpiresAt
		switch {
		case err == nil:
			expires = trustedUntil(v, now)
		case errors.Is(err, issuer.ErrNotEntitled):
			expires = min(expires, now)
		case errors.Is(err, issuer.ErrCannotRecheck):
			continue
		default:
			// The log names the source only: the cause may quote the
			// issuer's answer, never the credential.
			slog.Warn("purchase recheck failed", "source", e.Source, "error", err)
			continue
		}
		if err := s.store.ConfirmPurchase(ctx, e.ID, expires, now); err != nil {
			return settled, systemErr(fmt.Errorf("confirm purchase: %w", err))
		}
		settled++
	}
	return settled, nil
}

// trustedUntil is how long a verdict is good for.
func trustedUntil(v issuer.Verdict, now int64) int64 {
	if v.ExpiresAt > 0 {
		return v.ExpiresAt
	}
	return now + openEndedFor.Milliseconds()
}

// purchaseRef is the stored identity of a purchase: a digest, so the table
// can be searched by it without holding the issuer's identifier in an index.
func purchaseRef(source, ref string) []byte {
	sum := sha256.Sum256([]byte(source + "\x00" + ref))
	return sum[:]
}
