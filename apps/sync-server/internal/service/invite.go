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
	"errors"
	"fmt"

	"typvia.com/sync-server/internal/store"
)

const (
	// inviteLookupLen is the exact length of a lookup: 16 digest bytes in
	// unpadded base32.
	inviteLookupLen = 26
	// maxInviteHelloSize bounds the joining device's hello: two public keys,
	// a few ids and a device name, with room to spare.
	maxInviteHelloSize = 4 * 1024
	inviteTagSize      = 32
)

// InviteJoinOut tells the joining device which account it found and gives it
// the relay session the rest of pairing runs on.
type InviteJoinOut struct {
	AccountID string
	Session   PairingBeginOut
}

// InviteHelloOut is what the inviter collects once the joining device has
// posted. Pending until then.
type InviteHelloOut struct {
	Pending bool
	Hello   []byte
	Tag     []byte
}

// errInviteUnavailable is the one answer for an absent, expired or already
// used invite, so a guessed lookup learns nothing about which it was.
func errInviteUnavailable() *Error {
	return NotFoundErr("pairing invite is not available")
}

func validateInviteLookup(lookup string) *Error {
	if len(lookup) != inviteLookupLen {
		return MalformedErr("lookup must be 26 base32 characters")
	}
	for _, c := range lookup {
		if !(c >= 'A' && c <= 'Z') && !(c >= '2' && c <= '7') {
			return MalformedErr("lookup must be 26 base32 characters")
		}
	}
	return nil
}

// OpenInvite opens a rendezvous slot for the authenticated device's account
// (TTL 10 min). Expired slots are swept on the way in, so the table holds
// only what could still be used.
func (s *Service) OpenInvite(ctx context.Context, sess Session, lookup string) (int, error) {
	if err := validateInviteLookup(lookup); err != nil {
		return 0, err
	}
	if _, err := s.activeDevice(ctx, sess.DeviceID, sess.AccountID); err != nil {
		return 0, err
	}
	now := s.nowMillis()
	if _, err := s.store.DeleteExpiredPairingInvites(ctx, now); err != nil {
		return 0, systemErr(fmt.Errorf("sweep pairing invites: %w", err))
	}
	err := s.store.CreatePairingInvite(ctx, store.PairingInvite{
		Lookup:    lookup,
		AccountID: sess.AccountID,
		CreatedAt: now,
		ExpiresAt: now + pairingTTL.Milliseconds(),
	})
	if errors.Is(err, store.ErrConflict) {
		return 0, MalformedErr("lookup is already in use")
	}
	if err != nil {
		return 0, systemErr(fmt.Errorf("create pairing invite: %w", err))
	}
	return int(pairingTTL.Seconds()), nil
}

// JoinInvite resolves a lookup to its account and opens the relay session
// the joining device will claim its offer from. No device session exists on
// the joining side yet.
func (s *Service) JoinInvite(ctx context.Context, lookup string) (InviteJoinOut, error) {
	invite, err := s.inviteInState(ctx, lookup)
	if err != nil {
		return InviteJoinOut{}, err
	}
	if invite.Hello != nil {
		return InviteJoinOut{}, errInviteUnavailable()
	}
	session, err := s.BeginPairing(ctx, invite.AccountID)
	if err != nil {
		return InviteJoinOut{}, err
	}
	return InviteJoinOut{AccountID: invite.AccountID, Session: session}, nil
}

// PutInviteHello stores the joining device's hello, once.
func (s *Service) PutInviteHello(ctx context.Context, lookup string, hello, tag []byte) error {
	if len(hello) == 0 {
		return MalformedErr("hello is required")
	}
	if len(hello) > maxInviteHelloSize {
		return PayloadTooLargeErr(fmt.Sprintf("hello exceeds %d bytes", maxInviteHelloSize))
	}
	if len(tag) != inviteTagSize {
		return MalformedErr("tag must be 32 bytes")
	}
	if _, err := s.inviteInState(ctx, lookup); err != nil {
		return err
	}
	err := s.store.SetPairingInviteHello(ctx, lookup, hello, tag)
	if errors.Is(err, store.ErrConflict) || errors.Is(err, store.ErrNotFound) {
		return errInviteUnavailable()
	}
	if err != nil {
		return systemErr(fmt.Errorf("store pairing hello: %w", err))
	}
	return nil
}

// InviteHello hands the hello to a device of the account that opened the
// invite. Another account's device gets the same answer as for no invite.
func (s *Service) InviteHello(ctx context.Context, sess Session, lookup string) (InviteHelloOut, error) {
	if _, err := s.activeDevice(ctx, sess.DeviceID, sess.AccountID); err != nil {
		return InviteHelloOut{}, err
	}
	invite, err := s.inviteInState(ctx, lookup)
	if err != nil {
		return InviteHelloOut{}, err
	}
	if invite.AccountID != sess.AccountID {
		return InviteHelloOut{}, errInviteUnavailable()
	}
	if invite.Hello == nil {
		return InviteHelloOut{Pending: true}, nil
	}
	return InviteHelloOut{Hello: invite.Hello, Tag: invite.Tag}, nil
}

// CloseInvite withdraws an invite the authenticated device's account opened,
// so its code stops working at once rather than when it would have expired.
// Closing an absent or foreign invite is a silent no-op.
func (s *Service) CloseInvite(ctx context.Context, sess Session, lookup string) error {
	if err := validateInviteLookup(lookup); err != nil {
		return err
	}
	if _, err := s.activeDevice(ctx, sess.DeviceID, sess.AccountID); err != nil {
		return err
	}
	if err := s.store.DeletePairingInvite(ctx, lookup, sess.AccountID); err != nil {
		return systemErr(fmt.Errorf("close pairing invite: %w", err))
	}
	return nil
}

// inviteInState loads an invite that exists and has not expired.
func (s *Service) inviteInState(ctx context.Context, lookup string) (store.PairingInvite, error) {
	if err := validateInviteLookup(lookup); err != nil {
		return store.PairingInvite{}, err
	}
	invite, err := s.store.GetPairingInvite(ctx, lookup)
	if errors.Is(err, store.ErrNotFound) {
		return store.PairingInvite{}, errInviteUnavailable()
	}
	if err != nil {
		return store.PairingInvite{}, systemErr(fmt.Errorf("load pairing invite: %w", err))
	}
	if s.nowMillis() >= invite.ExpiresAt {
		return store.PairingInvite{}, errInviteUnavailable()
	}
	return invite, nil
}
