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
// Package issuer confirms paid entitlements with whoever sold them: a
// licence-key seller or an app store. Nothing here touches account data.
package issuer

import "errors"

// ErrNotEntitled: the issuer answered, and the credential buys nothing —
// unknown, revoked, refunded, run out, or for another product.
var ErrNotEntitled = errors.New("issuer: not entitled")

// ErrCannotRecheck: this issuer can only judge what a client shows it, so
// there is nothing the server can ask on its own.
var ErrCannotRecheck = errors.New("issuer: cannot recheck")

// Verdict is a confirmed purchase.
type Verdict struct {
	// Ref identifies the purchase at the issuer, the same on every showing.
	Ref string
	// Keep is what Recheck must be handed later.
	Keep string
	// ExpiresAt is the stated end in milliseconds; zero when the purchase
	// runs until the issuer says otherwise.
	ExpiresAt int64
}
