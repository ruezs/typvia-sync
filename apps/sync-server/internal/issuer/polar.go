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
package issuer

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// PolarURL is the production API; the sandbox lives on another host.
const PolarURL = "https://api.polar.sh"

// Polar confirms licence keys sold through Polar. Its validation endpoint
// takes no secret, so the server holds none for it.
type Polar struct {
	BaseURL string
	// OrganizationID is the seller the key must belong to.
	OrganizationID string
	// BenefitID, when set, narrows it to keys of one product benefit.
	BenefitID string
	client    *http.Client
}

// NewPolar builds the issuer for one organization.
func NewPolar(baseURL, organizationID, benefitID string) *Polar {
	return &Polar{BaseURL: strings.TrimRight(baseURL, "/"), OrganizationID: organizationID, BenefitID: benefitID, client: newClient()}
}

// Check asks Polar whether the key is granted.
func (p *Polar) Check(ctx context.Context, code string) (Verdict, error) {
	code = strings.TrimSpace(code)
	body := map[string]any{"key": code, "organization_id": p.OrganizationID}
	if p.BenefitID != "" {
		body["benefit_id"] = p.BenefitID
	}
	status, raw, err := postJSON(ctx, p.client, p.BaseURL+"/v1/customer-portal/license-keys/validate", body)
	if err != nil {
		return Verdict{}, err
	}
	switch status {
	case http.StatusOK:
	case http.StatusNotFound, http.StatusUnprocessableEntity, http.StatusBadRequest:
		// Unknown, revoked, disabled, run out, or not a key at all.
		return Verdict{}, ErrNotEntitled
	default:
		return Verdict{}, fmt.Errorf("issuer answered %d", status)
	}
	var key struct {
		ID        string     `json:"id"`
		Status    string     `json:"status"`
		ExpiresAt *time.Time `json:"expires_at"`
	}
	if err := json.Unmarshal(raw, &key); err != nil || key.ID == "" {
		return Verdict{}, fmt.Errorf("issuer answer not understood")
	}
	if key.Status != "granted" {
		return Verdict{}, ErrNotEntitled
	}
	v := Verdict{Ref: key.ID, Keep: code}
	if key.ExpiresAt != nil {
		v.ExpiresAt = key.ExpiresAt.UnixMilli()
	}
	return v, nil
}

// Recheck shows the same key again.
func (p *Polar) Recheck(ctx context.Context, kept string) (Verdict, error) {
	return p.Check(ctx, kept)
}
