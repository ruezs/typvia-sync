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
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	snapshotPrefix = "typvia-sync-"
	snapshotSuffix = ".db"
	// A snapshot is written under this suffix and renamed when complete, so
	// a reader of the directory never picks up a half-written copy.
	partialSuffix = ".partial"
)

// snapshotName is the file name of the copy taken on the given day (UTC).
func (s *Service) snapshotName() string {
	return snapshotPrefix + s.now().UTC().Format("20060102") + snapshotSuffix
}

// Snapshot writes today's copy of the database into dir unless it is
// already there, then keeps only the newest keep copies. It returns the
// path it wrote, or "" when today's copy existed.
func (s *Service) Snapshot(ctx context.Context, dir string, keep int) (string, error) {
	if keep < 1 {
		return "", fmt.Errorf("snapshot: keep must be at least 1")
	}
	final := filepath.Join(dir, s.snapshotName())
	if _, err := os.Stat(final); err == nil {
		return "", pruneSnapshots(dir, keep)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("snapshot: %w", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("snapshot: %w", err)
	}
	partial := final + partialSuffix
	// Left behind by a run that was cut off; VACUUM INTO refuses to write
	// over an existing file.
	if err := os.Remove(partial); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("snapshot: %w", err)
	}
	if err := s.store.VacuumInto(ctx, partial); err != nil {
		_ = os.Remove(partial)
		return "", fmt.Errorf("snapshot: %w", err)
	}
	if err := os.Rename(partial, final); err != nil {
		_ = os.Remove(partial)
		return "", fmt.Errorf("snapshot: %w", err)
	}
	return final, pruneSnapshots(dir, keep)
}

// pruneSnapshots removes all but the newest keep snapshots. Only files this
// server names are touched; anything else in the directory is left alone.
func pruneSnapshots(dir string, keep int) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("snapshot: %w", err)
	}
	var names []string
	for _, e := range entries {
		if e.Type().IsRegular() && isSnapshotName(e.Name()) {
			names = append(names, e.Name())
		}
	}
	// The date in the name sorts the same way as the dates themselves.
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	for i := keep; i < len(names); i++ {
		if err := os.Remove(filepath.Join(dir, names[i])); err != nil {
			return fmt.Errorf("snapshot: %w", err)
		}
	}
	return nil
}

func isSnapshotName(name string) bool {
	day, ok := strings.CutPrefix(name, snapshotPrefix)
	if !ok {
		return false
	}
	day, ok = strings.CutSuffix(day, snapshotSuffix)
	if !ok || len(day) != 8 {
		return false
	}
	for _, c := range day {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
