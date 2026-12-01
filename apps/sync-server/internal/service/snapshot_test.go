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
	"database/sql"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"typvia.com/sync-server/internal/store"
)

var snapshotDay = time.Date(2026, 12, 1, 23, 30, 0, 0, time.UTC)

// newSnapshotService is a service on a migrated store holding two accounts.
func newSnapshotService(t *testing.T) (*Service, *store.Store) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "live.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ctx := context.Background()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	for _, id := range []string{"acct-a", "acct-b"} {
		err := st.CreateAccount(ctx, store.Account{
			ID:            id,
			RootStatement: []byte("fake-root-statement-" + id),
			CreatedAt:     1000,
		})
		if err != nil {
			t.Fatalf("seed account: %v", err)
		}
	}
	return New(st, WithClock(func() time.Time { return snapshotDay })), st
}

func listDir(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names
}

func touch(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestSnapshotIsAWholeDatabaseNamedForTheDay(t *testing.T) {
	t.Parallel()
	svc, _ := newSnapshotService(t)
	dir := filepath.Join(t.TempDir(), "snapshots")

	path, err := svc.Snapshot(context.Background(), dir, 14)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if want := filepath.Join(dir, "typvia-sync-20261201.db"); path != want {
		t.Fatalf("path = %q, want %q", path, want)
	}
	if got := listDir(t, dir); len(got) != 1 || got[0] != "typvia-sync-20261201.db" {
		t.Fatalf("directory holds %v", got)
	}

	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	if err != nil {
		t.Fatalf("open snapshot: %v", err)
	}
	defer func() { _ = db.Close() }()
	var accounts int
	if err := db.QueryRow("SELECT count(*) FROM account").Scan(&accounts); err != nil {
		t.Fatalf("read snapshot: %v", err)
	}
	if accounts != 2 {
		t.Fatalf("snapshot holds %d accounts, want 2", accounts)
	}
	var check string
	if err := db.QueryRow("PRAGMA integrity_check").Scan(&check); err != nil || check != "ok" {
		t.Fatalf("integrity_check = %q, %v", check, err)
	}
}

func TestSnapshotIsTakenOncePerDay(t *testing.T) {
	t.Parallel()
	svc, _ := newSnapshotService(t)
	dir := t.TempDir()
	ctx := context.Background()
	if _, err := svc.Snapshot(ctx, dir, 14); err != nil {
		t.Fatalf("first snapshot: %v", err)
	}
	info, err := os.Stat(filepath.Join(dir, "typvia-sync-20261201.db"))
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	path, err := svc.Snapshot(ctx, dir, 14)
	if err != nil || path != "" {
		t.Fatalf("second snapshot the same day = %q, %v; want nothing written", path, err)
	}
	again, err := os.Stat(filepath.Join(dir, "typvia-sync-20261201.db"))
	if err != nil || !again.ModTime().Equal(info.ModTime()) {
		t.Fatalf("today's copy was rewritten")
	}
}

func TestSnapshotKeepsOnlyTheNewestCopies(t *testing.T) {
	t.Parallel()
	svc, _ := newSnapshotService(t)
	dir := t.TempDir()
	for _, name := range []string{
		"typvia-sync-20261127.db",
		"typvia-sync-20261128.db",
		"typvia-sync-20261129.db",
		"typvia-sync-20261130.db",
		// Not this server's names: never removed.
		"typvia-sync-latest.db",
		"notes.txt",
	} {
		touch(t, filepath.Join(dir, name))
	}

	if _, err := svc.Snapshot(context.Background(), dir, 3); err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	want := []string{
		"notes.txt",
		"typvia-sync-20261129.db",
		"typvia-sync-20261130.db",
		"typvia-sync-20261201.db",
		"typvia-sync-latest.db",
	}
	if got := listDir(t, dir); !equalStrings(got, want) {
		t.Fatalf("directory holds %v, want %v", got, want)
	}
}

func TestSnapshotThatFailsLeavesNoFile(t *testing.T) {
	t.Parallel()
	svc, st := newSnapshotService(t)
	dir := t.TempDir()
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if _, err := svc.Snapshot(context.Background(), dir, 14); err == nil {
		t.Fatal("a snapshot of a closed database must fail")
	}
	if got := listDir(t, dir); len(got) != 0 {
		t.Fatalf("a failed snapshot left %v", got)
	}
}

func TestSnapshotReplacesACopyThatWasCutOff(t *testing.T) {
	t.Parallel()
	svc, _ := newSnapshotService(t)
	dir := t.TempDir()
	touch(t, filepath.Join(dir, "typvia-sync-20261201.db.partial"))

	if _, err := svc.Snapshot(context.Background(), dir, 14); err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if got := listDir(t, dir); len(got) != 1 || got[0] != "typvia-sync-20261201.db" {
		t.Fatalf("directory holds %v", got)
	}
}

func TestSnapshotRefusesToKeepNothing(t *testing.T) {
	t.Parallel()
	svc, _ := newSnapshotService(t)
	if _, err := svc.Snapshot(context.Background(), t.TempDir(), 0); err == nil {
		t.Fatal("keep = 0 must be refused")
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
