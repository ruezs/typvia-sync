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
	"path/filepath"
	"testing"
	"time"
)

// testNow is the server clock the push tests run at, in milliseconds.
const testNow = int64(1_700_000_000_000)

func tombstone(id, accountID, deviceID, entityID string, version int64) Record {
	r := testRecord(id, accountID, deviceID, entityID, version)
	r.Ciphertext = nil
	deletedAt := int64(2000)
	r.DeletedAt = &deletedAt
	return r
}

func pushAt(t *testing.T, s *Store, accountID string, now int64, records ...Record) {
	t.Helper()
	if _, err := s.PushRecords(context.Background(), accountID, records, now); err != nil {
		t.Fatalf("push at %d: %v", now, err)
	}
}

// remaining lists the ids an account still holds, in pull order.
func remaining(t *testing.T, s *Store, accountID string) []string {
	t.Helper()
	rows, err := s.ListRecordsSince(context.Background(), accountID, 0, 1000)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	ids := make([]string, len(rows))
	for i, r := range rows {
		ids[i] = r.ID
	}
	return ids
}

func wantIDs(t *testing.T, got []string, want ...string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("want records %v, got %v", want, got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("want records %v, got %v", want, got)
		}
	}
}

func TestPruneSupersededWaitsForTheReplacementToAge(t *testing.T) {
	t.Parallel()
	s := recordFixture(t)
	ctx := context.Background()

	pushAt(t, s, "acc-1", testNow, testRecord("v1", "acc-1", "dev-1", "e1", 1))
	pushAt(t, s, "acc-1", testNow+100, testRecord("v2", "acc-1", "dev-1", "e1", 2))

	// One millisecond short of the moment v2 arrived: v1 stays.
	n, err := s.PruneSuperseded(ctx, testNow+99, 10)
	if err != nil || n != 0 {
		t.Fatalf("early prune: want 0, got %d err=%v", n, err)
	}
	wantIDs(t, remaining(t, s, "acc-1"), "v1", "v2")

	n, err = s.PruneSuperseded(ctx, testNow+100, 10)
	if err != nil || n != 1 {
		t.Fatalf("due prune: want 1, got %d err=%v", n, err)
	}
	wantIDs(t, remaining(t, s, "acc-1"), "v2")
}

func TestPruneSupersededNeverTakesTheNewestVersion(t *testing.T) {
	t.Parallel()
	s := recordFixture(t)
	ctx := context.Background()

	pushAt(t, s, "acc-1", testNow,
		testRecord("only", "acc-1", "dev-1", "e1", 1),
		testRecord("c1", "acc-1", "dev-1", "e2", 1),
		tombstone("c2", "acc-1", "dev-1", "e2", 2),
	)

	far := testNow + int64(365*24*time.Hour/time.Millisecond)
	n, err := s.PruneSuperseded(ctx, far, 10)
	if err != nil || n != 1 {
		t.Fatalf("prune: want 1, got %d err=%v", n, err)
	}
	// The untouched entity keeps its one version; the deleted one keeps
	// its tombstone and loses the content behind it.
	wantIDs(t, remaining(t, s, "acc-1"), "only", "c2")

	head, ok, err := s.HeadVersion(ctx, "acc-1", "snippet", "e2")
	if err != nil || !ok || head != 2 {
		t.Fatalf("head after prune: want 2, got %d ok=%v err=%v", head, ok, err)
	}
}

func TestPruneSupersededIgnoresAStrayMarkOnTheNewestVersion(t *testing.T) {
	t.Parallel()
	s := recordFixture(t)
	ctx := context.Background()

	pushAt(t, s, "acc-1", testNow, testRecord("v1", "acc-1", "dev-1", "e1", 1))
	if _, err := s.db.ExecContext(ctx, "UPDATE record SET superseded_at = 1 WHERE id = 'v1'"); err != nil {
		t.Fatalf("plant mark: %v", err)
	}

	n, err := s.PruneSuperseded(ctx, testNow, 10)
	if err != nil || n != 0 {
		t.Fatalf("prune: want 0, got %d err=%v", n, err)
	}
	wantIDs(t, remaining(t, s, "acc-1"), "v1")
}

func TestPruneSupersededKeepsTheCursorMonotonic(t *testing.T) {
	t.Parallel()
	s := recordFixture(t)
	ctx := context.Background()

	pushAt(t, s, "acc-1", testNow,
		testRecord("v1", "acc-1", "dev-1", "e1", 1),
		testRecord("v2", "acc-1", "dev-1", "e1", 2),
		testRecord("v3", "acc-1", "dev-1", "e1", 3),
	)
	if n, err := s.PruneSuperseded(ctx, testNow, 10); err != nil || n != 2 {
		t.Fatalf("prune: want 2, got %d err=%v", n, err)
	}

	// The next record continues past the highest cursor ever handed out
	// and still has to be the entity's head + 1.
	results, err := s.PushRecords(ctx, "acc-1", []Record{testRecord("v4", "acc-1", "dev-1", "e1", 4)}, testNow+1)
	if err != nil {
		t.Fatalf("push after prune: %v", err)
	}
	if results[0].ServerSeq != 4 {
		t.Fatalf("want server_seq 4 after prune, got %d", results[0].ServerSeq)
	}
	_, err = s.PushRecords(ctx, "acc-1", []Record{testRecord("stale", "acc-1", "dev-1", "e1", 2)}, testNow+2)
	var conflict *VersionConflictError
	if !errors.As(err, &conflict) || conflict.Heads[0].HeadVersion != 4 {
		t.Fatalf("stale push after prune: want conflict at head 4, got %v", err)
	}
}

func TestPruneSupersededStopsAtTheLimitAndLeavesOtherAccounts(t *testing.T) {
	t.Parallel()
	s := recordFixture(t)
	ctx := context.Background()
	seedAccount(t, s, "acc-2")
	seedDevice(t, s, "acc-2", "dev-2")

	pushAt(t, s, "acc-1", testNow,
		testRecord("a1", "acc-1", "dev-1", "e1", 1),
		testRecord("a2", "acc-1", "dev-1", "e1", 2),
		testRecord("a3", "acc-1", "dev-1", "e1", 3),
	)
	// Same entity id in another account, one version only.
	pushAt(t, s, "acc-2", testNow, testRecord("b1", "acc-2", "dev-2", "e1", 1))

	if n, err := s.PruneSuperseded(ctx, testNow, 1); err != nil || n != 1 {
		t.Fatalf("first batch: want 1, got %d err=%v", n, err)
	}
	if n, err := s.PruneSuperseded(ctx, testNow, 1); err != nil || n != 1 {
		t.Fatalf("second batch: want 1, got %d err=%v", n, err)
	}
	if n, err := s.PruneSuperseded(ctx, testNow, 1); err != nil || n != 0 {
		t.Fatalf("third batch: want 0, got %d err=%v", n, err)
	}
	wantIDs(t, remaining(t, s, "acc-1"), "a3")
	wantIDs(t, remaining(t, s, "acc-2"), "b1")
}

func TestPruneSupersededRejectsNonPositiveLimit(t *testing.T) {
	t.Parallel()
	s := recordFixture(t)
	if _, err := s.PruneSuperseded(context.Background(), testNow, 0); !errors.Is(err, ErrInvalid) {
		t.Fatalf("want ErrInvalid, got %v", err)
	}
}

// Records stored before the mark existed: the ones already replaced are
// dated to the upgrade, so they wait the same as any other.
func TestMigrateDatesAlreadyReplacedRecordsToTheUpgrade(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "old.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })

	// The schema as it stood before the mark.
	if _, err := s.db.ExecContext(ctx,
		"CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)"); err != nil {
		t.Fatalf("create schema_migrations: %v", err)
	}
	for _, m := range migrations {
		if m.version >= 6 {
			break
		}
		if _, err := s.db.ExecContext(ctx, m.sql); err != nil {
			t.Fatalf("apply migration %d: %v", m.version, err)
		}
		if _, err := s.db.ExecContext(ctx,
			"INSERT INTO schema_migrations (version, applied_at) VALUES (?, 0)", m.version); err != nil {
			t.Fatalf("register migration %d: %v", m.version, err)
		}
	}
	seedAccount(t, s, "acc-1")
	seedDevice(t, s, "acc-1", "dev-1")
	for i, r := range []Record{
		testRecord("v1", "acc-1", "dev-1", "e1", 1),
		testRecord("v2", "acc-1", "dev-1", "e1", 2),
		testRecord("solo", "acc-1", "dev-1", "e2", 1),
	} {
		// Written straight in: the push path fills a column this schema
		// does not have yet.
		if _, err := s.db.ExecContext(ctx, `
INSERT INTO record (id, account_id, entity_type, entity_id, version, ciphertext,
                    updated_at, device_id, key_id, signature, server_seq)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			r.ID, r.AccountID, r.EntityType, r.EntityID, r.Version, r.Ciphertext,
			r.UpdatedAt, r.DeviceID, r.KeyID, r.Signature, i+1,
		); err != nil {
			t.Fatalf("seed %s: %v", r.ID, err)
		}
	}

	before := time.Now().Add(-2 * time.Second).UnixMilli()
	if err := s.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	after := time.Now().Add(2 * time.Second).UnixMilli()

	if n, err := s.PruneSuperseded(ctx, before, 10); err != nil || n != 0 {
		t.Fatalf("prune before the upgrade moment: want 0, got %d err=%v", n, err)
	}
	if n, err := s.PruneSuperseded(ctx, after, 10); err != nil || n != 1 {
		t.Fatalf("prune after the upgrade moment: want 1, got %d err=%v", n, err)
	}
	wantIDs(t, remaining(t, s, "acc-1"), "v2", "solo")
}

// Records stored while an id was unique across the whole table survive the
// change to one id per account with everything they carried.
func TestMigrateKeepsRecordsWhenIDsBecomePerAccount(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "old.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })

	if _, err := s.db.ExecContext(ctx,
		"CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)"); err != nil {
		t.Fatalf("create schema_migrations: %v", err)
	}
	for _, m := range migrations {
		if m.version >= 7 {
			break
		}
		if _, err := s.db.ExecContext(ctx, m.sql); err != nil {
			t.Fatalf("apply migration %d: %v", m.version, err)
		}
		if _, err := s.db.ExecContext(ctx,
			"INSERT INTO schema_migrations (version, applied_at) VALUES (?, 0)", m.version); err != nil {
			t.Fatalf("register migration %d: %v", m.version, err)
		}
	}
	seedAccount(t, s, "acc-1")
	seedDevice(t, s, "acc-1", "dev-1")
	gone := int64(2000)
	for i, r := range []struct {
		Record
		superseded any
	}{
		{testRecord("v1", "acc-1", "dev-1", "e1", 1), int64(77)},
		{testRecord("v2", "acc-1", "dev-1", "e1", 2), nil},
		{tombstone("t1", "acc-1", "dev-1", "e2", 1), nil},
	} {
		var ciphertext any
		if r.DeletedAt == nil {
			ciphertext = r.Ciphertext
		}
		if _, err := s.db.ExecContext(ctx, `
INSERT INTO record (id, account_id, entity_type, entity_id, version, ciphertext, deleted_at,
                    updated_at, device_id, key_id, signature, server_seq, superseded_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			r.ID, r.AccountID, r.EntityType, r.EntityID, r.Version, ciphertext, nullableInt(r.DeletedAt),
			r.UpdatedAt, r.DeviceID, r.KeyID, r.Signature, i+1, r.superseded,
		); err != nil {
			t.Fatalf("seed %s: %v", r.ID, err)
		}
	}

	if err := s.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	rows, err := s.db.QueryContext(ctx, `
SELECT id, version, ciphertext IS NULL, deleted_at, server_seq, superseded_at
FROM record WHERE account_id = 'acc-1' ORDER BY server_seq`)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	defer rows.Close()
	type kept struct {
		id         string
		version    int64
		noBody     bool
		deleted    sql.NullInt64
		seq        int64
		superseded sql.NullInt64
	}
	var got []kept
	for rows.Next() {
		var k kept
		if err := rows.Scan(&k.id, &k.version, &k.noBody, &k.deleted, &k.seq, &k.superseded); err != nil {
			t.Fatalf("scan: %v", err)
		}
		got = append(got, k)
	}
	want := []kept{
		{"v1", 1, false, sql.NullInt64{}, 1, sql.NullInt64{Int64: 77, Valid: true}},
		{"v2", 2, false, sql.NullInt64{}, 2, sql.NullInt64{}},
		{"t1", 1, true, sql.NullInt64{Int64: gone, Valid: true}, 3, sql.NullInt64{}},
	}
	if len(got) != len(want) {
		t.Fatalf("want %d records, got %+v", len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("record %d: want %+v, got %+v", i, want[i], got[i])
		}
	}

	// The rules the table carried are still enforced after the rebuild.
	if n, err := s.PruneSuperseded(ctx, 100, 10); err != nil || n != 1 {
		t.Fatalf("prune the replaced version: want 1, got %d err=%v", n, err)
	}
	if _, err := s.PushRecords(ctx, "acc-1", []Record{testRecord("v2", "acc-1", "dev-1", "e1", 2)}, testNow); err != nil {
		t.Fatalf("retry of a stored id: %v", err)
	}
	if _, err := s.PushRecords(ctx, "acc-1", []Record{testRecord("v9", "acc-1", "dev-1", "e1", 2)}, testNow); err == nil {
		t.Fatal("a second record at a stored version was accepted")
	}
}
