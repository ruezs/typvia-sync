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

// Package config loads server configuration from command-line flags and
// environment variables. Precedence: flag > environment variable > default.
package config

import (
	"flag"
	"fmt"
	"strconv"
	"strings"
)

const (
	// DefaultListenAddr binds to loopback by default: production deployments
	// must sit behind TLS, so exposing a plaintext listener on all interfaces
	// is never a safe default.
	DefaultListenAddr = "127.0.0.1:8787"
	// DefaultDBPath is relative to the server working directory.
	DefaultDBPath = "typvia-sync.db"

	envListenAddr = "TYPVIA_SYNC_LISTEN"
	envDBPath     = "TYPVIA_SYNC_DB"
	// DefaultTrialDays only matters once a free device count is set.
	DefaultTrialDays = 14

	envFreeDevices = "TYPVIA_SYNC_FREE_DEVICES"
	envTrialDays   = "TYPVIA_SYNC_TRIAL_DAYS"

	// DefaultSnapshotKeep is how many daily copies stay on this host.
	DefaultSnapshotKeep = 14

	envSnapshotDir  = "TYPVIA_SYNC_SNAPSHOT_DIR"
	envSnapshotKeep = "TYPVIA_SYNC_SNAPSHOT_KEEP"
)

// Purchases names who confirms paid entitlements. It is read from the
// environment only: none of it belongs on a command line, and the key
// files it points at are never part of the repository.
type Purchases struct {
	// Licence codes sold through Polar.
	PolarOrganization string
	PolarBenefit      string
	PolarURL          string
	// Subscriptions bought in the iOS app.
	AppStoreBundle   string
	AppStoreProducts []string
	// Optional: lets the server ask Apple about renewals itself.
	AppStoreIssuer  string
	AppStoreKeyID   string
	AppStoreKeyFile string
	// Subscriptions bought in the Android app.
	PlayPackage  string
	PlayProducts []string
	PlayKeyFile  string
	// StoreSandbox accepts sandbox and tester purchases, which are free.
	StoreSandbox bool
}

func loadPurchases(getenv func(string) string) Purchases {
	list := func(key string) []string {
		var out []string
		for _, item := range strings.Split(getenv(key), ",") {
			if item = strings.TrimSpace(item); item != "" {
				out = append(out, item)
			}
		}
		return out
	}
	return Purchases{
		PolarOrganization: getenv("TYPVIA_SYNC_POLAR_ORG"),
		PolarBenefit:      getenv("TYPVIA_SYNC_POLAR_BENEFIT"),
		PolarURL:          getenv("TYPVIA_SYNC_POLAR_URL"),
		AppStoreBundle:    getenv("TYPVIA_SYNC_APPSTORE_BUNDLE"),
		AppStoreProducts:  list("TYPVIA_SYNC_APPSTORE_PRODUCTS"),
		AppStoreIssuer:    getenv("TYPVIA_SYNC_APPSTORE_ISSUER"),
		AppStoreKeyID:     getenv("TYPVIA_SYNC_APPSTORE_KEY_ID"),
		AppStoreKeyFile:   getenv("TYPVIA_SYNC_APPSTORE_KEY_FILE"),
		PlayPackage:       getenv("TYPVIA_SYNC_PLAY_PACKAGE"),
		PlayProducts:      list("TYPVIA_SYNC_PLAY_PRODUCTS"),
		PlayKeyFile:       getenv("TYPVIA_SYNC_PLAY_KEY_FILE"),
		StoreSandbox:      getenv("TYPVIA_SYNC_STORE_SANDBOX") == "1",
	}
}

// Config holds the runtime configuration of the sync server.
type Config struct {
	// ListenAddr is the TCP address the HTTP server binds to.
	ListenAddr string
	// DBPath is the SQLite database file path.
	DBPath string
	// FreeDevices is how many devices an account may have without an
	// entitlement. Zero, the default, puts no limit on anyone.
	FreeDevices int
	// TrialDays is how long an account may use one device more than
	// FreeDevices, once.
	TrialDays int
	// Purchases is who to ask about paid entitlements.
	Purchases Purchases
	// SnapshotDir receives a daily copy of the database; empty takes none.
	SnapshotDir string
	// SnapshotKeep is how many daily copies are kept in SnapshotDir.
	SnapshotKeep int
}

// Load parses configuration from args (program arguments without the program
// name) and the environment accessed through getenv. Both are injected so
// tests can run in parallel without touching process-global state.
func Load(args []string, getenv func(string) string) (Config, error) {
	listenDefault := DefaultListenAddr
	if v := getenv(envListenAddr); v != "" {
		listenDefault = v
	}
	dbDefault := DefaultDBPath
	if v := getenv(envDBPath); v != "" {
		dbDefault = v
	}

	fs := flag.NewFlagSet("typvia-sync-server", flag.ContinueOnError)
	listen := fs.String("listen", listenDefault, "TCP listen address (env "+envListenAddr+")")
	dbPath := fs.String("db", dbDefault, "SQLite database file path (env "+envDBPath+")")
	free, err := envInt(getenv, envFreeDevices, 0)
	if err != nil {
		return Config{}, err
	}
	trial, err := envInt(getenv, envTrialDays, DefaultTrialDays)
	if err != nil {
		return Config{}, err
	}
	keep, err := envInt(getenv, envSnapshotKeep, DefaultSnapshotKeep)
	if err != nil {
		return Config{}, err
	}
	freeDevices := fs.Int("free-devices", free, "devices per account before an entitlement is needed; 0 = no limit (env "+envFreeDevices+")")
	trialDays := fs.Int("trial-days", trial, "days an account may use one device over the free count, once (env "+envTrialDays+")")
	if err := fs.Parse(args); err != nil {
		return Config{}, fmt.Errorf("parse flags: %w", err)
	}

	if *listen == "" {
		return Config{}, fmt.Errorf("listen address must not be empty")
	}
	if *dbPath == "" {
		return Config{}, fmt.Errorf("database path must not be empty")
	}
	if *freeDevices < 0 || *trialDays < 0 {
		return Config{}, fmt.Errorf("free device count and trial days must not be negative")
	}
	if keep < 1 {
		return Config{}, fmt.Errorf("%s must be at least 1", envSnapshotKeep)
	}
	return Config{
		ListenAddr:   *listen,
		DBPath:       *dbPath,
		FreeDevices:  *freeDevices,
		TrialDays:    *trialDays,
		Purchases:    loadPurchases(getenv),
		SnapshotDir:  getenv(envSnapshotDir),
		SnapshotKeep: keep,
	}, nil
}

// envInt reads an integer setting, falling back to def when it is unset.
func envInt(getenv func(string) string, key string, def int) (int, error) {
	v := getenv(key)
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, fmt.Errorf("%s must be a whole number", key)
	}
	return n, nil
}
