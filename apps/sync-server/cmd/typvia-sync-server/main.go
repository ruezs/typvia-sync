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

// Command typvia-sync-server is the Typvia self-hosted sync server: a single
// binary storing ciphertext and metadata only. It holds no keys and never
// decrypts user content.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"typvia.com/sync-server/internal/config"
	"typvia.com/sync-server/internal/handler"
	"typvia.com/sync-server/internal/issuer"
	"typvia.com/sync-server/internal/service"
	"typvia.com/sync-server/internal/store"
)

func main() {
	if err := run(); err != nil {
		slog.Error("server exited", "error", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load(os.Args[1:], os.Getenv)
	if err != nil {
		return err
	}

	st, err := store.Open(cfg.DBPath)
	if err != nil {
		return err
	}
	defer func() {
		if err := st.Close(); err != nil {
			slog.Error("close store", "error", err)
		}
	}()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := st.Migrate(ctx); err != nil {
		return err
	}

	issuers, err := purchaseIssuers(cfg.Purchases)
	if err != nil {
		return err
	}
	svc := service.New(st,
		service.WithQuota(service.Quota{
			FreeDevices: cfg.FreeDevices,
			Trial:       time.Duration(cfg.TrialDays) * 24 * time.Hour,
		}),
		service.WithIssuers(issuers),
	)
	if cfg.FreeDevices > 0 && len(issuers) > 0 {
		go recheckPurchases(ctx, svc)
	}
	go pruneRecords(ctx, svc)
	if cfg.SnapshotDir != "" {
		go takeSnapshots(ctx, svc, cfg.SnapshotDir, cfg.SnapshotKeep)
	}

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           handler.New(svc),
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		slog.Info("listening", "addr", cfg.ListenAddr, "db", cfg.DBPath, "version", service.ServerVersion)
		if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		slog.Info("shutting down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			return err
		}
		return <-errCh
	}
}

// purchaseIssuers builds a confirmer for each paid source that is
// configured; a source left out simply cannot be bought on this server.
func purchaseIssuers(p config.Purchases) (map[string]service.Issuer, error) {
	out := map[string]service.Issuer{}
	if p.PolarOrganization != "" {
		base := p.PolarURL
		if base == "" {
			base = issuer.PolarURL
		}
		out[service.SourceCode] = issuer.NewPolar(base, p.PolarOrganization, p.PolarBenefit)
	}
	if p.AppStoreBundle != "" {
		store, err := issuer.NewAppStore(p.AppStoreBundle, p.AppStoreProducts, p.StoreSandbox)
		if err != nil {
			return nil, err
		}
		if p.AppStoreKeyFile != "" {
			base := issuer.AppStoreURL
			if p.StoreSandbox {
				base = issuer.AppStoreSandboxURL
			}
			api, err := issuer.LoadAppStoreAPI(base, p.AppStoreIssuer, p.AppStoreKeyID, p.AppStoreKeyFile)
			if err != nil {
				return nil, err
			}
			store.API = api
		}
		out[service.SourceAppStore] = store
	}
	if p.PlayPackage != "" {
		play, err := issuer.LoadPlay(issuer.PlayURL, p.PlayPackage, p.PlayProducts, p.StoreSandbox, p.PlayKeyFile)
		if err != nil {
			return nil, err
		}
		out[service.SourcePlay] = play
	}
	return out, nil
}

// recheckPurchases asks issuers again about purchases on an hourly beat;
// each one comes due once a day.
func recheckPurchases(ctx context.Context, svc *service.Service) {
	tick := time.NewTicker(time.Hour)
	defer tick.Stop()
	for {
		if _, err := svc.RecheckPurchases(ctx); err != nil {
			slog.Error("recheck purchases", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// pruneRecords drops replaced record versions on an hourly beat.
func pruneRecords(ctx context.Context, svc *service.Service) {
	tick := time.NewTicker(time.Hour)
	defer tick.Stop()
	for {
		if n, err := svc.PruneSuperseded(ctx); err != nil {
			slog.Error("prune records", "error", err)
		} else if n > 0 {
			slog.Info("pruned replaced records", "count", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// takeSnapshots copies the database once a day. It looks every hour, so a
// server started late in the day, or down at midnight, still takes that
// day's copy.
func takeSnapshots(ctx context.Context, svc *service.Service, dir string, keep int) {
	tick := time.NewTicker(time.Hour)
	defer tick.Stop()
	for {
		if path, err := svc.Snapshot(ctx, dir, keep); err != nil {
			slog.Error("snapshot", "error", err)
		} else if path != "" {
			slog.Info("wrote snapshot", "file", path)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
