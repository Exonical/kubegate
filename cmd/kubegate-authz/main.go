package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"

	"github.com/Exonical/kubegate/internal/config"
	"github.com/Exonical/kubegate/internal/decision"
	"github.com/Exonical/kubegate/internal/keto"
	"github.com/Exonical/kubegate/internal/server"
	"github.com/Exonical/kubegate/internal/webhook"
)

func main() {
	configPath := flag.String("config", "/etc/kubegate/config.json", "path to config file")
	flag.Parse()

	cfg, err := config.LoadFromFile(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to load config: %v\n", err)
		os.Exit(1)
	}

	logger := setupLogger(cfg.Logging)

	logger.Info("starting kubegate-authz",
		"listenAddr", cfg.Server.ListenAddr,
		"ketoURL", cfg.Keto.ReadURL,
		"cacheEnabled", cfg.Cache.Enabled,
		"tlsEnabled", cfg.TLS.Enabled,
	)

	ketoClient := keto.NewClient(cfg.Keto.ReadURL, cfg.Keto.Timeout)

	var cache *decision.DecisionCache
	if cfg.Cache.Enabled {
		cache = decision.NewDecisionCache(cfg.Cache.AllowTTL, cfg.Cache.DenyTTL, cfg.Cache.MaxEntries)
		logger.Info("decision cache enabled",
			"allowTTL", cfg.Cache.AllowTTL.String(),
			"denyTTL", cfg.Cache.DenyTTL.String(),
			"maxEntries", cfg.Cache.MaxEntries,
		)
	}

	engine := decision.NewEngine(ketoClient, cfg.Tenancy, cache, logger)
	handler := webhook.NewHandler(engine, logger)
	srv := server.New(cfg, handler, logger)

	if err := srv.Run(context.Background()); err != nil {
		logger.Error("server exited with error", "error", err)
		os.Exit(1)
	}
}

func setupLogger(cfg config.LoggingConfig) *slog.Logger {
	var level slog.Level
	switch cfg.Level {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	default:
		level = slog.LevelInfo
	}

	opts := &slog.HandlerOptions{Level: level}

	var handler slog.Handler
	if cfg.Format == "text" {
		handler = slog.NewTextHandler(os.Stdout, opts)
	} else {
		handler = slog.NewJSONHandler(os.Stdout, opts)
	}

	return slog.New(handler)
}
