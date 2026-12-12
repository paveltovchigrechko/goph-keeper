// Package main is the entry point for the GophKeeper server binary.
package main

import (
	"context"
	"log"
	"os/signal"
	"syscall"

	"github.com/paveltovchigrechko/goph-keeper/internal/server"
	"github.com/paveltovchigrechko/goph-keeper/internal/server/auth"
	"github.com/paveltovchigrechko/goph-keeper/internal/storage/postgres"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	cfg, err := server.LoadConfigFromEnv()
	if err != nil {
		log.Fatalf("load config: %v", err)
	}

	pool, err := postgres.NewPool(ctx, cfg.DatabaseDSN)
	if err != nil {
		log.Fatalf("connect postgres: %v", err)
	}
	defer pool.Close()

	if err := postgres.Migrate(ctx, pool); err != nil {
		log.Fatalf("apply migrations: %v", err)
	}

	tokens, err := auth.NewTokenManager([]byte(cfg.JWTSecret), cfg.TokenTTL)
	if err != nil {
		log.Fatalf("init token manager: %v", err)
	}

	userRepo := postgres.NewUserRepo(pool)
	authService := auth.NewService(userRepo, tokens)
	authHandler := auth.NewHandler(authService)

	router := server.NewRouter(authHandler)
	srv := server.New(cfg, router)

	log.Printf("gophkeeper-server listening on %s", cfg.Addr)
	if err := srv.ListenAndServe(ctx); err != nil {
		log.Fatalf("server error: %v", err)
	}
}
