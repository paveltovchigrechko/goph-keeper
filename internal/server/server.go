package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/paveltovchigrechko/goph-keeper/internal/server/auth"
	"github.com/paveltovchigrechko/goph-keeper/internal/server/secrets"
)

// Server wraps an http.Server configured for GophKeeper with optional TLS.
type Server struct {
	httpServer  *http.Server
	tlsCertFile string
	tlsKeyFile  string
}

// NewRouter constructs the root HTTP handler mounting other routes.
// Secrets routes are are wrapped with protect and are only mounted
// when both secretsHandler and pretect are not nil.
func NewRouter(authHandler *auth.Handler, secretsHandler *secrets.Handler, protect func(http.Handler) http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /heartz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})

	if authHandler != nil {
		authHandler.RegisterRoutes(mux)
	}

	if secretsHandler != nil {
		secretsHandler.RegisterRoutes(mux, protect)
	}

	return mux
}

// New creates a configured Server instance.
func New(cfg Config, handler http.Handler) *Server {
	return &Server{
		httpServer: &http.Server{
			Addr:              cfg.Addr,
			Handler:           handler,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      30 * time.Second,
			IdleTimeout:       60 * time.Second,
		},
		tlsCertFile: cfg.TLSCertFile,
		tlsKeyFile:  cfg.TLSKeyFile,
	}
}

// ListenAndServe starts serving requests on the configured address and shuts down
// when ctx is canceled.
func (s *Server) ListenAndServe(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.httpServer.Addr)

	if err != nil {
		return fmt.Errorf("listen %s: %w", s.httpServer.Addr, err)
	}

	return s.Serve(ctx, ln)
}

// Serve accepts incoming connections on ln and shuts down when ctx is canceled.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	errCh := make(chan error, 1)
	go func() {
		var err error

		if s.tlsCertFile != "" && s.tlsKeyFile != "" {
			err = s.httpServer.ServeTLS(ln, s.tlsCertFile, s.tlsKeyFile)
		} else {
			err = s.httpServer.Serve(ln)
		}

		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}

		errCh <- nil
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		if err := s.httpServer.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("shutdown server: %w", err)
		}

		return <-errCh
	}
}
