// Package imap implements an IMAP4rev1 (RFC 3501) server from scratch covering
// the command set real clients (Thunderbird, Apple Mail, K-9) need: LOGIN,
// LIST, SELECT, FETCH (incl. UID/ENVELOPE/BODY[]), STORE, SEARCH, APPEND,
// EXPUNGE, CLOSE and a basic IDLE, with STARTTLS and implicit-TLS listeners.
package imap

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net"

	"github.com/vugarfamiloglu/corvus/internal/config"
	"github.com/vugarfamiloglu/corvus/internal/store"
)

// Server hosts the IMAP listeners.
type Server struct {
	cfg *config.Config
	st  *store.Store
	log *slog.Logger
	tls *tls.Config
}

// New constructs an IMAP server.
func New(cfg *config.Config, st *store.Store, log *slog.Logger, tlsConf *tls.Config) *Server {
	return &Server{cfg: cfg, st: st, log: log, tls: tlsConf}
}

// ListenAndServe starts the STARTTLS and implicit-TLS listeners.
func (s *Server) ListenAndServe(ctx context.Context) error {
	go s.listen(ctx, s.cfg.IMAPAddr, false)
	go s.listen(ctx, s.cfg.IMAPTLSAddr, true)
	<-ctx.Done()
	return ctx.Err()
}

func (s *Server) listen(ctx context.Context, addr string, implicitTLS bool) {
	var ln net.Listener
	var err error
	if implicitTLS {
		ln, err = tls.Listen("tcp", addr, s.tls)
	} else {
		ln, err = net.Listen("tcp", addr)
	}
	if err != nil {
		s.log.Error("imap listen failed", "addr", addr, "err", err)
		return
	}
	defer ln.Close()
	s.log.Info("imap listening", "addr", addr, "implicit_tls", implicitTLS)
	go func() { <-ctx.Done(); ln.Close() }()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
				continue
			}
		}
		go (&session{srv: s, conn: conn, tlsActive: implicitTLS}).run()
	}
}
