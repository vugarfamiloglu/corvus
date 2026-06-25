// Package smtp implements an RFC 5321 SMTP server from scratch: an inbound MTA
// (port 25) that accepts mail only for local domains (no open relay) and an
// authenticated submission service (587 STARTTLS / 465 implicit TLS) that signs
// outbound mail with DKIM and queues it for delivery.
package smtp

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net"

	"github.com/vugarfamiloglu/corvus/internal/config"
	"github.com/vugarfamiloglu/corvus/internal/store"
)

type mode int

const (
	modeInbound mode = iota
	modeSubmission
)

// Server hosts the SMTP inbound and submission listeners.
type Server struct {
	cfg *config.Config
	st  *store.Store
	log *slog.Logger
	tls *tls.Config
}

// New constructs an SMTP server.
func New(cfg *config.Config, st *store.Store, log *slog.Logger, tlsConf *tls.Config) *Server {
	return &Server{cfg: cfg, st: st, log: log, tls: tlsConf}
}

// ListenAndServe starts the inbound and submission listeners. It blocks until
// the context is cancelled.
func (s *Server) ListenAndServe(ctx context.Context) error {
	go s.listen(ctx, s.cfg.SMTPAddr, modeInbound, false)
	go s.listen(ctx, s.cfg.SubmissionAddr, modeSubmission, false)
	go s.listen(ctx, s.cfg.SubmissionTLSAddr, modeSubmission, true)
	<-ctx.Done()
	return ctx.Err()
}

func (s *Server) listen(ctx context.Context, addr string, m mode, implicitTLS bool) {
	var ln net.Listener
	var err error
	if implicitTLS {
		ln, err = tls.Listen("tcp", addr, s.tls)
	} else {
		ln, err = net.Listen("tcp", addr)
	}
	if err != nil {
		s.log.Error("smtp listen failed", "addr", addr, "err", err)
		return
	}
	defer ln.Close()
	role := "inbound"
	if m == modeSubmission {
		role = "submission"
	}
	s.log.Info("smtp listening", "addr", addr, "role", role, "implicit_tls", implicitTLS)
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
		go s.handle(conn, m, implicitTLS)
	}
}

func (s *Server) handle(conn net.Conn, m mode, implicitTLS bool) {
	sess := &session{
		srv:        s,
		conn:       conn,
		mode:       m,
		tlsActive:  implicitTLS,
		remoteIP:   remoteIP(conn),
		remoteHost: remoteIP(conn),
	}
	sess.run()
}

func remoteIP(conn net.Conn) string {
	if h, _, err := net.SplitHostPort(conn.RemoteAddr().String()); err == nil {
		return h
	}
	return conn.RemoteAddr().String()
}
