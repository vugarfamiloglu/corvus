package store

import (
	"database/sql"
	"errors"
	"time"
)

// Greylist implements the greylisting decision for an (IP, from, to) triplet.
// The first time a triplet is seen it is deferred; once delay has elapsed a
// retry is accepted and remembered, so well-behaved senders pass while many
// spam bots (which do not retry) are filtered.
func (s *Store) Greylist(triplet string, delay time.Duration) (allow bool) {
	var firstSeen string
	var passedAt sql.NullString
	err := s.db.QueryRow(`SELECT first_seen,passed_at FROM greylist WHERE triplet=?`, triplet).
		Scan(&firstSeen, &passedAt)
	now := s.now()
	if errors.Is(err, sql.ErrNoRows) {
		_, _ = s.db.Exec(`INSERT INTO greylist(triplet,first_seen) VALUES(?,?)`, triplet, ts(now))
		return false
	}
	if err != nil {
		return true // fail open on storage errors
	}
	if passedAt.Valid {
		return true
	}
	if now.Sub(parseTS(firstSeen)) >= delay {
		_, _ = s.db.Exec(`UPDATE greylist SET passed_at=? WHERE triplet=?`, ts(now), triplet)
		return true
	}
	return false
}
