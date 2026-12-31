package sqlstore

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/easyssf/easyssf-go/receiver"
)

const (
	kindSession = "SESSION"
	kindSubject = "SUBJECT"

	// added to the kind of a row whose issuer, id or both are kept as their SHA-256
	issuerHashed = "/ISS"
	idHashed     = "/ID"
	bothHashed   = "/ISS+ID"
)

// TokenRevocationStore is a receiver.TokenRevocationStore that keeps revocations in a database
// table (JdbcSsfTokenRevocationStore in Java), so that all instances of a resource server reject
// the access tokens of a revoked session or subject, whichever instance received the event.
// Sessions and subjects are keyed by the issuer of their tokens. An issuer or an id a column
// cannot keep, one longer than 255 characters for instance, is kept as its SHA-256, so that it
// is revoked like any other; the column KIND says which of the two a row holds that way.
//
// Checking an access token takes one query on the primary key of the table. Revocations are
// removed after the time to live: the store deletes them when it is written to, and
// PurgeExpired does so on demand.
type TokenRevocationStore struct {
	// Clock is the clock of the store; the system clock if nil.
	Clock receiver.Clock

	ops    *Operations
	prefix string
	table  string
	sql    StoreStatements
	ttl    time.Duration
}

// NewTokenRevocationStore is a store on the table with the given prefix that remembers a
// revocation for ttl, at least the maximum access token lifetime; 24 hours if zero.
func NewTokenRevocationStore(ops *Operations, prefix string, ttl time.Duration) *TokenRevocationStore {
	return NewTokenRevocationStoreWithStatements(ops, NewStoreStatements(prefix), ttl)
}

// NewTokenRevocationStoreWithStatements is a store that runs the given statements, for an
// installation with statements of its own, see StoreStatements.
func NewTokenRevocationStoreWithStatements(ops *Operations, statements StoreStatements, ttl time.Duration) *TokenRevocationStore {
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	return &TokenRevocationStore{ops: ops, prefix: statements.TablePrefix, table: RevocationTable(statements.TablePrefix), sql: statements, ttl: ttl}
}

// Table is the name of the table.
func (s *TokenRevocationStore) Table() string { return s.table }

// Name implements ExpiringStore.
func (s *TokenRevocationStore) Name() string { return "TokenRevocationStore" }

func (s *TokenRevocationStore) now() time.Time {
	if s.Clock == nil {
		return time.Now()
	}
	return s.Clock()
}

// PrepareTable makes sure the table exists and tells an identifier from one that differs in
// case or accents, see PrepareTable of the package.
func (s *TokenRevocationStore) PrepareTable(ctx context.Context, create bool, hint string) error {
	return PrepareTable(ctx, s.ops, s.table, CreateRevocationTable(s.prefix), nil, create, hint)
}

// kept is what the table keeps for an issuer or an id: the text itself, or its SHA-256 where a
// column cannot keep the text, as it is longer than 255 characters, holds U+0000, which
// PostgreSQL takes in no text column, or is not Unicode, bytes that are not UTF-8. A
// revocation that could not be written would not take effect, and its SET would be delivered
// again for good. Neither the id of a session nor a subject has a length limit (OpenID Connect
// Core 1.0, section 2, limits a sub to 255 ASCII characters, other identifiers of a subject
// are not limited).
//
// The Java library measures and hashes the text as UTF-16, and so does this: the applications
// of both find each other's rows.
type kept struct {
	// text is the text, or the SHA-256 in hexadecimal digits.
	text string
	// hashed says whether it is the SHA-256.
	hashed bool
}

func keep(value string) kept {
	if utf8.ValidString(value) && !strings.ContainsRune(value, 0) && utf16Length(value) <= MaxIdentifierLength {
		return kept{text: value}
	}
	// the UTF-16 code units, two bytes each, the high one first
	units := utf16Units(value)
	characters := make([]byte, 0, 2*len(units))
	for _, unit := range units {
		characters = binary.BigEndian.AppendUint16(characters, unit)
	}
	sum := sha256.Sum256(characters)
	return kept{text: hex.EncodeToString(sum[:]), hashed: true}
}

// kindOf is the kind of a row, which also says what the row keeps as a SHA-256, see kept:
// SESSION, SESSION/ID, SESSION/ISS or SESSION/ISS+ID. A row with text as it is and one with a
// SHA-256 are of different kinds that way, so that no text is taken for the SHA-256 of another
// one, whatever it looks like, and the rows of earlier releases, which kept all text as it is,
// are found as before.
func kindOf(kind string, issuer, id kept) string {
	switch {
	case issuer.hashed && id.hashed:
		return kind + bothHashed
	case issuer.hashed:
		return kind + issuerHashed
	case id.hashed:
		return kind + idHashed
	}
	return kind
}

func (s *TokenRevocationStore) revoke(ctx context.Context, kind, issuer, id string, revokedAt time.Time) error {
	if strings.TrimSpace(issuer) == "" || strings.TrimSpace(id) == "" {
		return errors.New("issuer and id must not be empty")
	}
	keptIssuer, keptID := keep(issuer), keep(id)
	kind, issuer, id = kindOf(kind, keptIssuer, keptID), keptIssuer.text, keptID.text
	now := s.now()
	if _, err := s.PurgeExpired(ctx); err != nil {
		return err
	}
	expiresAt := millis(now.Add(s.ttl))
	// Another instance may revoke the same session or subject at this moment, or remove an
	// expired row: a row that turns up between two of the statements, or goes away, is seen by
	// the next round, as each statement says what the row has to be like for it to count
	revoked := millis(revokedAt)
	for range maxRevocationAttempts {
		recorded, err := s.update(ctx, kind, issuer, id, revoked, expiresAt)
		if err == nil && !recorded {
			recorded, err = s.isRecorded(ctx, kind, issuer, id, revoked, expiresAt)
		}
		if err != nil || recorded {
			return err
		}
		_, err = s.ops.Update(ctx, s.sql.RevocationInsert, kind, issuer, id, revoked, expiresAt)
		if err == nil {
			return nil
		}
		if !IsDuplicateKey(err) {
			return err
		}
		// revoked by another instance in between: the next round sees its row
	}
	// not recorded: the handler fails and the SET is delivered again
	return &Error{Message: "the revocation could not be recorded, as other instances kept changing it; it is tried again when the SET is delivered again"}
}

// maxRevocationAttempts is how often a revocation is tried when other instances change the
// same row.
const maxRevocationAttempts = 10

// update records the revocation in a row that is there. It reports whether a row was changed.
// False does not say that there is no row: one that has the revocation already, or a more
// recent one that is kept for as long, is not changed, see isRecorded.
func (s *TokenRevocationStore) update(ctx context.Context, kind, issuer, id string, revokedAt, expiresAt int64) (bool, error) {
	// an older revocation, or one of the same time, moves to this one, and is kept for as long
	// as the longer of the two
	updated, err := s.ops.Update(ctx, s.sql.RevocationUpdate, revokedAt, expiresAt, expiresAt, kind, issuer, id, revokedAt)
	if err != nil || updated > 0 {
		return updated > 0, err
	}
	// an event delivered late does not shorten a more recent revocation, which is only kept
	// for longer, never for less long. The statement asks for a more recent one: a row another
	// instance wrote since the statement above may be an older one, and this revocation would
	// be lost if that row counted as recorded
	updated, err = s.ops.Update(ctx, s.sql.RevocationExtend, expiresAt, kind, issuer, id, revokedAt, expiresAt)
	return updated > 0, err
}

// isRecorded reports whether the row there is has what was to be recorded: a revocation of
// this time or a more recent one, kept for as long at least. That is the row neither update
// changes, and also a row an update did set to what it has, with a driver that counts the rows
// whose values changed and not the ones that matched, which go-sql-driver/mysql does.
func (s *TokenRevocationStore) isRecorded(ctx context.Context, kind, issuer, id string, revokedAt, expiresAt int64) (bool, error) {
	rows, err := s.ops.Query(ctx, s.sql.RevocationSelectRow, 1, kind, issuer, id)
	if err != nil || len(rows) == 0 {
		return false, err
	}
	recorded, _ := rows[0].Int64(0)
	kept, ok := rows[0].Int64(1)
	return ok && recorded >= revokedAt && kept >= expiresAt, nil
}

// RevokeSession implements receiver.TokenRevocationStore.
func (s *TokenRevocationStore) RevokeSession(ctx context.Context, issuer, sessionID string) error {
	return s.revoke(ctx, kindSession, issuer, sessionID, s.now())
}

// RevokeSubject implements receiver.TokenRevocationStore.
func (s *TokenRevocationStore) RevokeSubject(ctx context.Context, issuer, subject string, revokedAt time.Time) error {
	return s.revoke(ctx, kindSubject, issuer, subject, revokedAt)
}

// IsSessionRevoked implements receiver.TokenRevocationStore.
func (s *TokenRevocationStore) IsSessionRevoked(ctx context.Context, issuer, sessionID string) (bool, error) {
	keptIssuer, keptID := keep(issuer), keep(sessionID)
	rows, err := s.ops.Query(ctx, s.sql.RevocationSelectSession, 1, kindOf(kindSession, keptIssuer, keptID), keptIssuer.text, keptID.text, millis(s.now()))
	return len(rows) > 0, err
}

// SubjectRevokedAt implements receiver.TokenRevocationStore.
func (s *TokenRevocationStore) SubjectRevokedAt(ctx context.Context, issuer, subject string) (time.Time, error) {
	keptIssuer, keptID := keep(issuer), keep(subject)
	rows, err := s.ops.Query(ctx, s.sql.RevocationSelectRevokedAt, 1, kindOf(kindSubject, keptIssuer, keptID), keptIssuer.text, keptID.text, millis(s.now()))
	if err != nil || len(rows) == 0 {
		return time.Time{}, err
	}
	revokedAt, ok := rows[0].Int64(0)
	if !ok {
		return time.Time{}, nil
	}
	return fromMillis(revokedAt), nil
}

// PurgeExpired implements ExpiringStore.
func (s *TokenRevocationStore) PurgeExpired(ctx context.Context) (int64, error) {
	return s.ops.Update(ctx, s.sql.RevocationDeleteExpired, millis(s.now()))
}
