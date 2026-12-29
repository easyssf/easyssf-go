package sqlstore

import (
	"context"
	"sync"
	"time"

	"github.com/easyssf/easyssf-go/receiver"
)

// MaxDescriptionLength is the length the ERROR_DESCRIPTION column holds, in UTF-16 code units
// as the Java library counts them; longer descriptions are cut.
const MaxDescriptionLength = 1024

// DefaultDeleteBatchSize is how many entries one DELETE removes by default; databases limit the
// number of parameters of a statement.
const DefaultDeleteBatchSize = 100

// PollAckStore is a receiver.PollAckStore that keeps the acknowledgements a poller owes its
// transmitter in a database table (JdbcSsfPollAckStore in Java), so that they survive a
// restart: a SET handled right before the application stopped is acknowledged with the first
// poll after it started again, instead of being delivered once more.
//
// Entries a transmitter never accepts are forgotten after the Retention (DefaultRetention by
// default): the store deletes them when it is written to, at most once a minute, and
// PurgeExpired does so on demand.
//
// The description of an error is text for a person, which may quote what the transmitter sent:
// it is kept without U+0000, which PostgreSQL takes in no text column, and without bytes that
// are not UTF-8, each replaced by U+FFFD, and cut to MaxDescriptionLength without half a
// character. The jti is kept as it is: a jti no column keeps is not for this store, the poller
// reports it from memory.
type PollAckStore struct {
	// Retention is how long an entry the transmitter does not accept is kept; DefaultRetention
	// if zero.
	Retention time.Duration
	// DeleteBatchSize is how many entries one DELETE statement removes (JTI IN (...));
	// DefaultDeleteBatchSize if zero.
	DeleteBatchSize int
	// Clock is the clock of the store; the system clock if nil.
	Clock receiver.Clock

	ops           *Operations
	prefix        string
	table         string
	insert        string
	selectPending string
	deleteAcks    func(jtis int) string
	count         string
	deleteExpired string
	mu            sync.Mutex
	nextCleanup   time.Time
}

// NewPollAckStore is a store on the table with the given prefix.
func NewPollAckStore(ops *Operations, prefix string) *PollAckStore {
	return NewPollAckStoreWithStatements(ops, NewStoreStatements(prefix))
}

// NewPollAckStoreWithStatements is a store that runs the given statements, for an installation
// with statements of its own, see StoreStatements.
func NewPollAckStoreWithStatements(ops *Operations, statements StoreStatements) *PollAckStore {
	return &PollAckStore{
		ops: ops, prefix: statements.TablePrefix, table: PollAckTable(statements.TablePrefix),
		insert: statements.PollAckInsert, selectPending: statements.PollAckSelect, deleteAcks: statements.PollAckDelete,
		count: statements.PollAckCount, deleteExpired: statements.PollAckDeleteExpired,
	}
}

// Table is the name of the table.
func (s *PollAckStore) Table() string { return s.table }

// Name implements ExpiringStore.
func (s *PollAckStore) Name() string { return "PollAckStore" }

func (s *PollAckStore) now() time.Time {
	if s.Clock == nil {
		return time.Now()
	}
	return s.Clock()
}

// PrepareTable makes sure the table exists, compares identifiers exactly and keeps Unicode in
// the description of an error, see PrepareTable of the package.
func (s *PollAckStore) PrepareTable(ctx context.Context, create bool, hint string) error {
	return PrepareTable(ctx, s.ops, s.table, CreatePollAckTable(s.prefix), nil, create, hint)
}

// RequireStorableIssuer implements receiver.StorableIssuerChecker: an issuer, or a poll endpoint
// a poller is known by, of more than MaxIdentifierLength characters is refused, see
// RequireStorableIssuer.
func (s *PollAckStore) RequireStorableIssuer(issuer string) error {
	return RequireStorableIssuer(s.ops, issuer, s.table)
}

// Record implements receiver.PollAckStore.
func (s *PollAckStore) Record(ctx context.Context, issuer string, ack receiver.PendingAck) error {
	if err := s.RequireStorableIssuer(issuer); err != nil {
		return err
	}
	now := s.now()
	s.mu.Lock()
	due := s.nextCleanup.IsZero() || now.After(s.nextCleanup)
	s.mu.Unlock()
	if due {
		if _, err := s.PurgeExpired(ctx); err != nil {
			return err
		}
	}
	var code, description any
	if ack.IsError() {
		code = string(ack.Error)
		if ack.Description != "" {
			// replaced first: a byte that is not UTF-8 counts as the one character it becomes
			description = cut(storable(ack.Description), MaxDescriptionLength)
		}
	}
	_, err := s.ops.Update(ctx, s.insert, issuer, ack.JTI, code, description, millis(now))
	if err != nil && !IsDuplicateKey(err) {
		return err
	}
	// a duplicate was recorded already, for example a SET delivered twice before it was
	// acknowledged
	return nil
}

// Pending implements receiver.PollAckStore.
func (s *PollAckStore) Pending(ctx context.Context, issuer string, limit int) ([]receiver.PendingAck, error) {
	if err := s.RequireStorableIssuer(issuer); err != nil {
		return nil, err
	}
	rows, err := s.ops.Query(ctx, s.selectPending, limit, issuer)
	if err != nil {
		return nil, err
	}
	pending := make([]receiver.PendingAck, 0, len(rows))
	for _, row := range rows {
		pending = append(pending, receiver.PendingAck{JTI: row.String(0), Error: receiver.ErrorCode(row.String(1)), Description: row.String(2)})
	}
	return pending, nil
}

// Remove implements receiver.PollAckStore.
func (s *PollAckStore) Remove(ctx context.Context, issuer string, jtis []string) error {
	if err := s.RequireStorableIssuer(issuer); err != nil {
		return err
	}
	batch := s.DeleteBatchSize
	if batch <= 0 {
		batch = DefaultDeleteBatchSize
	}
	for start := 0; start < len(jtis); start += batch {
		chunk := jtis[start:min(start+batch, len(jtis))]
		args := make([]any, 0, len(chunk)+1)
		args = append(args, issuer)
		for _, jti := range chunk {
			args = append(args, jti)
		}
		if _, err := s.ops.Update(ctx, s.deleteAcks(len(chunk)), args...); err != nil {
			return err
		}
	}
	return nil
}

// Size implements receiver.PollAckStore.
func (s *PollAckStore) Size(ctx context.Context, issuer string) (int, error) {
	if err := s.RequireStorableIssuer(issuer); err != nil {
		return 0, err
	}
	rows, err := s.ops.Query(ctx, s.count, 1, issuer)
	if err != nil || len(rows) == 0 {
		return 0, err
	}
	n, _ := rows[0].Int64(0)
	return int(max(n, 0)), nil
}

// PurgeExpired implements ExpiringStore.
func (s *PollAckStore) PurgeExpired(ctx context.Context) (int64, error) {
	now := s.now()
	s.mu.Lock()
	s.nextCleanup = now.Add(cleanupInterval)
	s.mu.Unlock()
	retention := s.Retention
	if retention <= 0 {
		retention = DefaultRetention
	}
	return s.ops.Update(ctx, s.deleteExpired, millis(now)-retention.Milliseconds())
}
