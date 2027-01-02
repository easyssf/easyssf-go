package sqlstore

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/easyssf/easyssf-go/sqlcore"
	"github.com/easyssf/easyssf-go/transmitter"
)

const (
	// the most UTF-16 code units of an error that are kept with an entry
	maxErrorLength = 500
	// how often a statement is run again that the database ended to break a deadlock
	deadlockAttempts = 5
)

var sequence atomic.Uint64

// OutboxStore is a transmitter.OutboxStore in a database table (JdbcSsfOutboxStore in Java),
// which makes the outbox one that several nodes drain and that outlives each of them.
//
// Enqueue may take part in a transaction of the caller, so that an event is queued if and only
// if what caused it is stored: with a context of InTransaction every statement runs in that
// transaction, which is how an event is published in one (Transmitter.Publish with that
// context). Without one a method is a unit of work of its own, on the database the store was
// made with, and sees what was committed: so does the drainer, whose context is its own.
// Where Java has the transaction of the thread, Go has the one of the context.
//
// A store over an *sql.Tx itself (sqlcore.NewOperations(tx, dialect)) queues in that
// transaction as well, for an application that fills the outbox by hand. It is not the store
// of a transmitter: it claims nothing, as a drainer would push through it what is not
// committed and may be rolled back.
type OutboxStore struct {
	ops   *sqlcore.Operations
	sql   statements
	clock transmitter.Clock
}

// NewOutboxStore keeps the outbox in the table with the prefix; clock tells the time, the
// system clock if nil.
func NewOutboxStore(ops *sqlcore.Operations, prefix string, clock transmitter.Clock) *OutboxStore {
	if clock == nil {
		clock = time.Now
	}
	return &OutboxStore{ops: ops, sql: newStatements(ops, prefix), clock: clock}
}

// InTransaction is a context with which an event is published in a transaction of the
// application (Transmitter.Publish with it): every statement of the stores of this package
// runs in tx, what the publication reads of streams and subjects as well as the entry of the
// outbox it writes, which is there if and only if tx is committed (sqlcore.InTransaction).
// Nothing is pushed before, and nothing of a transaction that is rolled back.
//
// committed is called right after tx.Commit returned no error, and not at all otherwise. It
// does what waited for the commit (transmitter.InTransaction): the drainer is woken for the
// SET, and its stream is looked at once more, as a stream that was enabled while the
// transaction was open did not see the SET that is held for it. database/sql tells nobody of
// a commit, which is what SsfAfterCommitExecutor is told of with Spring.
func InTransaction(ctx context.Context, tx *sql.Tx) (inTransaction context.Context, committed func()) {
	return transmitter.InTransaction(sqlcore.InTransaction(ctx, tx))
}

func (s *OutboxStore) now() int64 { return s.clock().UnixMilli() }

func ownerKey(owner transmitter.OutboxOwner) string { return sqlcore.Key(owner.Issuer, owner.Name) }

func dedupKey(owner transmitter.OutboxOwner, correlationID string) string {
	return sqlcore.Key(owner.Issuer, owner.Name, correlationID)
}

// newEntryID is an identifier that sorts by the time it was made: the time, a number that
// counts up and a random part, 36 characters as the column holds.
func newEntryID(now int64) string {
	var random [8]byte
	if _, err := rand.Read(random[:]); err != nil {
		panic(err)
	}
	return fmt.Sprintf("%012x-%08x-%014x", now, sequence.Add(1)&0xffffffff, binary.BigEndian.Uint64(random[:])&0xffffffffffffff)
}

// truncate cuts what went wrong to what the column keeps, without half a character.
func truncate(failure string) any {
	if failure == "" {
		return nil
	}
	if sqlcore.UTF16Length(failure) <= maxErrorLength {
		return failure
	}
	return strings.TrimSuffix(sqlcore.Cut(failure, maxErrorLength), "�") + "..."
}

func nullable(text string) any {
	if text == "" {
		return nil
	}
	return text
}

func timeOf(row sqlcore.Row, index int) time.Time {
	if millis, ok := row.Int64(index); ok && !row.IsNull(index) {
		return time.UnixMilli(millis).UTC()
	}
	return time.Time{}
}

func entryOf(row sqlcore.Row) transmitter.OutboxEntry {
	attempts, _ := row.Int64(10)
	entry := transmitter.OutboxEntry{ID: row.String(0), Kind: row.String(1), Issuer: row.String(2), Owner: row.String(3), Container: row.String(4),
		CorrelationID: row.String(5), Type: row.String(6), Status: transmitter.OutboxStatus(row.String(7)), Payload: row.String(8),
		Metadata: row.String(9), Attempts: int(attempts), NextAttemptAt: timeOf(row, 11), LastError: row.String(12),
		DeadLetterCause: transmitter.DeadLetterCause(row.String(13)), CreatedAt: timeOf(row, 14), SettledAt: timeOf(row, 15), ClaimToken: row.String(16)}
	if entry.ClaimToken != "" {
		entry.ClaimedUntil = timeOf(row, 17)
	}
	return entry
}

func entriesOf(rows []sqlcore.Row) []transmitter.OutboxEntry {
	entries := make([]transmitter.OutboxEntry, 0, len(rows))
	for _, row := range rows {
		entries = append(entries, entryOf(row))
	}
	return entries
}

func isDeadlock(err error) bool {
	if state := sqlcore.SQLState(err); state != "" {
		return strings.HasPrefix(state, "40") || state == "61000"
	}
	// a driver that does not pass the state on; SQLite says that the database is locked
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "deadlock") || strings.Contains(message, "database is locked") || strings.Contains(message, "sqlite_busy")
}

// retrying runs a statement again that the database ended to break a deadlock.
func retrying[T any](ctx context.Context, statement func() (T, error)) (T, error) {
	for attempt := 1; ; attempt++ {
		result, err := statement()
		if err == nil || sqlcore.IsDuplicateKey(err) || attempt >= deadlockAttempts || !isDeadlock(err) {
			return result, err
		}
		select {
		case <-ctx.Done():
			return result, err
		case <-time.After(time.Duration(10*attempt+int(sequence.Add(1)%20)) * time.Millisecond):
		}
	}
}

func (s *OutboxStore) update(ctx context.Context, statement string, args ...any) (int64, error) {
	return retrying(ctx, func() (int64, error) { return s.ops.Update(ctx, statement, args...) })
}

func (s *OutboxStore) first(ctx context.Context, statement string, args ...any) (*transmitter.OutboxEntry, error) {
	rows, err := s.ops.Query(ctx, statement, 1, args...)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	entry := entryOf(rows[0])
	return &entry, nil
}

// Enqueue implements transmitter.OutboxStore.
func (s *OutboxStore) Enqueue(ctx context.Context, entry transmitter.OutboxEntry) (*transmitter.OutboxEntry, bool, error) {
	if entry.Status == "" {
		entry.Status = transmitter.OutboxPending
	}
	if !entry.Status.IsQueued() {
		return nil, false, errors.New("an entry is queued as PENDING or HELD")
	}
	if entry.Kind == "" || entry.Issuer == "" || entry.Owner == "" || entry.CorrelationID == "" || entry.Type == "" {
		return nil, false, errors.New("an entry needs a kind, an issuer, an owner, a correlation identifier and a type")
	}
	key := dedupKey(entry.OwnedBy(), entry.CorrelationID)
	existing, err := s.first(ctx, s.sql.outboxSelectByDedupKey(), key)
	if err != nil || existing != nil {
		return existing, false, err
	}
	now := s.now()
	id := newEntryID(now)
	nextAttemptAt := now
	if !entry.NextAttemptAt.IsZero() {
		nextAttemptAt = max(entry.NextAttemptAt.UnixMilli(), now)
	}
	// not retried: in a transaction of the caller a deadlock ends the transaction
	inserted, err := s.ops.Update(ctx, s.sql.outboxInsert(), id, entry.Kind, sqlcore.Key(entry.Issuer), entry.Issuer, ownerKey(entry.OwnedBy()),
		entry.Owner, nullable(entry.Container), key, entry.CorrelationID, entry.Type, string(entry.Status), entry.Payload, nullable(entry.Metadata),
		0, nextAttemptAt, nil, nil, now, nil, nil, nil)
	if err != nil && !sqlcore.IsDuplicateKey(err) {
		return nil, false, err
	}
	if err != nil || inserted != 1 {
		// another node was faster with the same entry: theirs is the one
		existing, err := s.first(ctx, s.sql.outboxSelectByDedupKey(), key)
		return existing, false, err
	}
	stored, err := s.FindByID(ctx, id)
	return stored, stored != nil, err
}

// Find implements transmitter.OutboxStore.
func (s *OutboxStore) Find(ctx context.Context, owner transmitter.OutboxOwner, correlationID string) (*transmitter.OutboxEntry, error) {
	return s.first(ctx, s.sql.outboxSelectByDedupKey(), dedupKey(owner, correlationID))
}

// FindByID implements transmitter.OutboxStore.
func (s *OutboxStore) FindByID(ctx context.Context, id string) (*transmitter.OutboxEntry, error) {
	return s.first(ctx, s.sql.outboxSelectByID(), id)
}

func (s *OutboxStore) busyOwners(ctx context.Context, claim transmitter.OutboxClaim, now int64) (map[string]bool, error) {
	rows, err := s.ops.Query(ctx, s.sql.outboxSelectBusyOwners(), -1, claim.Kind, claim.Token, now)
	if err != nil {
		return nil, err
	}
	busy := make(map[string]bool, len(rows))
	for _, row := range rows {
		busy[row.String(0)] = true
	}
	return busy, nil
}

// ClaimDue implements transmitter.OutboxStore.
func (s *OutboxStore) ClaimDue(ctx context.Context, claim transmitter.OutboxClaim) ([]transmitter.OutboxEntry, error) {
	if claim.Kind == "" || claim.Token == "" || claim.Lease <= 0 || claim.Limit <= 0 || claim.PerOwnerLimit < 0 {
		return nil, errors.New("a claim needs a kind, a token, a lease and a limit")
	}
	if s.ops.InTransaction(ctx) {
		// what is claimed is pushed: not what a transaction has not committed yet, which is
		// what a store over a transaction sees, and a drainer that ticks with the context of
		// one
		return nil, errors.New("the outbox is not drained in a transaction, which may be rolled back: give the transmitter a store " +
			"over the database, publish with the context of InTransaction, and tick a drainer with another context")
	}
	if claim.HeadsOnly {
		return s.claimHeads(ctx, claim)
	}
	now := s.now()
	// the owners another tick delivers to right now
	busy, err := s.busyOwners(ctx, claim, now)
	if err != nil {
		return nil, err
	}
	args := []any{claim.Kind, now, now}
	if claim.Issuer != "" {
		args = append(args, sqlcore.Key(claim.Issuer))
	}
	// more than the batch only where rows are passed over: for owners that are busy, and to
	// give every owner its share
	rows := claim.Limit
	if len(busy) > 0 || claim.PerOwnerLimit > 0 {
		rows = max(claim.Limit*20, 1000)
	}
	due, err := s.ops.Query(ctx, s.sql.outboxSelectDue(claim.Issuer != ""), rows, args...)
	if err != nil {
		return nil, err
	}
	// the owners in the order of their oldest entry
	var order []string
	owners := map[string][]transmitter.OutboxEntry{}
	for _, entry := range entriesOf(due) {
		owner := ownerKey(entry.OwnedBy())
		if busy[owner] {
			continue
		}
		if owners[owner] == nil {
			order = append(order, owner)
		}
		owners[owner] = append(owners[owner], entry)
	}
	var chosen []transmitter.OutboxEntry
	if claim.PerOwnerLimit == 0 {
		for _, owner := range order {
			chosen = append(chosen, owners[owner]...)
		}
		sort.SliceStable(chosen, func(i, j int) bool {
			if !chosen[i].CreatedAt.Equal(chosen[j].CreatedAt) {
				return chosen[i].CreatedAt.Before(chosen[j].CreatedAt)
			}
			return chosen[i].ID < chosen[j].ID
		})
		chosen = chosen[:min(len(chosen), claim.Limit)]
	} else {
		// go round the owners until the batch is full or nothing is left
		for took := true; took && len(chosen) < claim.Limit; {
			took = false
			for _, owner := range order {
				for taken := 0; taken < claim.PerOwnerLimit && len(owners[owner]) > 0 && len(chosen) < claim.Limit; taken++ {
					chosen = append(chosen, owners[owner][0])
					owners[owner] = owners[owner][1:]
					took = true
				}
			}
		}
	}
	until := now + claim.Lease.Milliseconds()
	claimed := make([]transmitter.OutboxEntry, 0, len(chosen))
	for _, entry := range chosen {
		// taken only if it still is as it was read: another node may have been faster
		taken, err := s.update(ctx, s.sql.outboxClaim(), claim.Token, until, entry.ID, claim.Kind, now)
		if err != nil {
			return claimed, err
		}
		if taken == 1 {
			entry.ClaimToken, entry.ClaimedUntil = claim.Token, time.UnixMilli(until).UTC()
			claimed = append(claimed, entry)
		}
	}
	return claimed, nil
}

func (s *OutboxStore) claimHeads(ctx context.Context, claim transmitter.OutboxClaim) ([]transmitter.OutboxEntry, error) {
	now := s.now()
	until := now + claim.Lease.Milliseconds()
	issuer := claim.Issuer != ""
	args := []any{claim.Kind, now, now}
	if issuer {
		args = append(args, sqlcore.Key(claim.Issuer))
	}
	for _, owner := range claim.ExcludedOwners {
		args = append(args, ownerKey(owner))
	}
	args = append(args, now, now)
	var claimed []transmitter.OutboxEntry
	if statement := s.sql.outboxClaimHeads(issuer, len(claim.ExcludedOwners), claim.Limit); statement != "" {
		taken, err := s.ops.Update(ctx, statement, append([]any{claim.Token, until}, args...)...)
		if err != nil && isDeadlock(err) {
			// two claims that wait for each other: the database ends one of them, which claims
			// with its next round
			return nil, nil
		}
		if err != nil || taken == 0 {
			return nil, err
		}
		// the entries of this claim, not what the tick may still hold of an earlier one: those
		// have another end of their lease, or are settled by now
		rows, err := s.ops.Query(ctx, s.sql.outboxSelectClaimedBy(), -1, claim.Kind, claim.Token, until)
		if err != nil {
			return nil, err
		}
		claimed = entriesOf(rows)
	} else {
		heads, err := s.ops.Query(ctx, s.sql.outboxSelectHeads(issuer, len(claim.ExcludedOwners)), claim.Limit, args...)
		if err != nil {
			return nil, err
		}
		for _, head := range heads {
			taken, err := s.update(ctx, s.sql.outboxClaim(), claim.Token, until, head.String(0), claim.Kind, now)
			if err != nil {
				return claimed, err
			}
			if taken == 1 {
				entry, err := s.FindByID(ctx, head.String(0))
				if err != nil {
					return claimed, err
				}
				if entry != nil {
					claimed = append(claimed, *entry)
				}
			}
		}
	}
	return s.withoutOwnersClaimedElsewhere(ctx, claim, claimed, now)
}

// withoutOwnersClaimedElsewhere gives back the entries of owners another node claimed an entry
// of at the same time: an owner is with one drainer at a time.
func (s *OutboxStore) withoutOwnersClaimedElsewhere(ctx context.Context, claim transmitter.OutboxClaim, claimed []transmitter.OutboxEntry,
	now int64) ([]transmitter.OutboxEntry, error) {
	if len(claimed) == 0 {
		return claimed, nil
	}
	ids := func(entries []transmitter.OutboxEntry) []string {
		all := make([]string, 0, len(entries))
		for _, entry := range entries {
			all = append(all, entry.ID)
		}
		return all
	}
	busy, err := retrying(ctx, func() (map[string]bool, error) { return s.busyOwners(ctx, claim, now) })
	if err != nil {
		// not known who else has claimed: nothing of this claim is delivered
		_, _ = s.ReleaseClaims(ctx, ids(claimed), claim.Token)
		return nil, err
	}
	if len(busy) == 0 {
		return claimed, nil
	}
	var kept, yielded []transmitter.OutboxEntry
	for _, entry := range claimed {
		if busy[ownerKey(entry.OwnedBy())] {
			yielded = append(yielded, entry)
		} else {
			kept = append(kept, entry)
		}
	}
	if len(yielded) > 0 {
		if _, err := s.ReleaseClaims(ctx, ids(yielded), claim.Token); err != nil {
			return kept, err
		}
	}
	return kept, nil
}

// FindClaimed implements transmitter.OutboxStore.
func (s *OutboxStore) FindClaimed(ctx context.Context, id, token string) (*transmitter.OutboxEntry, error) {
	return s.first(ctx, s.sql.outboxSelectClaimed(), id, token)
}

func (s *OutboxStore) settle(ctx context.Context, id, token, statement string, values ...any) (*transmitter.OutboxEntry, error) {
	settled, err := s.update(ctx, statement, append(values, id, token)...)
	if err != nil || settled != 1 {
		return nil, err
	}
	return s.FindByID(ctx, id)
}

// MarkDelivered implements transmitter.OutboxStore.
func (s *OutboxStore) MarkDelivered(ctx context.Context, id, token string) (*transmitter.OutboxEntry, error) {
	return s.settle(ctx, id, token, s.sql.outboxMarkDelivered(), s.now())
}

// RecordFailure implements transmitter.OutboxStore.
func (s *OutboxStore) RecordFailure(ctx context.Context, id, token string, nextAttemptAt time.Time, failure string) (*transmitter.OutboxEntry, error) {
	return s.settle(ctx, id, token, s.sql.outboxRecordFailure(), nextAttemptAt.UnixMilli(), truncate(failure))
}

// Defer implements transmitter.OutboxStore.
func (s *OutboxStore) Defer(ctx context.Context, id, token string, notBefore time.Time, reason string) (*transmitter.OutboxEntry, error) {
	return s.settle(ctx, id, token, s.sql.outboxDefer(), notBefore.UnixMilli(), truncate(reason))
}

// MarkDeadLetter implements transmitter.OutboxStore.
func (s *OutboxStore) MarkDeadLetter(ctx context.Context, id, token, failure string, attempted bool, cause transmitter.DeadLetterCause) (*transmitter.OutboxEntry, error) {
	counted := 0
	if attempted {
		counted = 1
	}
	return s.settle(ctx, id, token, s.sql.outboxMarkDeadLetter(), counted, truncate(failure), string(cause), s.now())
}

// each runs a statement for every identifier and adds up the rows it changed.
func (s *OutboxStore) each(ctx context.Context, ids []string, statement string, args func(id string) []any) (int, error) {
	changed := 0
	for _, id := range ids {
		rows, err := s.update(ctx, statement, args(id)...)
		if err != nil {
			return changed, err
		}
		changed += int(rows)
	}
	return changed, nil
}

// ReleaseClaims implements transmitter.OutboxStore.
func (s *OutboxStore) ReleaseClaims(ctx context.Context, ids []string, token string) (int, error) {
	return s.each(ctx, ids, s.sql.outboxReleaseClaim(), func(id string) []any { return []any{id, token} })
}

func ofOwner(owner transmitter.OutboxOwner, exceptTypes []string) []any {
	args := make([]any, 0, 2+len(exceptTypes))
	args = append(args, owner.Kind, ownerKey(owner))
	for _, eventType := range exceptTypes {
		args = append(args, eventType)
	}
	return args
}

// Hold implements transmitter.OutboxStore.
func (s *OutboxStore) Hold(ctx context.Context, owner transmitter.OutboxOwner, exceptTypes []string) (int, error) {
	args := make([]any, 0, 3+len(exceptTypes))
	args = append(args, owner.Kind, ownerKey(owner), s.now())
	for _, eventType := range exceptTypes {
		args = append(args, eventType)
	}
	held, err := s.update(ctx, s.sql.outboxHold(len(exceptTypes)), args...)
	return int(held), err
}

// HoldClaimed implements transmitter.OutboxStore.
func (s *OutboxStore) HoldClaimed(ctx context.Context, owner transmitter.OutboxOwner, exceptTypes []string) (int, error) {
	held, err := s.update(ctx, s.sql.outboxHoldClaimed(len(exceptTypes)), ofOwner(owner, exceptTypes)...)
	return int(held), err
}

// Release implements transmitter.OutboxStore.
func (s *OutboxStore) Release(ctx context.Context, owner transmitter.OutboxOwner) (int, error) {
	released, err := s.update(ctx, s.sql.outboxRelease(), s.now(), owner.Kind, ownerKey(owner))
	return int(released), err
}

// DiscardQueued implements transmitter.OutboxStore.
func (s *OutboxStore) DiscardQueued(ctx context.Context, owner transmitter.OutboxOwner, exceptTypes []string) (int, error) {
	discarded, err := s.update(ctx, s.sql.outboxDiscardQueued(len(exceptTypes)), ofOwner(owner, exceptTypes)...)
	return int(discarded), err
}

// ChangeKind implements transmitter.OutboxStore.
func (s *OutboxStore) ChangeKind(ctx context.Context, owner transmitter.OutboxOwner, kind string) (int, error) {
	if kind == "" {
		return 0, errors.New("kind must not be empty")
	}
	if owner.Kind == kind {
		return 0, nil
	}
	changed, err := s.update(ctx, s.sql.outboxChangeKind(), kind, owner.Kind, ownerKey(owner), s.now())
	return int(changed), err
}

// HandOver implements transmitter.OutboxStore.
func (s *OutboxStore) HandOver(ctx context.Context, owner transmitter.OutboxOwner, kind string) (int, error) {
	if kind == "" {
		return 0, errors.New("kind must not be empty")
	}
	if owner.Kind == kind {
		return 0, nil
	}
	changed, err := s.update(ctx, s.sql.outboxHandOver(), kind, owner.Kind, ownerKey(owner))
	return int(changed), err
}

// FindPending implements transmitter.OutboxStore.
func (s *OutboxStore) FindPending(ctx context.Context, owner transmitter.OutboxOwner, limit int) ([]transmitter.OutboxEntry, error) {
	if limit <= 0 {
		return nil, nil
	}
	rows, err := s.ops.Query(ctx, s.sql.outboxSelectPending(), limit, owner.Kind, ownerKey(owner))
	return entriesOf(rows), err
}

// Count implements transmitter.OutboxStore.
func (s *OutboxStore) Count(ctx context.Context, owner transmitter.OutboxOwner, status transmitter.OutboxStatus) (int64, error) {
	rows, err := s.ops.Query(ctx, s.sql.outboxCount(), 1, owner.Kind, ownerKey(owner), string(status))
	if err != nil || len(rows) == 0 {
		return 0, err
	}
	count, _ := rows[0].Int64(0)
	return count, nil
}

// Acknowledge implements transmitter.OutboxStore.
func (s *OutboxStore) Acknowledge(ctx context.Context, owner transmitter.OutboxOwner, correlationIDs []string) ([]string, error) {
	now := s.now()
	var acknowledged []string
	for _, correlationID := range correlationIDs {
		// by the key of this owner: an identifier of another owner's entry finds nothing
		settled, err := s.update(ctx, s.sql.outboxAcknowledge(), now, dedupKey(owner, correlationID), owner.Kind)
		if err != nil {
			return acknowledged, err
		}
		if settled == 1 {
			acknowledged = append(acknowledged, correlationID)
		}
	}
	return acknowledged, nil
}

// Reject implements transmitter.OutboxStore.
func (s *OutboxStore) Reject(ctx context.Context, owner transmitter.OutboxOwner, reasons map[string]string) ([]transmitter.OutboxEntry, error) {
	correlationIDs := make([]string, 0, len(reasons))
	for correlationID := range reasons {
		correlationIDs = append(correlationIDs, correlationID)
	}
	sort.Strings(correlationIDs)
	var rejected []transmitter.OutboxEntry
	for _, correlationID := range correlationIDs {
		key := dedupKey(owner, correlationID)
		settled, err := s.update(ctx, s.sql.outboxReject(), truncate(reasons[correlationID]), s.now(), key, owner.Kind)
		if err != nil {
			return rejected, err
		}
		if settled != 1 {
			continue
		}
		dead, err := s.first(ctx, s.sql.outboxSelectByDedupKey(), key)
		if err != nil {
			return rejected, err
		}
		if dead != nil {
			rejected = append(rejected, *dead)
		}
	}
	return rejected, nil
}

// ExpireQueued implements transmitter.OutboxStore.
func (s *OutboxStore) ExpireQueued(ctx context.Context, kind, issuer string, createdBefore time.Time, limit int, reason string) ([]transmitter.OutboxEntry, error) {
	if limit <= 0 {
		return nil, nil
	}
	now, before := s.now(), createdBefore.UnixMilli()
	args := []any{kind, before, now}
	if issuer != "" {
		args = append(args, sqlcore.Key(issuer))
	}
	rows, err := s.ops.Query(ctx, s.sql.outboxSelectExpired(issuer != ""), limit, args...)
	if err != nil {
		return nil, err
	}
	var expired []transmitter.OutboxEntry
	for _, row := range rows {
		given, err := s.update(ctx, s.sql.outboxExpire(), truncate(reason), now, row.String(0), kind, before, now)
		if err != nil {
			return expired, err
		}
		if given != 1 {
			continue
		}
		dead, err := s.FindByID(ctx, row.String(0))
		if err != nil {
			return expired, err
		}
		if dead != nil {
			expired = append(expired, *dead)
		}
	}
	return expired, nil
}

// Purge implements transmitter.OutboxStore.
func (s *OutboxStore) Purge(ctx context.Context, kind, issuer string, status transmitter.OutboxStatus, before time.Time) (int, error) {
	if !status.IsTerminal() {
		return 0, errors.New("only DELIVERED and DEAD_LETTER entries are purged")
	}
	args := []any{kind, string(status), before.UnixMilli()}
	if issuer != "" {
		args = append(args, sqlcore.Key(issuer))
	}
	purged, err := s.update(ctx, s.sql.outboxPurge(issuer != ""), args...)
	return int(purged), err
}

// Requeue implements transmitter.OutboxStore.
func (s *OutboxStore) Requeue(ctx context.Context, kind string, ids []string) (int, error) {
	now := s.now()
	return s.each(ctx, ids, s.sql.outboxRequeue(), func(id string) []any { return []any{now, now, id, kind} })
}

// FindByStatus implements transmitter.OutboxStore.
func (s *OutboxStore) FindByStatus(ctx context.Context, kind, issuer string, status transmitter.OutboxStatus, limit int) ([]transmitter.OutboxEntry, error) {
	if limit <= 0 {
		return nil, nil
	}
	args := []any{kind, string(status)}
	if issuer != "" {
		args = append(args, sqlcore.Key(issuer))
	}
	rows, err := s.ops.Query(ctx, s.sql.outboxSelectByStatus(issuer != ""), limit, args...)
	return entriesOf(rows), err
}

// Delete implements transmitter.OutboxStore.
func (s *OutboxStore) Delete(ctx context.Context, kind string, ids []string) (int, error) {
	return s.each(ctx, ids, s.sql.outboxDelete(), func(id string) []any { return []any{id, kind} })
}

// CountByStatus implements transmitter.OutboxStore.
func (s *OutboxStore) CountByStatus(ctx context.Context, kind, issuer string) (map[transmitter.OutboxStatus]int64, error) {
	args := []any{kind}
	if issuer != "" {
		args = append(args, sqlcore.Key(issuer))
	}
	rows, err := s.ops.Query(ctx, s.sql.outboxCountByStatus(issuer != ""), -1, args...)
	if err != nil {
		return nil, err
	}
	counts := map[transmitter.OutboxStatus]int64{}
	for _, row := range rows {
		count, _ := row.Int64(1)
		counts[transmitter.OutboxStatus(row.String(0))] = count
	}
	return counts, nil
}
