package transmitter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"
)

// The kinds of entries the transmitter writes into the outbox. A kind names who delivers an
// entry; an application that keeps entries of its own in the same outbox gives them a kind of
// its own.
const (
	// OutboxPush: a SET that is pushed to its receiver (RFC 8935).
	OutboxPush = "ssf-push"
	// OutboxPoll: a SET its receiver fetches (RFC 8936).
	OutboxPoll = "ssf-poll"
)

// OutboxStatus is where an entry of the outbox stands.
//
//	PENDING - delivered -> DELIVERED
//	PENDING - attempts used up, refused, too old -> DEAD_LETTER
//	PENDING - the stream was paused -> HELD
//	HELD    - the stream was enabled -> PENDING
//	DELIVERED, DEAD_LETTER - requeued -> PENDING
type OutboxStatus string

const (
	// OutboxPending waits for delivery: pushed once it is due, or handed out with the next
	// poll.
	OutboxPending OutboxStatus = "PENDING"
	// OutboxHeld waits for its stream to be enabled again; a paused stream keeps its events
	// (SSF 1.0, section 8.1.2).
	OutboxHeld OutboxStatus = "HELD"
	// OutboxDelivered: the receiver took it. Kept for a while so that the same SET is not
	// queued twice.
	OutboxDelivered OutboxStatus = "DELIVERED"
	// OutboxDeadLetter was not delivered and is not tried again: the receiver refused it, the
	// attempts were used up, or it waited too long. Kept for a while for whoever operates the
	// transmitter.
	OutboxDeadLetter OutboxStatus = "DEAD_LETTER"
)

// IsQueued reports whether an entry in the status still waits: pending or held.
func (s OutboxStatus) IsQueued() bool { return s == OutboxPending || s == OutboxHeld }

// IsTerminal reports whether nothing happens to an entry in the status any more, from which it
// can be requeued: delivered or given up.
func (s OutboxStatus) IsTerminal() bool { return s == OutboxDelivered || s == OutboxDeadLetter }

// DeadLetterCause is why an entry of the outbox was given up, as a value to tell entries apart
// by, where OutboxEntry.LastError says it in words.
type DeadLetterCause string

const (
	// AttemptsExhausted: the last attempt the backoff allows failed.
	AttemptsExhausted DeadLetterCause = "ATTEMPTS_EXHAUSTED"
	// RefusedByHandler: the handler said so: the destination refused the entry.
	RefusedByHandler DeadLetterCause = "HANDLER"
	// Orphaned: the destination is gone.
	Orphaned DeadLetterCause = "ORPHANED"
	// PendingMaxAge: the entry waited longer than OutboxSettings.PendingMaxAge.
	PendingMaxAge DeadLetterCause = "PENDING_MAX_AGE"
	// ReceiverError: the receiver reported an error for the entry when it fetched it (RFC
	// 8936, section 2.4, setErrs).
	ReceiverError DeadLetterCause = "RECEIVER_ERROR"
)

// OutboxOwner says whose entries of the outbox are meant: the destination entries of a kind go
// to (SsfOutboxOwner in Java). For the SETs of a transmitter that is a stream of an issuer,
// not its receiver: a receiver may have several streams, each delivered in its own way. The
// entries of one owner are delivered in the order they were queued and by one drainer at a
// time.
type OutboxOwner struct {
	// Kind is the kind of the entries, OutboxPush or OutboxPoll.
	Kind string
	// Issuer is the issuer of the transmitter the entries belong to; an outbox may be shared
	// by several transmitters.
	Issuer string
	// Name is the name of the owner: the identifier of the stream.
	Name string
}

// WithKind is the same owner for entries of another kind.
func (o OutboxOwner) WithKind(kind string) OutboxOwner {
	o.Kind = kind
	return o
}

// OutboxEntry is one entry of the outbox: something that has to reach a destination, and what
// became of it so far (SsfOutboxEntry in Java). For a transmitter that is a signed SET for a
// stream.
//
// An entry is classified twice: its Kind names who delivers it and its Type what it is, the
// event type of a SET. The Owner is its destination, a stream, and the Container what several
// owners belong to, the receiver of the stream. The outbox does not look at the Payload and
// the Metadata.
//
// A value: the OutboxStore returns a new one for every transition. Whoever queues an entry
// sets the owner, the correlation identifier, the type, the payload, the container, the
// metadata, the status and from when it is due; the rest is the store's.
type OutboxEntry struct {
	// ID is the identifier the store gave the entry, "" before it was queued.
	ID string
	// Kind names who delivers the entry.
	Kind string
	// Issuer is the issuer of the transmitter the entry belongs to.
	Issuer string
	// Owner is the name of the owner: the identifier of the stream.
	Owner string
	// Container is what the owner belongs to, the receiver of the stream; may be "".
	Container string
	// CorrelationID is what the entry is known by to its owner, and by which it is not queued
	// twice: the jti of a SET.
	CorrelationID string
	// Type is what the entry is: the event type of a SET.
	Type string
	// Status is where the entry stands; pending by default, held for an entry of a stream that
	// is paused.
	Status OutboxStatus
	// Payload is what is delivered: the SET in JWS compact serialization.
	Payload string
	// Metadata is what whoever queued the entry noted with it; may be "".
	Metadata string
	// Attempts are the delivery attempts counted so far, without one that is under way.
	Attempts int
	// NextAttemptAt is from when on the entry is due; at once if zero or in the past.
	NextAttemptAt time.Time
	// LastError is what went wrong with the last attempt, for whoever operates the
	// transmitter; may be "".
	LastError string
	// DeadLetterCause is why the entry was given up, "" for an entry that was not.
	DeadLetterCause DeadLetterCause
	// CreatedAt is when the entry was queued.
	CreatedAt time.Time
	// SettledAt is when the entry was settled: delivered, or given up; zero while it waits.
	// How long a settled entry is kept counts from here.
	SettledAt time.Time
	// ClaimToken is the token of the tick of a drainer that delivers the entry right now, ""
	// if none does.
	ClaimToken string
	// ClaimedUntil is until when that tick may hold the entry, zero if none does.
	ClaimedUntil time.Time
}

// NewOutboxEntry starts an entry to queue: pending, for the owner, known to it by the
// correlation identifier.
func NewOutboxEntry(owner OutboxOwner, correlationID, entryType, payload string) OutboxEntry {
	return OutboxEntry{Kind: owner.Kind, Issuer: owner.Issuer, Owner: owner.Name, CorrelationID: correlationID, Type: entryType,
		Payload: payload, Status: OutboxPending}
}

// OwnedBy is whose entry this is: kind, issuer and stream.
func (e OutboxEntry) OwnedBy() OutboxOwner {
	return OutboxOwner{Kind: e.Kind, Issuer: e.Issuer, Name: e.Owner}
}

// String is the entry for a log, without the payload, which is a signed SET and may hold
// personal data.
func (e OutboxEntry) String() string {
	return fmt.Sprintf("OutboxEntry[id=%s, kind=%s, issuer=%s, owner=%s, container=%s, correlationId=%s, type=%s, status=%s, attempts=%d]",
		e.ID, e.Kind, e.Issuer, e.Owner, e.Container, e.CorrelationID, e.Type, e.Status, e.Attempts)
}

// setMetadata is what the transmitter notes with a SET in the outbox, as JSON: what the
// tracer wants kept under trace, and the generation of the stream the SET was queued for
// under generation; "" if there is nothing to keep (SsfOutboxSetMetadata in Java, with the
// same members).
func setMetadata(carried map[string]string, generation int64) string {
	metadata := map[string]any{}
	if generation > 0 {
		metadata["generation"] = generation
	}
	if len(carried) > 0 {
		metadata["trace"] = carried
	}
	if len(metadata) == 0 {
		return ""
	}
	encoded, _ := json.Marshal(metadata)
	return string(encoded)
}

// carriedOf is what the tracer wanted kept with an entry; nil for an entry that has none, or
// that was queued by something that notes other things with it.
func carriedOf(metadata string) map[string]string {
	var noted struct {
		Trace map[string]any `json:"trace"`
	}
	if metadata == "" || json.Unmarshal([]byte(metadata), &noted) != nil || len(noted.Trace) == 0 {
		return nil
	}
	carried := map[string]string{}
	for name, value := range noted.Trace {
		if text, ok := value.(string); ok {
			carried[name] = text
		}
	}
	return carried
}

// generationOf is the generation of the stream an entry was queued for, 0 if it notes none.
func generationOf(metadata string) int64 {
	var noted struct {
		Generation int64 `json:"generation"`
	}
	if metadata == "" || json.Unmarshal([]byte(metadata), &noted) != nil {
		return 0
	}
	return noted.Generation
}

// isOfAnEarlierGeneration reports whether an entry was queued for the stream before it was
// last disabled.
func isOfAnEarlierGeneration(entry OutboxEntry, streamGeneration int64) bool {
	return streamGeneration > 0 && generationOf(entry.Metadata) < streamGeneration
}

// OutboxClaim is what a tick of an OutboxDrainer asks the store for: the entries of a kind
// that are due, to hold for a while (SsfOutboxClaim in Java).
//
// There are two ways to claim. A batch takes the oldest due entries, several of one owner if
// there are; it relies on a Lock to keep two ticks from claiming at the same instant. Heads
// only takes of every owner its oldest due entry and nothing of an owner that has an entry
// under way. Such claims may be made by many drainers at the same time, without a lock, and a
// store on a database lets each of them pass over the rows another one is taking.
type OutboxClaim struct {
	// Kind is the kind of the entries.
	Kind string
	// Issuer is the issuer whose entries are meant, "" for those of every issuer.
	Issuer string
	// Token is the token of the tick, by which it finds and settles what it claimed.
	Token string
	// Lease is how long the tick may hold the entries; after that they are due again.
	Lease time.Duration
	// Limit is how many entries to claim at most.
	Limit int
	// PerOwnerLimit is, for a batch, how many entries of one owner to take before those of
	// the next, so that one destination cannot fill the batch; 0 for the oldest entries
	// whoever owns them.
	PerOwnerLimit int
	// HeadsOnly says whether to claim the oldest due entry of each owner only.
	HeadsOnly bool
	// ExcludedOwners are owners to claim nothing of: the ones a tick has tried in vain.
	ExcludedOwners []OutboxOwner
}

// OutboxStore is the outbox of a transmitter: what has to reach a destination, kept until it
// did or will not (SsfOutboxStore in Java). Push delivery works through it with an
// OutboxDrainer, poll delivery reads it when the receiver asks.
//
// Every method is one unit of work of its own: it is complete when it returns and leaves
// nothing locked. Only Enqueue may take part in a transaction of the caller, so that an event
// is queued if and only if what caused it was stored. That is what makes an implementation on
// a database a transactional outbox.
//
// Whoever looks for an entry that was just queued waits for the commit, see InTransaction.
//
// A drainer holds entries by a claim, not by a lock: ClaimDue marks them with the token of a
// tick and a time until which they are that tick's. The methods that settle an entry take the
// token and do nothing, and return nil, if the entry does not carry it any more, because the
// lease ran out and another tick took the entry, or because it was held, discarded or requeued
// meanwhile. Delivery is at least once: an entry that was delivered by a tick that could not
// record it is delivered again.
type OutboxStore interface {
	// Enqueue queues an entry, pending or held, unless its owner has one with the same
	// correlation identifier already: queueing is idempotent, whatever the status and the kind
	// of the entry that exists. A SET is queued once for a stream, pushed or polled. It returns
	// the entry as it is stored, with its identifier, and whether it was stored: of two
	// callers that queue the same entry at the same moment one is told that it did. For an
	// entry that existed the one that exists is returned.
	Enqueue(ctx context.Context, entry OutboxEntry) (stored *OutboxEntry, queued bool, err error)
	// Find is the entry the owner has with that correlation identifier, whatever its status
	// and its kind, nil if there is none.
	Find(ctx context.Context, owner OutboxOwner, correlationID string) (*OutboxEntry, error)
	// FindByID is the entry with the identifier, nil if there is none.
	FindByID(ctx context.Context, id string) (*OutboxEntry, error)

	// ClaimDue claims entries that are due: pending, their time come and not held by a claim
	// that is still valid. No entry is claimed of an owner one of whose entries another tick
	// holds, so that the entries of an owner are delivered by one tick at a time. The entries
	// each carry the token; those of one owner oldest first.
	ClaimDue(ctx context.Context, claim OutboxClaim) ([]OutboxEntry, error)
	// FindClaimed is the entry if it is still pending and held by that tick, read anew.
	FindClaimed(ctx context.Context, id, token string) (*OutboxEntry, error)
	// MarkDelivered records that an entry was delivered and counts the attempt.
	MarkDelivered(ctx context.Context, id, token string) (*OutboxEntry, error)
	// RecordFailure records a failed attempt, counts it, and makes the entry due again from
	// nextAttemptAt on.
	RecordFailure(ctx context.Context, id, token string, nextAttemptAt time.Time, failure string) (*OutboxEntry, error)
	// Defer makes an entry due again from notBefore on without counting an attempt: nothing
	// was tried.
	Defer(ctx context.Context, id, token string, notBefore time.Time, reason string) (*OutboxEntry, error)
	// MarkDeadLetter gives an entry up. attempted says whether a delivery was tried, which is
	// counted then.
	MarkDeadLetter(ctx context.Context, id, token, failure string, attempted bool, cause DeadLetterCause) (*OutboxEntry, error)
	// ReleaseClaims hands entries back that a tick claimed and did not get to: they are due as
	// before. It returns how many were handed back.
	ReleaseClaims(ctx context.Context, ids []string, token string) (int, error)

	// Hold holds what is pending for an owner, but for entries of some types: its stream was
	// paused, and what tells the receiver so still has to reach it. An entry a tick holds
	// stays as it is and that tick's, as for ChangeKind: a push that is under way is noted
	// when it is over, and the SET is not delivered again when the stream is enabled. If the
	// push fails, the drainer finds the entry for a stream that is paused and puts it off.
	// It returns how many entries are held now that were not.
	Hold(ctx context.Context, owner OutboxOwner, exceptTypes []string) (int, error)
	// HoldClaimed holds what is pending for an owner as Hold does, the entries a tick holds
	// included, which are no tick's afterwards: for the tick that holds an entry it has not
	// begun to deliver and finds that its stream is paused. A tick claims the entries of a
	// batch before it delivers the first one, and Hold leaves all of them to it.
	HoldClaimed(ctx context.Context, owner OutboxOwner, exceptTypes []string) (int, error)
	// Release makes what is held for an owner pending and due again, in the order it was
	// queued: its stream was enabled.
	Release(ctx context.Context, owner OutboxOwner) (int, error)
	// DiscardQueued removes what waits for an owner, pending or held, but for entries of some
	// types: its stream was disabled, and what tells the receiver so still has to reach it; or
	// deleted.
	DiscardQueued(ctx context.Context, owner OutboxOwner, exceptTypes []string) (int, error)
	// ChangeKind makes what waits for an owner, which has the kind the entries have, entries
	// of another kind: its stream is delivered in another way now. An entry a tick holds
	// stays as it is and that tick's: a push that is under way is noted when it is over, and
	// the SET is not delivered a second time the other way. If the push fails, the drainer
	// finds the entry for a stream that is not pushed to any more and hands it over
	// (HandOver).
	ChangeKind(ctx context.Context, owner OutboxOwner, kind string) (int, error)
	// HandOver makes what waits for an owner entries of another kind as ChangeKind does, the
	// entries a tick holds included, which are no tick's afterwards: for the tick that holds
	// an entry and finds that it is not its to deliver.
	HandOver(ctx context.Context, owner OutboxOwner, kind string) (int, error)
	// FindPending reads what is pending for an owner, whether or not it is due and without
	// claiming it, oldest first: for a receiver that fetches (RFC 8936). None for a limit of 0.
	FindPending(ctx context.Context, owner OutboxOwner, limit int) ([]OutboxEntry, error)
	// Count is how many entries the owner has in that status.
	Count(ctx context.Context, owner OutboxOwner, status OutboxStatus) (int64, error)
	// Acknowledge records that the owner has entries: they are delivered. Only pending entries
	// of that owner are touched; anything else is passed over without a word, so that a
	// receiver learns nothing about entries of others (RFC 8936, section 2.4). It returns the
	// correlation identifiers of the entries that were pending.
	Acknowledge(ctx context.Context, owner OutboxOwner, correlationIDs []string) ([]string, error)
	// Reject records that the owner refuses entries, with the reasons by correlation
	// identifier: they become dead letters, as it would refuse them again (RFC 8936, section
	// 2.4, setErrs). Only pending entries of that owner are touched. It returns the entries
	// that were pending, as they are now.
	Reject(ctx context.Context, owner OutboxOwner, reasons map[string]string) ([]OutboxEntry, error)

	// ExpireQueued gives up entries of a kind that waited too long, pending or held and not
	// claimed right now: those queued before createdBefore, limit at most, of the issuer or of
	// every issuer for "". It returns the entries as they are now, dead letters.
	ExpireQueued(ctx context.Context, kind, issuer string, createdBefore time.Time, limit int, reason string) ([]OutboxEntry, error)
	// Purge removes entries nothing happens to any more: delivered ones or dead letters that
	// were settled before the time.
	Purge(ctx context.Context, kind, issuer string, status OutboxStatus, before time.Time) (int, error)
	// Requeue queues entries anew that were delivered or given up: they are pending, due at
	// once and have no attempts, as if just queued.
	Requeue(ctx context.Context, kind string, ids []string) (int, error)
	// FindByStatus reads entries in a status, oldest first, for whoever operates the
	// transmitter: the entries that were given up, with why.
	FindByStatus(ctx context.Context, kind, issuer string, status OutboxStatus, limit int) ([]OutboxEntry, error)
	// Delete removes entries, whatever their status: an operator has looked at them. An entry
	// that is under way is removed as well; its delivery is not recorded then.
	Delete(ctx context.Context, kind string, ids []string) (int, error)
	// CountByStatus is how many entries there are in each status; a status without entries is
	// missing.
	CountByStatus(ctx context.Context, kind, issuer string) (map[OutboxStatus]int64, error)
}

type transactionKey struct{}

// transaction is what waits for the commit of a transaction of the application.
type transaction struct {
	mu        sync.Mutex
	committed bool
	tasks     []func()
}

// InTransaction is a context for what is published in a transaction of the application, with
// stores that write in it (sqlstore.InTransaction makes it for the stores of that package).
// A SET that is queued with it is there for others only when the transaction has committed:
// until then nothing looks for it, neither the drainer that pushes nor the look at its stream
// that follows a SET (see Dispatcher), which wait for committed. The application calls
// committed after its commit, and not at all after a rollback. Calling it again does nothing.
//
// Java has an executor for this (afterCommit of SsfOutboxSetDelivery and SsfEventDispatcher),
// which Spring tells of the commit; database/sql tells nobody.
func InTransaction(ctx context.Context) (inTransaction context.Context, committed func()) {
	waiting := &transaction{}
	return context.WithValue(ctx, transactionKey{}, waiting), waiting.commit
}

func (t *transaction) commit() {
	t.mu.Lock()
	tasks := t.tasks
	t.tasks, t.committed = nil, true
	t.mu.Unlock()
	for _, task := range tasks {
		task()
	}
}

// AfterCommit runs task when the transaction of the context has committed, and at once if the
// context has none (InTransaction); not at all if it is rolled back. For a SETDelivery of an
// application: what looks for a SET that was just queued waits for this.
func AfterCommit(ctx context.Context, task func()) {
	waiting, ok := ctx.Value(transactionKey{}).(*transaction)
	if ok {
		waiting.mu.Lock()
		if !waiting.committed {
			waiting.tasks = append(waiting.tasks, task)
			waiting.mu.Unlock()
			return
		}
		waiting.mu.Unlock()
	}
	task()
}

func inTransaction(ctx context.Context) bool {
	waiting, ok := ctx.Value(transactionKey{}).(*transaction)
	if !ok {
		return false
	}
	waiting.mu.Lock()
	defer waiting.mu.Unlock()
	return !waiting.committed
}

// InMemoryOutboxStore is an OutboxStore in memory: what waits is gone with the process, and
// an event is not tied to the transaction that caused it.
type InMemoryOutboxStore struct {
	mu      sync.Mutex
	clock   Clock
	entries map[string]*OutboxEntry
	// the identifiers in the order the entries were queued
	order []string
	// by issuer, owner and correlation identifier
	byCorrelationID map[[3]string]string
}

// NewInMemoryOutboxStore is an empty outbox; clock tells the time, the system clock if nil.
func NewInMemoryOutboxStore(clock Clock) *InMemoryOutboxStore {
	if clock == nil {
		clock = time.Now
	}
	return &InMemoryOutboxStore{clock: clock, entries: map[string]*OutboxEntry{}, byCorrelationID: map[[3]string]string{}}
}

func correlationKey(owner OutboxOwner, correlationID string) [3]string {
	return [3]string{owner.Issuer, owner.Name, correlationID}
}

func (s *InMemoryOutboxStore) isClaimed(entry *OutboxEntry, now time.Time) bool {
	return entry.ClaimToken != "" && entry.ClaimedUntil.After(now)
}

// inOrder calls fn for every entry in the order they were queued.
func (s *InMemoryOutboxStore) inOrder(fn func(entry *OutboxEntry) bool) {
	for _, id := range s.order {
		if entry := s.entries[id]; entry != nil && !fn(entry) {
			return
		}
	}
}

func (s *InMemoryOutboxStore) remove(ids map[string]bool) {
	if len(ids) == 0 {
		return
	}
	kept := s.order[:0]
	for _, id := range s.order {
		if !ids[id] {
			kept = append(kept, id)
			continue
		}
		if entry := s.entries[id]; entry != nil {
			delete(s.byCorrelationID, correlationKey(entry.OwnedBy(), entry.CorrelationID))
			delete(s.entries, id)
		}
	}
	s.order = kept
}

// Enqueue implements OutboxStore.
func (s *InMemoryOutboxStore) Enqueue(_ context.Context, entry OutboxEntry) (*OutboxEntry, bool, error) {
	if entry.Status == "" {
		entry.Status = OutboxPending
	}
	if !entry.Status.IsQueued() {
		return nil, false, errors.New("an entry is queued as PENDING or HELD")
	}
	if entry.Kind == "" || entry.Issuer == "" || entry.Owner == "" || entry.CorrelationID == "" || entry.Type == "" {
		return nil, false, errors.New("an entry needs a kind, an issuer, an owner, a correlation identifier and a type")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key := correlationKey(entry.OwnedBy(), entry.CorrelationID)
	if existing := s.entries[s.byCorrelationID[key]]; existing != nil {
		found := *existing
		return &found, false, nil
	}
	now := s.clock()
	entry.ID, entry.Attempts, entry.CreatedAt = newID(), 0, now
	if !entry.NextAttemptAt.After(now) {
		entry.NextAttemptAt = now
	}
	entry.SettledAt, entry.LastError, entry.DeadLetterCause, entry.ClaimToken, entry.ClaimedUntil = time.Time{}, "", "", "", time.Time{}
	stored := entry
	s.entries[entry.ID] = &stored
	s.order = append(s.order, entry.ID)
	s.byCorrelationID[key] = entry.ID
	return &entry, true, nil
}

// Find implements OutboxStore.
func (s *InMemoryOutboxStore) Find(_ context.Context, owner OutboxOwner, correlationID string) (*OutboxEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if entry := s.entries[s.byCorrelationID[correlationKey(owner, correlationID)]]; entry != nil {
		found := *entry
		return &found, nil
	}
	return nil, nil
}

// FindByID implements OutboxStore.
func (s *InMemoryOutboxStore) FindByID(_ context.Context, id string) (*OutboxEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if entry := s.entries[id]; entry != nil {
		found := *entry
		return &found, nil
	}
	return nil, nil
}

// ClaimDue implements OutboxStore.
func (s *InMemoryOutboxStore) ClaimDue(_ context.Context, claim OutboxClaim) ([]OutboxEntry, error) {
	if claim.Kind == "" || claim.Token == "" || claim.Lease <= 0 || claim.Limit <= 0 || claim.PerOwnerLimit < 0 {
		return nil, errors.New("a claim needs a kind, a token, a lease and a limit")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock()
	// the owners another tick delivers to right now, and the ones with an entry under way,
	// whoever has it
	busy, underWay := map[OutboxOwner]bool{}, map[OutboxOwner]bool{}
	s.inOrder(func(entry *OutboxEntry) bool {
		if s.isClaimed(entry, now) {
			underWay[entry.OwnedBy()] = true
			if entry.ClaimToken != claim.Token {
				busy[entry.OwnedBy()] = true
			}
		}
		return true
	})
	excluded := map[OutboxOwner]bool{}
	for _, owner := range claim.ExcludedOwners {
		excluded[owner] = true
	}
	// the owners in the order of their oldest due entry
	var owners []OutboxOwner
	due := map[OutboxOwner][]*OutboxEntry{}
	var all []*OutboxEntry
	s.inOrder(func(entry *OutboxEntry) bool {
		owner := entry.OwnedBy()
		if entry.Kind != claim.Kind || (claim.Issuer != "" && entry.Issuer != claim.Issuer) || entry.Status != OutboxPending ||
			entry.NextAttemptAt.After(now) || s.isClaimed(entry, now) || busy[owner] {
			return true
		}
		if claim.HeadsOnly && (underWay[owner] || excluded[owner]) {
			return true
		}
		if due[owner] == nil {
			owners = append(owners, owner)
		}
		due[owner] = append(due[owner], entry)
		all = append(all, entry)
		return true
	})
	var chosen []*OutboxEntry
	switch {
	case claim.HeadsOnly:
		for _, owner := range owners {
			if len(chosen) == claim.Limit {
				break
			}
			chosen = append(chosen, due[owner][0])
		}
	case claim.PerOwnerLimit > 0:
		// go round the owners until the batch is full or nothing is left
		for took := true; took && len(chosen) < claim.Limit; {
			took = false
			for _, owner := range owners {
				for taken := 0; taken < claim.PerOwnerLimit && len(due[owner]) > 0 && len(chosen) < claim.Limit; taken++ {
					chosen = append(chosen, due[owner][0])
					due[owner] = due[owner][1:]
					took = true
				}
			}
		}
	default:
		chosen = all[:min(len(all), claim.Limit)]
	}
	claimed := make([]OutboxEntry, 0, len(chosen))
	for _, entry := range chosen {
		entry.ClaimToken, entry.ClaimedUntil = claim.Token, now.Add(claim.Lease)
		claimed = append(claimed, *entry)
	}
	return claimed, nil
}

// claimed is the entry if it is pending and that tick's.
func (s *InMemoryOutboxStore) claimed(id, token string) *OutboxEntry {
	if entry := s.entries[id]; entry != nil && entry.Status == OutboxPending && token != "" && entry.ClaimToken == token {
		return entry
	}
	return nil
}

// FindClaimed implements OutboxStore.
func (s *InMemoryOutboxStore) FindClaimed(_ context.Context, id, token string) (*OutboxEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if entry := s.claimed(id, token); entry != nil {
		found := *entry
		return &found, nil
	}
	return nil, nil
}

func (s *InMemoryOutboxStore) settle(id, token string, transition func(entry *OutboxEntry)) (*OutboxEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry := s.claimed(id, token)
	if entry == nil {
		return nil, nil
	}
	transition(entry)
	entry.ClaimToken, entry.ClaimedUntil = "", time.Time{}
	settled := *entry
	return &settled, nil
}

// MarkDelivered implements OutboxStore.
func (s *InMemoryOutboxStore) MarkDelivered(_ context.Context, id, token string) (*OutboxEntry, error) {
	return s.settle(id, token, func(entry *OutboxEntry) {
		entry.Status, entry.SettledAt, entry.LastError = OutboxDelivered, s.clock(), ""
		entry.Attempts++
	})
}

// RecordFailure implements OutboxStore.
func (s *InMemoryOutboxStore) RecordFailure(_ context.Context, id, token string, nextAttemptAt time.Time, failure string) (*OutboxEntry, error) {
	return s.settle(id, token, func(entry *OutboxEntry) {
		entry.NextAttemptAt, entry.LastError = nextAttemptAt, failure
		entry.Attempts++
	})
}

// Defer implements OutboxStore.
func (s *InMemoryOutboxStore) Defer(_ context.Context, id, token string, notBefore time.Time, reason string) (*OutboxEntry, error) {
	return s.settle(id, token, func(entry *OutboxEntry) { entry.NextAttemptAt, entry.LastError = notBefore, reason })
}

// MarkDeadLetter implements OutboxStore.
func (s *InMemoryOutboxStore) MarkDeadLetter(_ context.Context, id, token, failure string, attempted bool, cause DeadLetterCause) (*OutboxEntry, error) {
	return s.settle(id, token, func(entry *OutboxEntry) {
		entry.Status, entry.DeadLetterCause, entry.SettledAt, entry.LastError = OutboxDeadLetter, cause, s.clock(), failure
		if attempted {
			entry.Attempts++
		}
	})
}

// ReleaseClaims implements OutboxStore.
func (s *InMemoryOutboxStore) ReleaseClaims(_ context.Context, ids []string, token string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	released := 0
	for _, id := range ids {
		if entry := s.entries[id]; entry != nil && token != "" && entry.ClaimToken == token {
			entry.ClaimToken, entry.ClaimedUntil = "", time.Time{}
			released++
		}
	}
	return released, nil
}

func (s *InMemoryOutboxStore) change(matches func(entry *OutboxEntry) bool, transition func(entry *OutboxEntry)) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := 0
	s.inOrder(func(entry *OutboxEntry) bool {
		if matches(entry) {
			transition(entry)
			changed++
		}
		return true
	})
	return changed
}

func oneOf(values []string, value string) bool {
	for _, other := range values {
		if other == value {
			return true
		}
	}
	return false
}

// Hold implements OutboxStore.
func (s *InMemoryOutboxStore) Hold(_ context.Context, owner OutboxOwner, exceptTypes []string) (int, error) {
	return s.hold(owner, exceptTypes, false), nil
}

// HoldClaimed implements OutboxStore.
func (s *InMemoryOutboxStore) HoldClaimed(_ context.Context, owner OutboxOwner, exceptTypes []string) (int, error) {
	return s.hold(owner, exceptTypes, true), nil
}

func (s *InMemoryOutboxStore) hold(owner OutboxOwner, exceptTypes []string, claimed bool) int {
	now := s.clock()
	return s.change(func(entry *OutboxEntry) bool {
		return entry.OwnedBy() == owner && entry.Status == OutboxPending && !oneOf(exceptTypes, entry.Type) && (claimed || !s.isClaimed(entry, now))
	}, func(entry *OutboxEntry) {
		entry.Status, entry.ClaimToken, entry.ClaimedUntil = OutboxHeld, "", time.Time{}
	})
}

// Release implements OutboxStore.
func (s *InMemoryOutboxStore) Release(_ context.Context, owner OutboxOwner) (int, error) {
	now := s.clock()
	return s.change(func(entry *OutboxEntry) bool { return entry.OwnedBy() == owner && entry.Status == OutboxHeld },
		func(entry *OutboxEntry) { entry.Status, entry.NextAttemptAt = OutboxPending, now }), nil
}

// DiscardQueued implements OutboxStore.
func (s *InMemoryOutboxStore) DiscardQueued(_ context.Context, owner OutboxOwner, exceptTypes []string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	discarded := map[string]bool{}
	s.inOrder(func(entry *OutboxEntry) bool {
		if entry.OwnedBy() == owner && entry.Status.IsQueued() && !oneOf(exceptTypes, entry.Type) {
			discarded[entry.ID] = true
		}
		return true
	})
	s.remove(discarded)
	return len(discarded), nil
}

// ChangeKind implements OutboxStore.
func (s *InMemoryOutboxStore) ChangeKind(_ context.Context, owner OutboxOwner, kind string) (int, error) {
	return s.changeKind(owner, kind, false)
}

// HandOver implements OutboxStore.
func (s *InMemoryOutboxStore) HandOver(_ context.Context, owner OutboxOwner, kind string) (int, error) {
	return s.changeKind(owner, kind, true)
}

func (s *InMemoryOutboxStore) changeKind(owner OutboxOwner, kind string, held bool) (int, error) {
	if kind == "" {
		return 0, errors.New("kind must not be empty")
	}
	if owner.Kind == kind {
		return 0, nil
	}
	now := s.clock()
	return s.change(func(entry *OutboxEntry) bool {
		return entry.OwnedBy() == owner && entry.Status.IsQueued() && (held || !s.isClaimed(entry, now))
	}, func(entry *OutboxEntry) { entry.Kind, entry.ClaimToken, entry.ClaimedUntil = kind, "", time.Time{} }), nil
}

func (s *InMemoryOutboxStore) list(limit int, matches func(entry *OutboxEntry) bool) []OutboxEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	var found []OutboxEntry
	s.inOrder(func(entry *OutboxEntry) bool {
		if len(found) >= limit {
			return false
		}
		if matches(entry) {
			found = append(found, *entry)
		}
		return true
	})
	return found
}

// FindPending implements OutboxStore.
func (s *InMemoryOutboxStore) FindPending(_ context.Context, owner OutboxOwner, limit int) ([]OutboxEntry, error) {
	return s.list(limit, func(entry *OutboxEntry) bool { return entry.OwnedBy() == owner && entry.Status == OutboxPending }), nil
}

// Count implements OutboxStore.
func (s *InMemoryOutboxStore) Count(_ context.Context, owner OutboxOwner, status OutboxStatus) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var count int64
	for _, entry := range s.entries {
		if entry.OwnedBy() == owner && entry.Status == status {
			count++
		}
	}
	return count, nil
}

// settleByOwner settles the pending entries of an owner with the correlation identifiers.
func (s *InMemoryOutboxStore) settleByOwner(owner OutboxOwner, correlationIDs []string, transition func(entry *OutboxEntry)) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var settled []string
	seen := map[string]bool{}
	for _, correlationID := range correlationIDs {
		entry := s.entries[s.byCorrelationID[correlationKey(owner, correlationID)]]
		if entry != nil && entry.Kind == owner.Kind && entry.Status == OutboxPending && !seen[correlationID] {
			seen[correlationID] = true
			transition(entry)
			entry.ClaimToken, entry.ClaimedUntil = "", time.Time{}
			settled = append(settled, correlationID)
		}
	}
	return settled
}

// Acknowledge implements OutboxStore.
func (s *InMemoryOutboxStore) Acknowledge(_ context.Context, owner OutboxOwner, correlationIDs []string) ([]string, error) {
	now := s.clock()
	return s.settleByOwner(owner, correlationIDs, func(entry *OutboxEntry) {
		entry.Status, entry.SettledAt, entry.LastError = OutboxDelivered, now, ""
	}), nil
}

// Reject implements OutboxStore.
func (s *InMemoryOutboxStore) Reject(_ context.Context, owner OutboxOwner, reasons map[string]string) ([]OutboxEntry, error) {
	correlationIDs := make([]string, 0, len(reasons))
	for correlationID := range reasons {
		correlationIDs = append(correlationIDs, correlationID)
	}
	now := s.clock()
	var rejected []OutboxEntry
	s.settleByOwner(owner, correlationIDs, func(entry *OutboxEntry) {
		entry.Status, entry.DeadLetterCause, entry.SettledAt, entry.LastError = OutboxDeadLetter, ReceiverError, now, reasons[entry.CorrelationID]
		dead := *entry
		dead.ClaimToken, dead.ClaimedUntil = "", time.Time{}
		rejected = append(rejected, dead)
	})
	return rejected, nil
}

// ExpireQueued implements OutboxStore.
func (s *InMemoryOutboxStore) ExpireQueued(_ context.Context, kind, issuer string, createdBefore time.Time, limit int, reason string) ([]OutboxEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock()
	var expired []OutboxEntry
	s.inOrder(func(entry *OutboxEntry) bool {
		if len(expired) >= limit {
			return false
		}
		if entry.Kind == kind && (issuer == "" || entry.Issuer == issuer) && entry.Status.IsQueued() && entry.CreatedAt.Before(createdBefore) &&
			!s.isClaimed(entry, now) {
			entry.Status, entry.DeadLetterCause, entry.SettledAt, entry.LastError = OutboxDeadLetter, PendingMaxAge, now, reason
			entry.ClaimToken, entry.ClaimedUntil = "", time.Time{}
			expired = append(expired, *entry)
		}
		return true
	})
	return expired, nil
}

// Purge implements OutboxStore.
func (s *InMemoryOutboxStore) Purge(_ context.Context, kind, issuer string, status OutboxStatus, before time.Time) (int, error) {
	if !status.IsTerminal() {
		return 0, errors.New("only DELIVERED and DEAD_LETTER entries are purged")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	purged := map[string]bool{}
	s.inOrder(func(entry *OutboxEntry) bool {
		if entry.Kind == kind && (issuer == "" || entry.Issuer == issuer) && entry.Status == status && !entry.SettledAt.IsZero() &&
			entry.SettledAt.Before(before) {
			purged[entry.ID] = true
		}
		return true
	})
	s.remove(purged)
	return len(purged), nil
}

// Requeue implements OutboxStore.
func (s *InMemoryOutboxStore) Requeue(_ context.Context, kind string, ids []string) (int, error) {
	now := s.clock()
	return s.change(func(entry *OutboxEntry) bool {
		return oneOf(ids, entry.ID) && entry.Kind == kind && entry.Status.IsTerminal()
	},
		func(entry *OutboxEntry) {
			entry.Status, entry.Attempts, entry.CreatedAt, entry.NextAttemptAt = OutboxPending, 0, now, now
			entry.SettledAt, entry.LastError, entry.DeadLetterCause, entry.ClaimToken, entry.ClaimedUntil = time.Time{}, "", "", "", time.Time{}
		}), nil
}

// FindByStatus implements OutboxStore.
func (s *InMemoryOutboxStore) FindByStatus(_ context.Context, kind, issuer string, status OutboxStatus, limit int) ([]OutboxEntry, error) {
	return s.list(limit, func(entry *OutboxEntry) bool {
		return entry.Kind == kind && (issuer == "" || entry.Issuer == issuer) && entry.Status == status
	}), nil
}

// Delete implements OutboxStore.
func (s *InMemoryOutboxStore) Delete(_ context.Context, kind string, ids []string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	deleted := map[string]bool{}
	for _, id := range ids {
		if entry := s.entries[id]; entry != nil && entry.Kind == kind {
			deleted[id] = true
		}
	}
	s.remove(deleted)
	return len(deleted), nil
}

// CountByStatus implements OutboxStore.
func (s *InMemoryOutboxStore) CountByStatus(_ context.Context, kind, issuer string) (map[OutboxStatus]int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	counts := map[OutboxStatus]int64{}
	for _, entry := range s.entries {
		if entry.Kind == kind && (issuer == "" || entry.Issuer == issuer) {
			counts[entry.Status]++
		}
	}
	return counts, nil
}
