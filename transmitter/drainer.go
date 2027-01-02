package transmitter

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"
)

// OutboxBackoff says how long to wait after a failed attempt, and after how many attempts to
// give up (SsfOutboxBackoff in Java).
type OutboxBackoff struct {
	// MaxAttempts is how often an entry is tried at most; the failure of the last attempt
	// gives it up.
	MaxAttempts int
	// Delays are how long to wait after the first failed attempt, after the second, and so
	// on; after more failures than there are delays the last one is used.
	Delays []time.Duration
}

// DefaultOutboxBackoff is nine attempts within about 31 hours: an outage of a receiver over
// a night and a working day is waited out, a receiver that is gone is given up after that.
func DefaultOutboxBackoff() OutboxBackoff {
	return OutboxBackoff{MaxAttempts: 9, Delays: []time.Duration{time.Second, 5 * time.Second, 30 * time.Second, 2 * time.Minute,
		10 * time.Minute, time.Hour, 6 * time.Hour, 24 * time.Hour}}
}

// IsExhausted reports whether the attempts made so far, the failed one included, were the last.
func (b OutboxBackoff) IsExhausted(attempts int) bool { return attempts >= b.MaxAttempts }

// DelayAfter is how long to wait before the next attempt, after the attempts made so far, the
// failed one included.
func (b OutboxBackoff) DelayAfter(attempts int) time.Duration {
	return b.Delays[min(max(attempts, 1), len(b.Delays))-1]
}

// MaxRetryDuration is how long an entry that fails every time takes from its first attempt to
// its last. The age entries may reach (OutboxSettings.PendingMaxAge) has to be above this, or
// entries are given up while they still have attempts.
func (b OutboxBackoff) MaxRetryDuration() time.Duration {
	var total time.Duration
	for attempt := 1; attempt < b.MaxAttempts; attempt++ {
		total += b.DelayAfter(attempt)
	}
	return total
}

// OutboxSettings say how the entries of one kind are drained and how long they are kept: one
// for push delivery, one for poll delivery, each with numbers of its own (SsfOutboxSettings in
// Java). Start from DefaultOutboxSettings.
type OutboxSettings struct {
	// Kind is the kind of the entries, OutboxPush or OutboxPoll.
	Kind string
	// Issuer is the issuer whose entries are drained, "" for the entries of every issuer in
	// the store.
	Issuer string
	// BatchSize is how many entries one tick claims at most, 100 by default.
	BatchSize int
	// Backoff says when a failed entry is tried again and when it is given up.
	Backoff OutboxBackoff
	// Interval is how long a started drainer waits between two ticks, 5 seconds by default; 0
	// for one that ticks only when it is woken.
	Interval time.Duration
	// ClaimLease is how long a tick may hold the entries it claimed before another tick may
	// take them, 5 minutes by default. It has to cover the tick budget and the slowest
	// delivery; an entry whose delivery outlives it may be delivered twice.
	ClaimLease time.Duration
	// TickBudget is how long one tick keeps delivering before it hands back what it did not
	// get to, 0 for as long as it takes. The first entry of a tick is delivered whatever the
	// budget.
	TickBudget time.Duration
	// PerOwnerBatchSize is how many entries of one owner a tick takes before those of the
	// next, 0 for the oldest entries whoever owns them.
	PerOwnerBatchSize int
	// DeliveryConcurrency is to how many owners a tick delivers at the same time, 1 by
	// default; the entries of one owner are delivered one after another always.
	DeliveryConcurrency int
	// Parallel says whether several drainers of these entries work at the same time, each on
	// owners of its own, rather than one after another under a lock; see OutboxDrainer.
	Parallel bool
	// PendingMaxAge is how long an entry may wait before it is given up, 3 days by default; 0
	// for ever.
	PendingMaxAge time.Duration
	// DeliveredRetention is how long a delivered entry is kept, an hour by default; 0 for
	// ever.
	DeliveredRetention time.Duration
	// DeadLetterRetention is how long an entry that was given up is kept, counted from when
	// it was given up, 7 days by default; 0 for ever.
	DeadLetterRetention time.Duration
}

// DefaultOutboxSettings are the settings for the entries of a kind, with the defaults.
func DefaultOutboxSettings(kind string) OutboxSettings {
	return OutboxSettings{Kind: kind, BatchSize: 100, Backoff: DefaultOutboxBackoff(), Interval: 5 * time.Second, ClaimLease: 5 * time.Minute,
		DeliveryConcurrency: 1, PendingMaxAge: 72 * time.Hour, DeliveredRetention: time.Hour, DeadLetterRetention: 7 * 24 * time.Hour}
}

// Validate reports what is wrong with the settings.
func (s OutboxSettings) Validate() error {
	switch {
	case s.Kind == "":
		return errors.New("kind must not be empty")
	case s.BatchSize <= 0:
		return errors.New("BatchSize must be positive")
	case s.Backoff.MaxAttempts < 1 || len(s.Backoff.Delays) == 0:
		return errors.New("the backoff needs an attempt and a delay at least")
	case s.ClaimLease <= 0:
		return errors.New("ClaimLease must be positive")
	case s.TickBudget < 0 || (s.TickBudget > 0 && s.TickBudget >= s.ClaimLease):
		return errors.New("TickBudget must be shorter than ClaimLease")
	case s.PerOwnerBatchSize < 0 || s.DeliveryConcurrency < 1:
		return errors.New("PerOwnerBatchSize must not be negative and DeliveryConcurrency at least 1")
	case s.Interval < 0 || s.PendingMaxAge < 0 || s.DeliveredRetention < 0 || s.DeadLetterRetention < 0:
		return errors.New("durations must not be negative")
	}
	for _, delay := range s.Backoff.Delays {
		if delay < 0 {
			return errors.New("the delays of the backoff must not be negative")
		}
	}
	return nil
}

// OutboxOutcome is what became of the delivery of one entry, and with it what the
// OutboxDrainer does with the entry.
type OutboxOutcome int

const (
	// OutcomeDelivered: the destination took it: the entry is delivered.
	OutcomeDelivered OutboxOutcome = iota + 1
	// OutcomeRetry: the attempt failed and another one is worth it: the attempt is counted and
	// the entry is due again after the next step of the backoff, or given up when the attempts
	// are used up.
	OutcomeRetry
	// OutcomeDefer: nothing was tried, or the destination asked for patience (Retry-After):
	// the entry is due again at the time the result names and no attempt is counted. What
	// bounds putting off for ever is the age an entry may reach.
	OutcomeDefer
	// OutcomeDeadLetter: the destination will not take it, now or later: the entry is given up
	// at once.
	OutcomeDeadLetter
	// OutcomeOrphaned: the destination is gone, a stream that was deleted for example: the
	// entry is given up, and counted apart so that entries that are left behind show.
	OutcomeOrphaned
)

// OutboxResult is the result of delivering one entry.
type OutboxResult struct {
	// Outcome is what became of it.
	Outcome OutboxOutcome
	// Message says what went wrong or why it was put off, kept with the entry for whoever
	// operates the transmitter; "" if it was delivered.
	Message string
	// NotBefore is, for OutcomeDefer, from when on the entry is due again; zero for after
	// Delay.
	NotBefore time.Time
	// Delay is, for OutcomeDefer, how long to wait from now, used if NotBefore is zero.
	Delay time.Duration
}

// Delivered is the result of an entry its destination took.
func Delivered() OutboxResult { return OutboxResult{Outcome: OutcomeDelivered} }

// Retry is the result of an attempt that failed and is worth another.
func Retry(message string) OutboxResult { return OutboxResult{Outcome: OutcomeRetry, Message: message} }

// DeferUntil is the result of an entry that is due again at a time, without an attempt.
func DeferUntil(notBefore time.Time, reason string) OutboxResult {
	return OutboxResult{Outcome: OutcomeDefer, Message: reason, NotBefore: notBefore}
}

// DeferFor is the result of an entry that is due again after a while, without an attempt.
func DeferFor(delay time.Duration, reason string) OutboxResult {
	return OutboxResult{Outcome: OutcomeDefer, Message: reason, Delay: delay}
}

// DeadLetter is the result of an entry its destination will not take.
func DeadLetter(message string) OutboxResult {
	return OutboxResult{Outcome: OutcomeDeadLetter, Message: message}
}

// OrphanedEntry is the result of an entry whose destination is gone.
func OrphanedEntry(message string) OutboxResult {
	return OutboxResult{Outcome: OutcomeOrphaned, Message: message}
}

// OutboxDelivery is the second half of delivering an entry, made by
// OutboxDeliveryHandler.Prepare: the call to the destination. It runs while nothing of the
// outbox is locked and may take as long as a destination takes to answer, so everything it
// needs was looked up when it was made. An error counts as Retry.
type OutboxDelivery func(ctx context.Context) (OutboxResult, error)

// Settled is a delivery whose result is known without calling anybody: the destination is gone
// or paused.
func Settled(result OutboxResult) OutboxDelivery {
	return func(context.Context) (OutboxResult, error) { return result, nil }
}

// OutboxDeliveryHandler knows how the entries of one kind reach their destination
// (SsfOutboxDeliveryHandler in Java). The OutboxDrainer knows nothing about destinations: for
// every entry it claimed it asks the handler to prepare the delivery, runs it, and records
// what the result says.
//
// Delivering has two halves so that looking things up and calling the destination can be told
// apart: Prepare reads what the delivery needs, the stream of a SET with its endpoint and
// credentials, and may find that there is nothing to deliver to; the OutboxDelivery makes the
// call and reads nothing any more.
//
// A delivery has to end well within the time a tick may hold an entry
// (OutboxSettings.ClaimLease), by timeouts of its own: one that takes longer may be repeated
// by another tick.
type OutboxDeliveryHandler interface {
	// Kind is the kind of the entries this handler delivers.
	Kind() string
	// Prepare prepares the delivery of an entry, which is held by the tick that asks. An
	// error, and nil, count as Retry.
	Prepare(ctx context.Context, entry OutboxEntry) (OutboxDelivery, error)
}

// OutboxTickSummary is what one tick of a drainer did.
type OutboxTickSummary struct {
	// Kind is the kind of the entries.
	Kind string
	// Ran says whether the tick ran: false if another drainer had the lock, or this one is
	// closed.
	Ran bool
	// Claimed, Delivered, Retried, Deferred, DeadLettered and Released count the entries the
	// tick claimed and what became of them; Released were handed back untouched.
	Claimed, Delivered, Retried, Deferred, DeadLettered, Released int
	// Expired are the entries that were given up for their age, Purged the settled ones that
	// were removed.
	Expired, Purged int
	// Duration is how long the tick took.
	Duration time.Duration
}

// OutboxListener is told what became of the entries of an outbox: an alarm for dead letters,
// for example (SsfOutboxListener in Java). Every function may be nil. They are called on the
// goroutine that delivers; a panic of one is recovered and logged.
type OutboxListener struct {
	// OnDelivered: the destination took the entry.
	OnDelivered func(entry OutboxEntry)
	// OnRetryScheduled: an attempt failed and the entry is tried again at the time.
	OnRetryScheduled func(entry OutboxEntry, nextAttemptAt time.Time, failure string)
	// OnDeferred: the entry was put off until the time, without an attempt.
	OnDeferred func(entry OutboxEntry, notBefore time.Time, reason string)
	// OnDeadLetter: the entry was given up.
	OnDeadLetter func(entry OutboxEntry, cause DeadLetterCause, message string)
	// OnTickEnd: a tick of a drainer ended.
	OnTickEnd func(summary OutboxTickSummary)
}

// OutboxDrainerOptions are what an OutboxDrainer works with.
type OutboxDrainerOptions struct {
	// Handler delivers the entries; nil for a drainer that only does the housekeeping: for
	// entries a receiver fetches (RFC 8936), which nobody pushes.
	Handler OutboxDeliveryHandler
	// Lock keeps two drainers from claiming at the same instant, LocalLock by default.
	Lock Lock
	// Listener is told what became of the entries.
	Listener OutboxListener
	// Execute runs a tick the drainer was woken for; in a goroutine of its own if nil. For an
	// application that has a pool for such work, and for a test that runs the ticks itself.
	Execute func(tick func())
	// Clock tells the time.
	Clock Clock
	// Log is where the drainer logs; discarded if nil.
	Log *slog.Logger
}

// more owners than this that fail in one tick end the tick: a claim names them all
const maxExcludedOwners = 500

// OutboxDrainer drains the entries of one kind from an OutboxStore: claims what is due, has
// the OutboxDeliveryHandler of the kind deliver it, and records what became of each entry
// (SsfOutboxDrainer in Java).
//
// One tick:
//
//  1. Claim. Up to OutboxSettings.BatchSize due entries get the token of the tick and are its
//     for OutboxSettings.ClaimLease. Nothing stays locked after that. The Lock is held around
//     the tick so that two drainers do not claim at the same instant.
//  2. Deliver. For every entry the handler prepares the delivery and the delivery runs. The
//     entries of one owner are delivered one after another, in the order they were queued;
//     with OutboxSettings.DeliveryConcurrency above one, different owners at the same time.
//     After an entry of an owner failed or was put off, the rest of what the tick holds for
//     that owner is handed back: a destination that is down is tried once per tick, not once
//     per entry.
//  3. Record. The result is stored if the entry still carries the token of the tick. If the
//     lease ran out and another tick took the entry, or the entry was held, discarded or
//     requeued meanwhile, the result is dropped.
//  4. Budget. Once OutboxSettings.TickBudget is used up the entries the tick did not get to
//     are handed back. The first entry is delivered whatever the budget, so that every tick
//     gets somewhere.
//  5. Housekeeping. Entries that waited longer than OutboxSettings.PendingMaxAge are given
//     up, and settled entries past their retention are removed.
//
// A node that dies in a tick leaves entries with a token and a lease; when the lease has run
// out they are due again. Delivery is at least once.
//
// With OutboxSettings.Parallel the drainers of several nodes work at the same time and take no
// lock. A tick then goes in rounds: it claims the oldest due entry of each owner that has
// nothing under way, delivers these, and claims again, until nothing is left, the batch size
// is reached or the budget is used up.
//
// Tick runs one tick on the calling goroutine. Wake asks for one in the background, soon, for
// an entry that was just queued. Start adds a tick every OutboxSettings.Interval, for the
// entries that are tried again; Stop ends both and waits.
type OutboxDrainer struct {
	settings OutboxSettings
	store    OutboxStore
	options  OutboxDrainerOptions
	log      *slog.Logger
	lockName string
	holder   string

	// one tick of this drainer at a time
	ticking sync.Mutex
	// inTick says that a tick is running, and again that one was asked for meanwhile, see
	// Wake
	inTick, again atomic.Bool
	requested     atomic.Bool
	mu            sync.Mutex
	running       bool
	draining      bool
	cancel        context.CancelFunc
	ctx           context.Context
	work          sync.WaitGroup
	closed        atomic.Bool
}

// NewOutboxDrainer drains the entries the settings name from the store.
func NewOutboxDrainer(settings OutboxSettings, store OutboxStore, options OutboxDrainerOptions) (*OutboxDrainer, error) {
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	if store == nil {
		return nil, errors.New("store must not be nil")
	}
	if options.Handler != nil && options.Handler.Kind() != settings.Kind {
		return nil, fmt.Errorf("the handler has to be one for the kind %s", settings.Kind)
	}
	if options.Lock == nil {
		options.Lock = LocalLock()
	}
	if options.Clock == nil {
		options.Clock = time.Now
	}
	lockName := "easyssf-outbox:" + settings.Kind
	if settings.Issuer != "" {
		lockName += ":" + settings.Issuer
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &OutboxDrainer{settings: settings, store: store, options: options, log: orDiscard(options.Log), lockName: lockName,
		holder: newID(), ctx: ctx, cancel: cancel}, nil
}

// Settings say what is drained and how.
func (d *OutboxDrainer) Settings() OutboxSettings { return d.settings }

// Start starts ticking every OutboxSettings.Interval, until Stop; does nothing for settings
// without one, and when called again.
func (d *OutboxDrainer) Start() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.settings.Interval <= 0 || d.running || d.closed.Load() {
		return
	}
	d.running = true
	d.work.Add(1)
	go func() {
		defer d.work.Done()
		ticker := time.NewTicker(d.settings.Interval)
		defer ticker.Stop()
		for {
			select {
			case <-d.ctx.Done():
				return
			case <-ticker.C:
				d.Wake()
			}
		}
	}()
}

// Wake asks for a tick in the background, soon: something was queued or became due. Several
// calls while a tick runs make one more tick. With OutboxDrainerOptions.Execute the tick is
// the executor's to run, and to wait for when the drainer stops; it does not wait for a tick
// that is running, which is followed by another.
func (d *OutboxDrainer) Wake() {
	if d.closed.Load() {
		return
	}
	if execute := d.options.Execute; execute != nil {
		// a tick that is running is not waited for, and the executor is not asked while it
		// runs: that tick may be the one that wakes, through a handler that changes what
		// waits for a stream, and an executor may run a tick where it is asked for. The tick
		// that is running is followed by another. It is looked at once more, as it may have
		// ended meanwhile without having seen the request
		if d.inTick.Load() {
			d.again.Store(true)
			if d.inTick.Load() {
				return
			}
		}
		execute(func() {
			// with the ticks that were asked for meanwhile, here and not through the
			// executor, which may still be running this
			for again := true; again && !d.closed.Load(); again = d.again.Swap(false) {
				d.once(d.ctx)
			}
		})
		return
	}
	d.requested.Store(true)
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.draining || d.closed.Load() {
		// the goroutine that drains looks at the request when its tick is done
		return
	}
	d.draining = true
	d.work.Add(1)
	go func() {
		defer d.work.Done()
		for {
			if d.requested.Swap(false) && !d.closed.Load() {
				d.Tick(d.ctx)
				continue
			}
			d.mu.Lock()
			if !d.requested.Load() || d.closed.Load() {
				d.draining = false
				d.mu.Unlock()
				return
			}
			d.mu.Unlock()
		}
	}()
}

// Stop stops ticking and waits for a tick that is under way, as long as ctx allows. What waits
// stays in the outbox.
func (d *OutboxDrainer) Stop(ctx context.Context) {
	d.closed.Store(true)
	d.cancel()
	done := make(chan struct{})
	go func() { d.work.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// Tick runs one tick on the calling goroutine, after one that is running, and says what it
// did.
func (d *OutboxDrainer) Tick(ctx context.Context) OutboxTickSummary {
	summary := d.once(ctx)
	d.followUp()
	return summary
}

// once is one tick, after one that is running.
func (d *OutboxDrainer) once(ctx context.Context) OutboxTickSummary {
	d.ticking.Lock()
	defer d.ticking.Unlock()
	d.inTick.Store(true)
	defer d.inTick.Store(false)
	return d.tick(ctx)
}

// followUp has another tick run if one was asked for while a tick was running, see Wake.
func (d *OutboxDrainer) followUp() {
	if d.again.Swap(false) && !d.closed.Load() {
		d.Wake()
	}
}

// tick is one tick, for whoever holds d.ticking.
func (d *OutboxDrainer) tick(ctx context.Context) OutboxTickSummary {
	summary := OutboxTickSummary{Kind: d.settings.Kind}
	if d.closed.Load() {
		return summary
	}
	if !d.settings.Parallel {
		acquired, err := d.options.Lock.TryAcquire(ctx, d.lockName, d.holder, d.settings.ClaimLease)
		if err != nil {
			d.log.Warn("Draining the outbox failed", "kind", d.settings.Kind, "error", reasonOf(err))
		}
		if err != nil || !acquired {
			return summary
		}
		defer func() { _ = d.options.Lock.Release(context.WithoutCancel(ctx), d.lockName, d.holder) }()
	}
	started := d.options.Clock()
	summary.Ran = true
	counters := &tickCounters{}
	if d.options.Handler != nil {
		var err error
		if d.settings.Parallel {
			err = d.deliverInRounds(ctx, counters)
		} else {
			err = d.deliverBatch(ctx, counters)
		}
		if err != nil {
			d.log.Warn("Draining the outbox failed", "kind", d.settings.Kind, "error", reasonOf(err))
		}
	}
	summary.Expired, summary.Purged = d.expire(ctx), d.purge(ctx)
	summary.Claimed, summary.Delivered, summary.Retried = int(counters.claimed.Load()), int(counters.delivered.Load()), int(counters.retried.Load())
	summary.Deferred, summary.DeadLettered, summary.Released = int(counters.deferred.Load()), int(counters.deadLettered.Load()), int(counters.released.Load())
	summary.Duration = d.options.Clock().Sub(started)
	if d.options.Listener.OnTickEnd != nil {
		d.tell(func() { d.options.Listener.OnTickEnd(summary) })
	}
	return summary
}

type tickCounters struct {
	claimed, delivered, retried, deferred, deadLettered, released atomic.Int64
}

func (d *OutboxDrainer) deadline() time.Time {
	if d.settings.TickBudget <= 0 {
		return time.Time{}
	}
	return d.options.Clock().Add(d.settings.TickBudget)
}

// deliverInRounds is the tick of a drainer that works next to others: round after round, the
// oldest due entry of each owner.
func (d *OutboxDrainer) deliverInRounds(ctx context.Context, counters *tickCounters) error {
	token, deadline := newID(), d.deadline()
	var first atomic.Bool
	first.Store(true)
	// the owners a delivery failed for or was put off: once per tick is enough
	var mu sync.Mutex
	var tried []OutboxOwner
	for remaining := d.settings.BatchSize; remaining > 0 && !d.closed.Load() && len(tried) < maxExcludedOwners &&
		(first.Load() || deadline.IsZero() || d.options.Clock().Before(deadline)); {
		heads, err := d.store.ClaimDue(ctx, OutboxClaim{Kind: d.settings.Kind, Issuer: d.settings.Issuer, Token: token, Lease: d.settings.ClaimLease,
			Limit: remaining, HeadsOnly: true, ExcludedOwners: tried})
		if err != nil || len(heads) == 0 {
			return err
		}
		counters.claimed.Add(int64(len(heads)))
		remaining -= len(heads)
		owners := make([][]OutboxEntry, 0, len(heads))
		for _, head := range heads {
			owners = append(owners, []OutboxEntry{head})
		}
		d.inParallel(owners, func(entries []OutboxEntry) {
			if d.deliverOwner(ctx, entries, token, deadline, &first, counters) {
				mu.Lock()
				tried = append(tried, entries[0].OwnedBy())
				mu.Unlock()
			}
		})
	}
	return nil
}

func (d *OutboxDrainer) deliverBatch(ctx context.Context, counters *tickCounters) error {
	token := newID()
	claimed, err := d.store.ClaimDue(ctx, OutboxClaim{Kind: d.settings.Kind, Issuer: d.settings.Issuer, Token: token, Lease: d.settings.ClaimLease,
		Limit: d.settings.BatchSize, PerOwnerLimit: d.settings.PerOwnerBatchSize})
	if err != nil || len(claimed) == 0 {
		return err
	}
	counters.claimed.Store(int64(len(claimed)))
	var order []OutboxOwner
	byOwner := map[OutboxOwner][]OutboxEntry{}
	for _, entry := range claimed {
		owner := entry.OwnedBy()
		if byOwner[owner] == nil {
			order = append(order, owner)
		}
		byOwner[owner] = append(byOwner[owner], entry)
	}
	owners := make([][]OutboxEntry, 0, len(order))
	for _, owner := range order {
		owners = append(owners, byOwner[owner])
	}
	// the budget starts when the claim has returned
	deadline := d.deadline()
	var first atomic.Bool
	first.Store(true)
	d.inParallel(owners, func(entries []OutboxEntry) { d.deliverOwner(ctx, entries, token, deadline, &first, counters) })
	return nil
}

// inParallel delivers to several owners, to as many at the same time as the settings allow,
// and waits for every delivery, so that the tick does not give its lock back while one is
// under way.
func (d *OutboxDrainer) inParallel(owners [][]OutboxEntry, deliver func(entries []OutboxEntry)) {
	workers := min(d.settings.DeliveryConcurrency, len(owners))
	if workers <= 1 {
		for _, entries := range owners {
			deliver(entries)
		}
		return
	}
	permits := make(chan struct{}, workers)
	var delivering sync.WaitGroup
	for _, entries := range owners {
		permits <- struct{}{}
		delivering.Add(1)
		go func() {
			defer delivering.Done()
			defer func() { <-permits }()
			deliver(entries)
		}()
	}
	delivering.Wait()
}

// deliverOwner delivers what the tick holds for one owner, in order. It reports whether a
// delivery failed or was put off, after which the owner is left alone for the rest of the
// tick.
func (d *OutboxDrainer) deliverOwner(ctx context.Context, entries []OutboxEntry, token string, deadline time.Time, first *atomic.Bool,
	counters *tickCounters) bool {
	var untouched []string
	stopped := false
	for _, entry := range entries {
		isFirst := first.CompareAndSwap(true, false)
		if stopped || ctx.Err() != nil || (!isFirst && !deadline.IsZero() && !d.options.Clock().Before(deadline)) {
			untouched = append(untouched, entry.ID)
			continue
		}
		// read anew: the entry may have been held, discarded or taken meanwhile
		current, err := d.store.FindClaimed(ctx, entry.ID, token)
		if err != nil {
			d.log.Warn("Could not read an entry of the outbox", "entry", entry.ID, "error", reasonOf(err))
			stopped = true
			untouched = append(untouched, entry.ID)
			continue
		}
		if current == nil {
			continue
		}
		stopped = !d.record(ctx, *current, token, d.execute(ctx, *current), counters)
	}
	if len(untouched) > 0 {
		released, err := d.store.ReleaseClaims(context.WithoutCancel(ctx), untouched, token)
		if err != nil {
			d.log.Warn("Could not hand entries of the outbox back", "error", reasonOf(err))
		}
		counters.released.Add(int64(released))
	}
	return stopped
}

func (d *OutboxDrainer) execute(ctx context.Context, entry OutboxEntry) (result OutboxResult) {
	defer func() {
		if recovered := recover(); recovered != nil {
			d.log.Warn("Delivering an entry of the outbox panicked", "entry", entry.ID, "kind", entry.Kind, "correlation_id", entry.CorrelationID)
			// by its type as well: a handler may panic with the error of what it called
			result = Retry(fmt.Sprintf("panic: %T", recovered))
		}
	}()
	delivery, err := d.options.Handler.Prepare(ctx, entry)
	if err == nil && delivery == nil {
		return Retry("the handler prepared no delivery")
	}
	if err == nil {
		result, err = delivery(ctx)
	}
	if err != nil {
		// by its type, whatever the type, in the log and with the entry: the message of a
		// handler or of what it calls is text of somebody else, and may name where it delivers
		// to. A handler says what went wrong with its result
		d.log.Warn("Delivering an entry of the outbox failed", "entry", entry.ID, "kind", entry.Kind, "correlation_id", entry.CorrelationID, "error", typeOf(err))
		return Retry(typeOf(err))
	}
	if result.Outcome == 0 {
		return Retry("the delivery had no result")
	}
	return result
}

// record stores what became of an entry. It reports whether the next entry of the same owner
// is worth trying in this tick.
func (d *OutboxDrainer) record(ctx context.Context, entry OutboxEntry, token string, result OutboxResult, counters *tickCounters) bool {
	// recorded also when the tick is being stopped: the destination has the entry, or not
	ctx = context.WithoutCancel(ctx)
	now := d.options.Clock()
	failed := func(err error) {
		if err != nil {
			d.log.Warn("Could not record what became of an entry of the outbox", "entry", entry.ID, "error", reasonOf(err))
		}
	}
	switch result.Outcome {
	case OutcomeDelivered:
		delivered, err := d.store.MarkDelivered(ctx, entry.ID, token)
		failed(err)
		if delivered != nil {
			counters.delivered.Add(1)
			d.log.Debug("Delivered an entry of the outbox", "entry", entry.ID, "kind", entry.Kind, "correlation_id", entry.CorrelationID)
			if d.options.Listener.OnDelivered != nil {
				d.tell(func() { d.options.Listener.OnDelivered(*delivered) })
			}
		}
		return err == nil
	case OutcomeRetry:
		attempts := entry.Attempts + 1
		if d.settings.Backoff.IsExhausted(attempts) {
			d.deadLetter(ctx, entry, token, result.Message, true, AttemptsExhausted, counters)
			return false
		}
		nextAttemptAt := now.Add(d.settings.Backoff.DelayAfter(attempts))
		retried, err := d.store.RecordFailure(ctx, entry.ID, token, nextAttemptAt, result.Message)
		failed(err)
		if retried != nil {
			counters.retried.Add(1)
			d.log.Debug("An entry of the outbox failed and is tried again", "entry", entry.ID, "attempts", attempts, "next_attempt_at", nextAttemptAt)
			if d.options.Listener.OnRetryScheduled != nil {
				d.tell(func() { d.options.Listener.OnRetryScheduled(*retried, nextAttemptAt, result.Message) })
			}
		}
		return false
	case OutcomeDefer:
		notBefore := result.NotBefore
		if notBefore.IsZero() {
			notBefore = now.Add(max(result.Delay, 0))
		}
		deferred, err := d.store.Defer(ctx, entry.ID, token, notBefore, result.Message)
		failed(err)
		if deferred != nil {
			counters.deferred.Add(1)
			d.log.Debug("An entry of the outbox is put off", "entry", entry.ID, "not_before", notBefore)
			if d.options.Listener.OnDeferred != nil {
				d.tell(func() { d.options.Listener.OnDeferred(*deferred, notBefore, result.Message) })
			}
		}
		return false
	case OutcomeDeadLetter:
		d.deadLetter(ctx, entry, token, result.Message, true, RefusedByHandler, counters)
		return true
	default:
		d.deadLetter(ctx, entry, token, result.Message, false, Orphaned, counters)
		return true
	}
}

func (d *OutboxDrainer) deadLetter(ctx context.Context, entry OutboxEntry, token, message string, attempted bool, cause DeadLetterCause,
	counters *tickCounters) {
	dead, err := d.store.MarkDeadLetter(ctx, entry.ID, token, message, attempted, cause)
	if err != nil {
		d.log.Warn("Could not record what became of an entry of the outbox", "entry", entry.ID, "error", reasonOf(err))
	}
	if dead != nil {
		counters.deadLettered.Add(1)
		d.told(*dead, cause, message)
	}
}

func (d *OutboxDrainer) told(dead OutboxEntry, cause DeadLetterCause, message string) {
	// what a destination answered may be in the message: not above DEBUG
	d.log.Warn("Gave up an entry of the outbox", "entry", dead.ID, "kind", dead.Kind, "correlation_id", dead.CorrelationID, "owner", dead.Owner, "cause", cause)
	d.log.Debug("An entry of the outbox was given up", "entry", dead.ID, "message", message)
	if d.options.Listener.OnDeadLetter != nil {
		d.tell(func() { d.options.Listener.OnDeadLetter(dead, cause, message) })
	}
}

func (d *OutboxDrainer) expire(ctx context.Context) int {
	if d.settings.PendingMaxAge <= 0 {
		return 0
	}
	reason := "waited longer than " + d.settings.PendingMaxAge.String()
	expired, err := d.store.ExpireQueued(ctx, d.settings.Kind, d.settings.Issuer, d.options.Clock().Add(-d.settings.PendingMaxAge), d.settings.BatchSize, reason)
	if err != nil {
		d.log.Warn("Could not give up the entries of the outbox that waited too long", "kind", d.settings.Kind, "error", reasonOf(err))
	}
	for _, dead := range expired {
		d.told(dead, PendingMaxAge, reason)
	}
	return len(expired)
}

func (d *OutboxDrainer) purge(ctx context.Context) int {
	purged, now := 0, d.options.Clock()
	for status, retention := range map[OutboxStatus]time.Duration{OutboxDelivered: d.settings.DeliveredRetention, OutboxDeadLetter: d.settings.DeadLetterRetention} {
		if retention <= 0 {
			continue
		}
		removed, err := d.store.Purge(ctx, d.settings.Kind, d.settings.Issuer, status, now.Add(-retention))
		if err != nil {
			d.log.Warn("Could not remove settled entries of the outbox", "kind", d.settings.Kind, "error", reasonOf(err))
		}
		purged += removed
	}
	return purged
}

func (d *OutboxDrainer) tell(call func()) {
	defer func() {
		if recovered := recover(); recovered != nil {
			d.log.Warn("A listener of the outbox panicked", "panic", recovered)
		}
	}()
	call()
}
