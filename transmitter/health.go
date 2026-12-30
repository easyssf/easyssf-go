package transmitter

import (
	"context"
	"errors"
	"sync"
	"time"
)

// DefaultOutboxHealthMaxAge is for how long an OutboxHealth gives its answer again without
// asking the outbox, by default.
const DefaultOutboxHealthMaxAge = 10 * time.Second

// OutboxHealth tells whether the outbox of a transmitter can be reached, for the health check
// of an application: a transmitter whose outbox is a database queues and delivers nothing
// while that database is away (SsfOutboxHealth in Java).
//
// The check looks one entry up by its identifier, which is cheap, and its answer is kept for
// ten seconds by default: a health endpoint that is asked every second by a load balancer and
// an orchestrator does not ask the database every time. Safe for concurrent use.
type OutboxHealth struct {
	outbox OutboxStore
	maxAge time.Duration

	mu      sync.Mutex
	checked bool
	at      time.Time
	failure error
}

// NewOutboxHealth checks the outbox. maxAge is for how long an answer is given again without
// asking the outbox: DefaultOutboxHealthMaxAge if 0, negative to ask every time.
func NewOutboxHealth(outbox OutboxStore, maxAge time.Duration) (*OutboxHealth, error) {
	if outbox == nil {
		return nil, errors.New("outbox must not be nil")
	}
	if maxAge == 0 {
		maxAge = DefaultOutboxHealthMaxAge
	}
	return &OutboxHealth{outbox: outbox, maxAge: maxAge}, nil
}

// Failure is why the outbox cannot be reached, nil if it can.
func (h *OutboxHealth) Failure(ctx context.Context) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	// by the monotonic clock of the process, which a clock that is set does not move
	if h.checked && h.maxAge > 0 && time.Since(h.at) < h.maxAge {
		return h.failure
	}
	// the identifier that is looked up; no entry has it
	_, err := h.outbox.FindByID(ctx, "health")
	h.checked, h.at, h.failure = true, time.Now(), err
	return err
}

// Health tells whether the outbox of this transmitter can be reached: one OutboxHealth for
// the transmitter, with DefaultOutboxHealthMaxAge.
func (t *Transmitter) Health() *OutboxHealth {
	t.healthOnce.Do(func() { t.health, _ = NewOutboxHealth(t.options.OutboxStore, 0) })
	return t.health
}
