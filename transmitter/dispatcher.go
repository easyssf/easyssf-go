package transmitter

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/ssf/eventtypes"
)

// SETDelivery takes the signed SETs of a transmitter and sees that they reach their receivers
// (SsfSetDelivery in Java). The Dispatcher decides which stream gets an event and signs a SET
// for it; from there on it is this.
//
// The default is OutboxDelivery: an outbox the SETs are pushed from (RFC 8935) and fetched
// from (RFC 8936). An application replaces it to deliver through what it has: a topic of a
// message broker with the receiver as its key and consumers that push with a SETPusher, for
// example.
//
// A replacement keeps three promises of the specification: a paused stream keeps its events
// and a disabled one does not get any (SSF 1.0, section 8.1.2), and nothing is delivered to a
// stream that was deleted. It hears about each through StreamChanged and StreamDeleted; one
// that looks at the stream when it delivers needs neither.
type SETDelivery interface {
	// Deliver takes a SET for a stream. A paused stream gets the SET when it is enabled again,
	// and a disabled one is not called for, with one exception: a SET about the stream itself,
	// the stream updated event, which tells the receiver of the status (SSF 1.0, section
	// 8.1.5), is delivered whatever the status. eventType is a URI, encodedSET the SET in JWS
	// compact serialization, delay how long to wait before the SET is pushed, 0 for not at
	// all. It reports whether the SET was taken: false if the stream had a SET with this jti
	// already, as it has when the same event is published twice at the same moment under one
	// idempotency key. A delivery that cannot tell says true.
	Deliver(ctx context.Context, stream *EventStream, jti, eventType, encodedSET string, delay time.Duration) (taken bool, err error)
	// HasTaken reports whether a SET was taken for a stream before, delivered or not: asked
	// for an event that is published under an idempotency key, so that the SET it was the
	// first time is not signed again only to be dropped. A delivery that does not remember
	// says no; it is then handed the same SET again.
	HasTaken(ctx context.Context, stream *EventStream, jti string) (bool, error)
	// StreamChanged says that the status or the delivery of a stream changed: it was paused,
	// enabled, disabled, or is pushed to where it was polled. stream is the stream as it is
	// now.
	StreamChanged(ctx context.Context, stream *EventStream) error
	// StreamDeleted says that a stream was deleted: what waits for it is not delivered any
	// more. stream is the stream as it was.
	StreamDeleted(ctx context.Context, stream *EventStream) error
}

// SETSigner signs Security Event Tokens (RFC 8417) and publishes the keys a receiver verifies
// them with (SsfSetSigner in Java). An implementation may hold its key in a key management
// service or a hardware security module; KeySigner holds it in memory.
type SETSigner interface {
	// Sign is the SET with the claims in JWS compact serialization, with the typ header
	// secevent+jwt (RFC 8417, section 2.3).
	Sign(ctx context.Context, claims ssf.Claims) (string, error)
	// JWKSet is the JWK Set (RFC 7517, section 5) with the public keys of this signer,
	// published at the jwks_uri of the transmitter metadata, as JSON.
	JWKSet(ctx context.Context) ([]byte, error)
}

const (
	// how long a publisher waits itself for a change of the streams that is under way, before
	// it leaves the stream to be put right behind it
	dispatchLockWait = 2 * time.Second
	// how long what puts streams right waits before it asks for the lock again
	reconcilePause = 200 * time.Millisecond
)

// DispatcherOptions are what a Dispatcher works with.
type DispatcherOptions struct {
	// StreamStore is where the streams are kept, the one of the StreamService.
	StreamStore StreamStore
	// SubjectStore is where the subject registrations are kept, the one of the StreamService.
	SubjectStore StreamSubjectStore
	// Delivery sees that the SETs reach their receivers.
	Delivery SETDelivery
	// RegisteredSubjectsOnly says whether a stream gets the events of the subjects registered
	// with it only (default_subjects NONE); otherwise it gets all but the ones its receiver
	// removed.
	RegisteredSubjectsOnly bool
	// EventFilter says whether an event about a subject is one for a stream at all; every
	// event is if nil.
	EventFilter StreamEventFilter
	// MaxSETSize is how large a SET may be once it is signed, in bytes; DefaultMaxSETSize if 0.
	MaxSETSize int
	// Lock is the lock the stream service changes the streams under, LocalLock by default.
	Lock Lock
	// StatusIndependent gives the event types a stream gets also while it is disabled; the
	// stream updated event if nil.
	StatusIndependent StatusIndependentEventTypes
	// Clock tells the time, for the iat of the SETs.
	Clock Clock
	// NewID makes the jti of a SET, unique for the issuer (RFC 8417, section 2.2); a random
	// UUID by default.
	NewID func() string
	// NewTransactionID makes the txn of the SETs of one event (RFC 8417, section 2.2; SSF
	// 1.0, section 4.1.9), asked once for every event that is published and once for every
	// event about a stream; NewID by default. "" sends none. An application that has an
	// identifier of its own for what happened, a request or trace identifier, returns it.
	NewTransactionID func() string
	// SubjectMapper says how a receiver knows the subject of an event, and EventMapper what
	// its payload is for a receiver; as the application published them if nil. Neither is
	// asked for an event that is dispatched to one stream, an event about the stream itself.
	SubjectMapper SubjectMapper
	EventMapper   EventMapper
	// SubjectMatcher names the subjects that stand for the subject of an event, none if nil.
	SubjectMatcher SubjectMatcher
	// ReceiverRegistrations is where a mapper finds the registration of a receiver, nowhere
	// if nil.
	ReceiverRegistrations ReceiverRegistrationStore
	// Profile gives the version of the protocol the receiver of a stream speaks: a SET for a
	// receiver of ssf.ProfileSSECAEP has the shape of the drafts before SSF 1.0. SSF 1.0 for
	// every stream if nil.
	Profile func(ctx context.Context, stream *EventStream) (ssf.Profile, error)
	// Observations lets a tracer see the publication of an event; NoopObservations if nil.
	Observations Observations
	// Metrics is told of the SETs that are queued and of the streams that get none;
	// NoopMetrics if nil.
	Metrics Metrics
	// Log is where the dispatcher logs; discarded if nil.
	Log *slog.Logger
}

// Dispatcher gets an event of a transmitter to the streams it is for: decides which streams
// those are, makes a signed SET for each of them and hands it to the SETDelivery, which sees
// that it reaches the receiver (SsfEventDispatcher in Java).
//
// A stream gets an event when it is not disabled, delivers the event type, is not ruled out by
// what its receiver registered about the subject (SSF 1.0, section 8.1.3) and the
// StreamEventFilter of the application accepts it. A paused stream gets the SET as well; the
// delivery holds it until the stream is enabled.
type Dispatcher struct {
	issuer  string
	signer  SETSigner
	options DispatcherOptions
	log     *slog.Logger

	mu          sync.Mutex
	unsettled   map[unsettledKey]*EventStream
	reconciling bool
	closed      chan struct{}
	closeOnce   sync.Once
	background  sync.WaitGroup
}

// what a SET was queued for: a stream as it was then
type unsettledKey struct {
	streamID, status string
	push, whatever   bool
}

// NewDispatcher dispatches the events of the transmitter with the issuer; signer signs the
// SETs. It fails without stores or a delivery.
func NewDispatcher(issuer string, signer SETSigner, options DispatcherOptions) (*Dispatcher, error) {
	if strings.TrimSpace(issuer) == "" || signer == nil {
		return nil, errors.New("a dispatcher needs an issuer and a signer")
	}
	if options.StreamStore == nil || options.SubjectStore == nil || options.Delivery == nil {
		return nil, errors.New("a dispatcher needs a stream store, a subject store and a delivery")
	}
	if options.MaxSETSize <= 0 {
		options.MaxSETSize = DefaultMaxSETSize
	}
	if options.Lock == nil {
		options.Lock = LocalLock()
	}
	if options.Clock == nil {
		options.Clock = time.Now
	}
	if options.NewID == nil {
		options.NewID = newID
	}
	if options.NewTransactionID == nil {
		options.NewTransactionID = options.NewID
	}
	options.Metrics = orNoMetrics(options.Metrics)
	options.Observations = orNoObservations(options.Observations)
	return &Dispatcher{issuer: issuer, signer: signer, options: options, log: orDiscard(options.Log),
		unsettled: map[unsettledKey]*EventStream{}, closed: make(chan struct{})}, nil
}

// Publication is what is said of an event besides its type, subject and payload when it is
// published.
type Publication struct {
	// IdempotencyKey names the event for this transmitter, the same whenever the same event
	// is published; "" for an event that is published once. The SET of a stream gets a jti
	// made of that key, the event type and the stream, so the same event is the same SET
	// every time: the outbox takes it once, for as long as it keeps the entry. A receiver that
	// is handed it again later, or by a delivery that is no outbox, is handed a SET it had
	// before, which a transmitter may do (RFC 8935, section 2; RFC 8936, section 2.4) and a
	// receiver tells by the jti (RFC 8417, section 2.2).
	IdempotencyKey string
	// TransactionID is the txn of the SETs: the same as the SETs of other events that came of
	// the same occurrence (RFC 8417, section 2.2); "" for one the transmitter makes.
	TransactionID string
}

// Publish dispatches an event to every stream of the transmitter it is for. Each gets a SET of
// its own, with the audience of the stream; all carry one txn. eventType is an alias or a URI,
// payload may be nil. It returns the jtis of the SETs of the event, none if the event is for
// no stream.
func (d *Dispatcher) Publish(ctx context.Context, eventType string, subject *ssf.Subject, payload ssf.Claims, publication Publication) ([]string, error) {
	if strings.TrimSpace(eventType) == "" {
		return nil, errors.New("eventType must not be empty")
	}
	if subject == nil || subject.IsEmpty() {
		return nil, errors.New("subject must not be empty")
	}
	resolved := eventtypes.Resolve(eventType)
	var jtis []string
	err := d.options.Observations.Publish(ctx, d.issuer, resolved, func(ctx context.Context) (err error) {
		jtis, err = d.publish(ctx, resolved, subject, payload, publication)
		return err
	})
	return jtis, err
}

func (d *Dispatcher) publish(ctx context.Context, resolved string, subject *ssf.Subject, payload ssf.Claims, publication Publication) ([]string, error) {
	txn := publication.TransactionID
	if txn == "" {
		txn = d.options.NewTransactionID()
	}
	streams, err := d.streamsFor(ctx, resolved, subject)
	if err != nil {
		return nil, err
	}
	if payload == nil {
		payload = ssf.Claims{}
	}
	jtis := make([]string, 0, len(streams))
	for _, stream := range streams {
		// the subject as this receiver knows it, and what the event says besides, as this
		// receiver gets it
		subjectID, mapped, suppressed, err := d.mapped(ctx, stream, resolved, subject, payload)
		if err != nil {
			return jtis, err
		}
		if suppressed != "" {
			d.options.Metrics.EventSuppressed(d.issuer, stream.Receiver, suppressed)
			continue
		}
		jti := ""
		if publication.IdempotencyKey != "" {
			jti = idempotentJTI(stream.StreamID(), resolved, publication.IdempotencyKey)
			taken, err := d.options.Delivery.HasTaken(ctx, stream, jti)
			if err != nil {
				return jtis, err
			}
			if taken {
				// the SET it was the first time: nothing to sign, and no second event
				d.options.Metrics.EventSuppressed(d.issuer, stream.Receiver, SuppressedDuplicate)
				jtis = append(jtis, jti)
				continue
			}
		}
		queued, err := d.enqueue(ctx, stream, resolved, subjectID, mapped, txn, jti, 0)
		if err != nil {
			return jtis, err
		}
		jtis = append(jtis, queued)
	}
	d.log.Debug("event queued", "event", eventtypes.AliasOf(resolved), "streams", len(jtis))
	return jtis, nil
}

// mapped is the subject and the payload of an event as the receiver of a stream gets them, or
// why it gets no SET: the SubjectMapper returned no subject for it, or the EventMapper no
// payload.
func (d *Dispatcher) mapped(ctx context.Context, stream *EventStream, eventType string, subject *ssf.Subject, payload ssf.Claims) (
	subjectID, event ssf.Claims, suppressed SuppressReason, err error) {
	if d.options.SubjectMapper == nil && d.options.EventMapper == nil {
		return subject.Raw(), payload, "", nil
	}
	var registration func(ctx context.Context) (*ReceiverRegistration, error)
	if store := d.options.ReceiverRegistrations; store != nil {
		registration = func(ctx context.Context) (*ReceiverRegistration, error) {
			return store.FindByName(ctx, d.issuer, stream.Receiver)
		}
	}
	of := NewMappingContext(stream, eventType, subject, registration, d.options.SubjectMapper)
	if subjectID, err = of.ToReceiver(ctx, subject); err != nil {
		return nil, nil, "", err
	}
	if len(subjectID) == 0 {
		return nil, nil, SuppressedSubject, nil
	}
	event = payload
	if d.options.EventMapper != nil {
		if event, err = d.options.EventMapper(ctx, of, payload); err != nil {
			return nil, nil, "", err
		}
		if event == nil {
			return nil, nil, SuppressedFilter, nil
		}
	}
	return subjectID, event, "", nil
}

// Dispatch implements StreamDispatch: an event to one stream, whatever its receiver registered
// and whatever the filter says.
func (d *Dispatcher) Dispatch(ctx context.Context, stream *EventStream, eventType string, subjectID, payload ssf.Claims, delay time.Duration) (string, error) {
	resolved := eventtypes.Resolve(eventType)
	// a disabled stream gets nothing, but for the event that says it was disabled and a
	// verification event that is sent whatever the status
	if stream.IsDisabled() {
		types, err := d.options.StatusIndependent.of(ctx, stream)
		if err != nil {
			return "", err
		}
		if !oneOf(types, resolved) {
			return "", nil
		}
	}
	if resolved == eventtypes.SSFStreamVerification {
		d.options.Metrics.VerificationRequested(d.issuer, stream.Receiver)
	}
	return d.enqueue(ctx, stream, resolved, subjectID, payload, d.options.NewTransactionID(), "", delay)
}

// StreamChanged implements StreamDispatch: the delivery is told that the status or the
// delivery of a stream changed: what waits for a paused stream is held, for an enabled one
// delivered, and for a disabled one dropped, as a disabled stream does not keep events for
// later (SSF 1.0, section 8.1.2).
func (d *Dispatcher) StreamChanged(ctx context.Context, stream *EventStream) error {
	return d.options.Delivery.StreamChanged(ctx, stream)
}

// StreamDeleted implements StreamDispatch: what waits for the stream is dropped.
func (d *Dispatcher) StreamDeleted(ctx context.Context, stream *EventStream) error {
	return d.options.Delivery.StreamDeleted(ctx, stream)
}

// Close stops what the dispatcher does in the background and waits for it. What waits for
// delivery stays where it is kept.
func (d *Dispatcher) Close() {
	d.closeOnce.Do(func() { close(d.closed) })
	d.background.Wait()
}

// streamsFor are the streams an event about a subject is for; eventType is a URI.
func (d *Dispatcher) streamsFor(ctx context.Context, eventType string, subject *ssf.Subject) ([]*EventStream, error) {
	// SSF 1.0, section 7.1: a stream gets the events of the subjects it follows, or of all but
	// the ones its receiver removed; either is found from the subject
	kind := Excluded
	if d.options.RegisteredSubjectsOnly {
		kind = Followed
	}
	matching := MatchingSubjects(subject)
	// and what the application says stands for the subject
	if d.options.SubjectMatcher != nil {
		matching = append(matching, d.options.SubjectMatcher(subject)...)
	}
	registered, err := d.options.SubjectStore.FindStreams(ctx, d.issuer, matching, kind)
	if err != nil {
		return nil, err
	}
	all, err := d.options.StreamStore.FindAll(ctx, d.issuer)
	if err != nil {
		return nil, err
	}
	var streams []*EventStream
	for _, stream := range all {
		suppressed := SuppressReason("")
		switch {
		case stream.IsDisabled():
			suppressed = SuppressedStreamDisabled
		case !stream.Delivers(eventType):
			suppressed = SuppressedEventNotRequested
		case registered[stream.StreamID()] != d.options.RegisteredSubjectsOnly:
			suppressed = SuppressedSubject
		case d.options.EventFilter != nil && !d.options.EventFilter(stream, eventType, subject):
			suppressed = SuppressedFilter
		}
		if suppressed != "" {
			d.options.Metrics.EventSuppressed(d.issuer, stream.Receiver, suppressed)
			continue
		}
		streams = append(streams, stream)
	}
	return streams, nil
}

func (d *Dispatcher) enqueue(ctx context.Context, stream *EventStream, eventType string, subjectID, payload ssf.Claims, txn, jti string,
	delay time.Duration) (string, error) {
	if jti == "" {
		jti = d.options.NewID()
	}
	event := ssf.Claims{}
	for name, value := range payload {
		event[name] = value
	}
	profile := ssf.ProfileSSF1_0
	if d.options.Profile != nil {
		var err error
		if profile, err = d.options.Profile(ctx, stream); err != nil {
			return "", err
		}
	}
	// RFC 7519, section 2: a NumericDate is in seconds
	issuedAt := d.options.Clock().Truncate(time.Second)
	var claims ssf.Claims
	if profile == ssf.ProfileSSECAEP {
		claims = legacySET(d.issuer, jti, issuedAt, stream.Configuration.Audience(), eventType, event, subjectID)
	} else {
		builder := ssf.NewSET(d.issuer).JTI(jti).IssuedAt(issuedAt).Subject(subjectID).Event(eventType, event)
		if audience := stream.Configuration.Audience(); len(audience) > 0 {
			builder.Audience(audience...)
		}
		if txn != "" {
			builder.Txn(txn)
		}
		var err error
		if claims, err = builder.Claims(); err != nil {
			return "", err
		}
	}
	encoded, err := d.signer.Sign(ctx, claims)
	if err != nil {
		return "", err
	}
	// a JWS in compact serialization is ASCII: its length is its size in bytes
	if len(encoded) > d.options.MaxSETSize {
		d.options.Metrics.EventSuppressed(d.issuer, stream.Receiver, SuppressedTooLarge)
		return "", fmt.Errorf("the SET of the event %s for the stream %s is %d bytes, more than the %d a SET of this transmitter may be (MaxSETSize)",
			eventType, stream.StreamID(), len(encoded), d.options.MaxSETSize)
	}
	taken, err := d.options.Delivery.Deliver(ctx, stream, jti, eventType, encoded, delay)
	if err != nil {
		return "", err
	}
	if taken {
		delivery := ssf.Poll
		if stream.IsPush() {
			delivery = ssf.Push
		}
		d.options.Metrics.EventQueued(d.issuer, stream.Receiver, delivery, eventType)
		d.settle(ctx, stream)
	} else {
		// published at the same moment under the same key: the stream has the SET
		d.options.Metrics.EventSuppressed(d.issuer, stream.Receiver, SuppressedDuplicate)
	}
	return jti, nil
}

// legacySET are the claims of a SET of the drafts before SSF 1.0 (the SSE framework): no
// sub_id and no txn, which the drafts did not have, and the subject in the event, as the
// members of a complex subject side by side and a simple subject as its user.
func legacySET(issuer, jti string, issuedAt time.Time, audience []string, eventType string, event, subjectID ssf.Claims) ssf.Claims {
	subject := ssf.Claims{}
	if format, _ := subjectID["format"].(string); format == "complex" {
		for member, value := range subjectID {
			if member != "format" {
				subject[member] = value
			}
		}
	} else {
		subject["user"] = subjectID
	}
	event["subject"] = subject
	claims := ssf.Claims{"iss": issuer, "jti": jti, "iat": issuedAt.Unix(), "events": ssf.Claims{eventType: event}}
	switch len(audience) {
	case 0:
	case 1:
		claims["aud"] = audience[0]
	default:
		claims["aud"] = append([]string(nil), audience...)
	}
	return claims
}

// settle sees what became of a stream after a SET was queued for it. A SET is queued by what
// the stream was when the event was published: held for a paused stream, due for an enabled
// one. If the status of the stream was changed between that look and the SET being queued, the
// change did not see the SET: a stream that was enabled released what was held before this one
// was, and it would wait for good. So the stream is read once more after its SET is queued,
// and the delivery is told if it is another than it was. A change that comes after this look
// finds the SET itself.
//
// The delivery is told under the lock the streams are changed under, and of the stream as it
// is then. What it does is for all that waits for the stream: told of a stream that was
// disabled when it was read and is enabled again by now, it would drop what was published
// since.
//
// A SET the delivery has taken is published, whatever comes after: a publisher that cannot
// have the lock within a moment, or cannot read the stream, does not fail and takes nothing
// back. Its stream is put right behind it, by a goroutine that tries until it has done it,
// see ReconcileStreams for what a node that stops in between leaves.
//
// A SET that is published in a transaction (InTransaction) is there for others when the
// transaction has committed, and so is the look at its stream: before, a change of the stream
// does not see the SET, and what puts the stream right in the background does not either.
// The look is then left to the background, after the commit, which reads what is committed.
func (d *Dispatcher) settle(ctx context.Context, queuedFor *EventStream) {
	if inTransaction(ctx) {
		AfterCommit(ctx, func() { d.reconcileLater(queuedFor, false) })
		return
	}
	current, err := d.options.StreamStore.Find(ctx, d.issuer, queuedFor.StreamID())
	if err == nil && !changedSince(queuedFor, current) {
		return
	}
	if err == nil {
		var told bool
		if told, err = d.reconcile(ctx, queuedFor, dispatchLockWait); told {
			return
		}
	}
	if err != nil {
		// the SET is published: the publisher is not told of a store that is away for a
		// moment, as publishing again would find the SET and look no further
		d.log.Warn("Could not see what became of a stream after a SET was queued for it, which is tried again", "stream", queuedFor.StreamID(), "error", reasonOf(err))
	}
	d.reconcileLater(queuedFor, true)
}

// ReconcileStreams has the delivery told of every stream of the transmitter as it is now, so
// that what waits for a stream waits as the stream says: held for a paused one, due for an
// enabled one, and not at all for a disabled one. In the background, stream by stream, each
// under the lock the streams are changed under.
//
// For when a transmitter starts: a node that stopped between queueing a SET and looking at its
// stream again may have left a SET that is queued for what the stream was.
func (d *Dispatcher) ReconcileStreams(ctx context.Context) error {
	// read here and not in the background: the streams there are now, and none that is
	// created a moment later, which the delivery was told of as it was created
	streams, err := d.options.StreamStore.FindAll(ctx, d.issuer)
	if err != nil {
		return err
	}
	for _, stream := range streams {
		d.reconcileLater(stream, true)
	}
	return nil
}

// reconcileLater has the delivery told of a stream in the background. whatever says whether it
// is told of the stream whatever it is now, and not only if it is another than the SET was
// queued for.
func (d *Dispatcher) reconcileLater(stream *EventStream, whatever bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	select {
	case <-d.closed:
		return
	default:
	}
	// one entry for all that was queued for the stream as it was then
	d.unsettled[unsettledKey{stream.StreamID(), stream.Status.Status, stream.IsPush(), whatever}] = stream
	if !d.reconciling {
		d.reconciling = true
		d.background.Add(1)
		go d.reconcileUnsettled()
	}
}

func (d *Dispatcher) reconcileUnsettled() {
	defer d.background.Done()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-d.closed:
			cancel()
		case <-ctx.Done():
		}
	}()
	for {
		d.mu.Lock()
		pending := make(map[unsettledKey]*EventStream, len(d.unsettled))
		for key, stream := range d.unsettled {
			pending[key] = stream
		}
		if len(pending) == 0 {
			d.reconciling = false
			d.mu.Unlock()
			return
		}
		d.mu.Unlock()
		for key, stream := range pending {
			done := false
			var err error
			if !key.whatever {
				var current *EventStream
				if current, err = d.options.StreamStore.Find(ctx, d.issuer, stream.StreamID()); err == nil {
					done = !changedSince(stream, current)
				}
			}
			if !done && err == nil {
				done, err = d.reconcile(ctx, stream, 0)
			}
			if err != nil {
				// the store is away: tried again
				d.log.Warn("Could not see what waits for a stream", "stream", stream.StreamID(), "error", reasonOf(err))
			}
			if done {
				d.mu.Lock()
				// not one that came for the same key while this one was looked at
				if d.unsettled[key] == stream {
					delete(d.unsettled, key)
				}
				d.mu.Unlock()
			}
		}
		select {
		case <-d.closed:
			d.mu.Lock()
			d.reconciling = false
			d.mu.Unlock()
			return
		case <-time.After(reconcilePause):
		}
	}
}

// reconcile tells the delivery of a stream as it is now, under the lock of the streams. stream
// is the stream as it was last known, for one that is gone; wait how long to wait for the
// lock. It reports whether the delivery was told; false if the lock was not to be had, and
// with the error if the delivery failed.
func (d *Dispatcher) reconcile(ctx context.Context, stream *EventStream, wait time.Duration) (bool, error) {
	name, holder := StreamsLockName(d.issuer), newID()
	deadline := time.Now().Add(wait)
	for {
		acquired, err := d.options.Lock.TryAcquire(ctx, name, holder, streamLockLease)
		if err != nil {
			return false, err
		}
		if acquired {
			break
		}
		if !time.Now().Before(deadline) {
			return false, nil
		}
		select {
		case <-ctx.Done():
			return false, nil
		case <-time.After(20 * time.Millisecond):
		}
	}
	defer func() { _ = d.options.Lock.Release(context.WithoutCancel(ctx), name, holder) }()
	current, err := d.options.StreamStore.Find(ctx, d.issuer, stream.StreamID())
	if err != nil {
		return false, err
	}
	// told only if the delivery did what it was told: one that could not, with its store away
	// for a moment, is told again, or what is held for the stream would wait for good
	if current == nil {
		err = d.options.Delivery.StreamDeleted(ctx, stream)
	} else {
		err = d.options.Delivery.StreamChanged(ctx, current)
	}
	return err == nil, err
}

func changedSince(queuedFor, current *EventStream) bool {
	return current == nil || current.Status.Status != queuedFor.Status.Status || current.IsPush() != queuedFor.IsPush()
}

// idempotentJTI is the jti of the SET a stream gets for an event with an idempotency key: the
// same for the same key, event type and stream, and another for every other stream, as a jti
// is unique for its issuer (RFC 7519, section 4.1.7). The SHA-256 of the three in hexadecimal,
// so that nothing of the key can be read from it; the same value as the Java library makes.
func idempotentJTI(streamID, eventType, idempotencyKey string) string {
	var input strings.Builder
	for _, part := range []string{streamID, eventType, idempotencyKey} {
		// with its length, in UTF-16 code units as Java counts them, so that no two lists of
		// parts make the same input
		units := 0
		for _, r := range part {
			units++
			if r >= 0x10000 {
				units++
			}
		}
		input.WriteString(strconv.Itoa(units))
		input.WriteByte(':')
		input.WriteString(part)
	}
	sum := sha256.Sum256([]byte(input.String()))
	return hex.EncodeToString(sum[:])
}

// MatchingSubjects are the subjects a registration may be about for it to count for an event
// about the given one, a simplified subject matching (SSF 1.0, section 8.1.3.1): the subject
// itself, each member of a complex subject by itself, and every complex subject made of some
// of its members, as members a stream's subject leaves out match anything. The store is asked
// for these as they are, so that it never has to compare: a complex subject has seven members
// at most, which makes 127 combinations.
func MatchingSubjects(subject *ssf.Subject) []ssf.Claims {
	matching := []ssf.Claims{subject.Raw()}
	if !subject.IsComplex() {
		return matching
	}
	// the members the subject is resolved to, and not the names of what was written: for all
	// sessions of a user (ssf.AllSessions) the session is no member, and a member that is no
	// subject identifier is none either
	var names []string
	members := map[string]ssf.Claims{}
	subject.Members(func(name string, identifier *ssf.SubjectIdentifier) bool {
		if identifier != nil {
			names = append(names, name)
			members[name] = identifier.Claims()
		}
		return true
	})
	for combination := 1; combination < 1<<len(names); combination++ {
		chosen := map[string]ssf.Claims{}
		var only ssf.Claims
		for index, name := range names {
			if combination&(1<<index) != 0 {
				only = members[name]
				chosen[name] = only
			}
		}
		if len(chosen) == 1 {
			matching = append(matching, only)
		}
		matching = append(matching, ssf.ComplexMembers(chosen))
	}
	return matching
}
