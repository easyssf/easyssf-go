package transmitter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/ssf/eventtypes"
)

// statusIndependent are the event types a stream gets whatever its status, because they are
// about the stream itself: the stream updated event, which tells of the status (SSF 1.0,
// section 8.1.5).
var statusIndependent = []string{eventtypes.SSFStreamUpdated}

// StatusIndependentEventTypes gives the event types a stream gets also while it is paused or
// disabled: the stream updated event, and a verification event where the registration of its
// receiver says so (ReceiverRegistration.VerificationRegardlessOfStatus). It is asked for a
// stream that is not enabled, and for a SET that was queued before its stream was last
// disabled. Nil is the stream updated event alone.
type StatusIndependentEventTypes func(ctx context.Context, stream *EventStream) ([]string, error)

func (f StatusIndependentEventTypes) of(ctx context.Context, stream *EventStream) ([]string, error) {
	if f == nil {
		return statusIndependent, nil
	}
	return f(ctx, stream)
}

// StatusIndependentEventTypesOf are the event types a stream gets whatever its status: the
// stream updated event, and the verification event if it is sent regardless of the status.
func StatusIndependentEventTypesOf(verificationRegardlessOfStatus bool) []string {
	if verificationRegardlessOfStatus {
		return []string{eventtypes.SSFStreamUpdated, eventtypes.SSFStreamVerification}
	}
	return statusIndependent
}

// OutboxOwnerOf is who owns the entries of a stream: the stream itself, for the kind that is
// its delivery method.
func OutboxOwnerOf(stream *EventStream) OutboxOwner {
	kind := OutboxPoll
	if stream.IsPush() {
		kind = OutboxPush
	}
	return OutboxOwner{Kind: kind, Issuer: stream.Issuer(), Name: stream.StreamID()}
}

// OutboxSETDeliveryOptions are what an OutboxSETDelivery works with.
type OutboxSETDeliveryOptions struct {
	// Store is the outbox, in memory by default.
	Store OutboxStore
	// Pusher sends a SET to a push endpoint, an HTTPSETPusher by default.
	Pusher SETPusher
	// PushSettings say how pushed SETs are drained, DefaultOutboxSettings(OutboxPush) by
	// default.
	PushSettings *OutboxSettings
	// PollSettings say how long polled SETs are kept. By default a receiver that fetches may
	// be away for longer than one that is pushed to is tried, and nothing happens between two
	// polls: a week, dead letters for two, and a tick a minute.
	PollSettings *OutboxSettings
	// PushDisabled says that nothing is pushed from here: the entries are written and
	// something else carries them on, change data capture on the table of the outbox for
	// example.
	PushDisabled bool
	// PushEndpointRefusal says why the transmitter does not push to the endpoint of a stream,
	// "" if it does: what its PushEndpointPolicy says right before a push. The policy allowed
	// the endpoint when the stream was created, but a host name may lead somewhere else by
	// now, and the rules may have changed. A SET for an endpoint that is refused is given up.
	// Every endpoint is pushed to if nil. An error says that it could not be told, a store
	// that is away for instance: the push is tried again then, and nothing is given up.
	PushEndpointRefusal func(ctx context.Context, stream *EventStream) (refusal string, err error)
	// StatusIndependent gives the event types a stream gets also while it is paused or
	// disabled; the stream updated event if nil.
	StatusIndependent StatusIndependentEventTypes
	// SecretStore is where the header a receiver wants on its pushes is kept, asked right
	// before every push; PlainSecrets by default.
	SecretStore SecretStore
	// Lock keeps the drainers of several nodes apart, LocalLock by default.
	Lock Lock
	// Listener is told what became of the SETs.
	Listener OutboxListener
	// Metrics is told of the pushes and of the SETs that are given up; NoopMetrics if nil.
	Metrics Metrics
	// Observations lets a tracer follow a SET from where it is queued to its pushes;
	// NoopObservations if nil.
	Observations Observations
	// ReceiverRegistrations is where the registration of the receiver of a push is found:
	// whether its pushes carry the trace context, and for a PushAuthorizer. Nowhere if nil.
	ReceiverRegistrations ReceiverRegistrationStore
	// Execute runs the ticks the drainers are woken for, see OutboxDrainerOptions.Execute.
	Execute func(tick func())
	// Clock tells the time.
	Clock Clock
	// Log is where the delivery logs; discarded if nil.
	Log *slog.Logger
}

// OutboxSETDelivery delivers SETs through an OutboxStore (SsfOutboxSetDelivery in Java). A SET
// becomes an entry owned by its stream, of the kind OutboxPush or OutboxPoll after the
// delivery method of the stream. Pushed entries are delivered by an OutboxDrainer this owns,
// at once and again after a failure; polled entries wait for the receiver to fetch and
// acknowledge them, see PollService. A second drainer gives up polled entries nobody fetched
// in time and removes the acknowledged ones.
//
// What waits for a paused stream is held and released when the stream is enabled; what waits
// for a disabled or deleted one is removed (SSF 1.0, section 8.1.2).
type OutboxSETDelivery struct {
	observations Observations
	store        OutboxStore
	whatever     StatusIndependentEventTypes
	pushDrainer  *OutboxDrainer
	pollDrainer  *OutboxDrainer
	clock        Clock
	streamStore  StreamStore
	streamLock   Lock
}

// NewOutboxSETDelivery delivers through an outbox. streamStore is where the streams are kept:
// a SET is pushed to where its stream points when it is pushed, not when it was queued.
// Nothing ticks until Start.
func NewOutboxSETDelivery(streamStore StreamStore, options OutboxSETDeliveryOptions) (*OutboxSETDelivery, error) {
	if streamStore == nil {
		return nil, errors.New("streamStore must not be nil")
	}
	if options.Clock == nil {
		options.Clock = time.Now
	}
	if options.Store == nil {
		options.Store = NewInMemoryOutboxStore(options.Clock)
	}
	if options.SecretStore == nil {
		options.SecretStore = PlainSecrets{}
	}
	pushSettings := DefaultOutboxSettings(OutboxPush)
	if options.PushSettings != nil {
		pushSettings = *options.PushSettings
	}
	pollSettings := DefaultOutboxSettings(OutboxPoll)
	pollSettings.PendingMaxAge, pollSettings.DeadLetterRetention, pollSettings.Interval = 7*24*time.Hour, 14*24*time.Hour, time.Minute
	if options.PollSettings != nil {
		pollSettings = *options.PollSettings
	}
	if pushSettings.Kind != OutboxPush || pollSettings.Kind != OutboxPoll {
		return nil, errors.New("the settings of the outbox have to be for the kinds ssf-push and ssf-poll")
	}
	if options.Lock == nil {
		// one for the drainers and for the streams, as a transmitter has it
		options.Lock = LocalLock()
	}
	delivery := &OutboxSETDelivery{store: options.Store, clock: options.Clock, whatever: options.StatusIndependent,
		observations: orNoObservations(options.Observations), streamStore: streamStore, streamLock: options.Lock}
	drainerOptions := OutboxDrainerOptions{Lock: options.Lock, Listener: withDeadLetters(options.Listener, options.Metrics), Execute: options.Execute,
		Clock: options.Clock, Log: options.Log}
	var err error
	if delivery.pollDrainer, err = NewOutboxDrainer(pollSettings, options.Store, drainerOptions); err != nil {
		return nil, err
	}
	if !options.PushDisabled {
		pusher := options.Pusher
		if pusher == nil {
			pusher = NewHTTPSETPusher(nil)
		}
		drainerOptions.Handler = &PushDeliveryHandler{StreamStore: streamStore, Pusher: pusher, PushEndpointRefusal: options.PushEndpointRefusal,
			SecretStore: options.SecretStore, StatusIndependent: options.StatusIndependent, Metrics: options.Metrics,
			Observations: options.Observations, ReceiverRegistrations: options.ReceiverRegistrations, NoLongerPushed: delivery.handOver}
		if delivery.pushDrainer, err = NewOutboxDrainer(pushSettings, options.Store, drainerOptions); err != nil {
			return nil, err
		}
	}
	return delivery, nil
}

// Start starts the ticks that try failed pushes again and keep the outbox tidy. Without them a
// SET is pushed when it is queued and tried again when the next one is.
func (d *OutboxSETDelivery) Start() {
	if d.pushDrainer != nil {
		d.pushDrainer.Start()
	}
	d.pollDrainer.Start()
}

// Stop stops the ticks and waits for a push that is under way, as long as ctx allows. What
// waits stays in the outbox.
func (d *OutboxSETDelivery) Stop(ctx context.Context) {
	if d.pushDrainer != nil {
		d.pushDrainer.Stop(ctx)
	}
	d.pollDrainer.Stop(ctx)
}

// Store is the outbox.
func (d *OutboxSETDelivery) Store() OutboxStore { return d.store }

// PushDrainer is the drainer that pushes, nil if nothing is pushed from here.
func (d *OutboxSETDelivery) PushDrainer() *OutboxDrainer { return d.pushDrainer }

// PollDrainer is the drainer that keeps the polled entries tidy.
func (d *OutboxSETDelivery) PollDrainer() *OutboxDrainer { return d.pollDrainer }

// Deliver implements SETDelivery. A SET with a delay is due when the delay has passed, as an
// entry is that waits for its next attempt: the drainer is woken then, and finds it with its
// next tick if this node is gone by then. A receiver that polls gets it at once.
func (d *OutboxSETDelivery) Deliver(ctx context.Context, stream *EventStream, jti, eventType, encodedSET string, delay time.Duration) (bool, error) {
	// whether the SET goes out now: the event that tells of a status does whatever the status
	// is (SSF 1.0, section 8.1.5); anything else waits for a paused stream to be enabled
	due := stream.IsEnabled()
	if !due {
		types, err := d.whatever.of(ctx, stream)
		if err != nil {
			return false, err
		}
		due = oneOf(types, eventType)
	}
	if !stream.IsPush() || delay < 0 {
		delay = 0
	}
	entry := NewOutboxEntry(OutboxOwnerOf(stream), jti, eventType, encodedSET)
	entry.Container = stream.Receiver
	if !due {
		entry.Status = OutboxHeld
	}
	if delay > 0 {
		entry.NextAttemptAt = d.clock().Add(delay)
	}
	// a tracer hands over what it wants kept with the SET, to link its push to this moment,
	// and hears whether the SET was queued or the stream had it already
	set := ObservedSET{Issuer: stream.Issuer(), Receiver: stream.Receiver, StreamID: stream.StreamID(), JTI: jti, EventType: eventType}
	queued, err := d.observations.Queued(ctx, set, func(ctx context.Context, carried map[string]string) (bool, error) {
		entry.Metadata = setMetadata(carried, stream.Metadata.Generation)
		_, queued, err := d.store.Enqueue(ctx, entry)
		return queued, err
	})
	if err != nil {
		return false, err
	}
	if queued && due && stream.IsPush() {
		// a SET of a transaction of the caller is not there for the drainer before the commit,
		// and never if that is rolled back
		AfterCommit(ctx, func() { d.wake(delay) })
	}
	return queued, nil
}

// HasTaken implements SETDelivery.
func (d *OutboxSETDelivery) HasTaken(ctx context.Context, stream *EventStream, jti string) (bool, error) {
	entry, err := d.store.Find(ctx, OutboxOwnerOf(stream), jti)
	return entry != nil, err
}

// Wake has the outbox looked through for what is pushed, now and not with the next tick:
// entries that whoever operates the transmitter queued anew, and what an application published
// in a transaction it has committed since.
func (d *OutboxSETDelivery) Wake() { d.wake(0) }

func (d *OutboxSETDelivery) wake(delay time.Duration) {
	if d.pushDrainer == nil {
		return
	}
	if delay <= 0 {
		d.pushDrainer.Wake()
		return
	}
	// a moment more than the delay, so that the entry is due when the drainer looks
	time.AfterFunc(delay+50*time.Millisecond, d.pushDrainer.Wake)
}

// StreamChanged implements SETDelivery.
func (d *OutboxSETDelivery) StreamChanged(ctx context.Context, stream *EventStream) error {
	return d.streamChanged(ctx, stream, false)
}

// streamChanged is StreamChanged, and held says whether the entries a tick holds go the way
// of the stream as well: for the tick that found one of its own to be of a stream that is not
// pushed to any more. For a change of the stream they stay, as a push may be under way for
// them.
func (d *OutboxSETDelivery) streamChanged(ctx context.Context, stream *EventStream, held bool) error {
	owner := OutboxOwnerOf(stream)
	other := OutboxPush
	if stream.IsPush() {
		other = OutboxPoll
	}
	// what waited under the other delivery method goes the way of the stream
	move := d.store.ChangeKind
	if held {
		move = d.store.HandOver
	}
	if _, err := move(ctx, owner.WithKind(other), owner.Kind); err != nil {
		return err
	}
	var types []string
	if !stream.IsEnabled() {
		var err error
		if types, err = d.whatever.of(ctx, stream); err != nil {
			return err
		}
	}
	switch {
	case stream.IsDisabled():
		// a disabled stream keeps nothing (SSF 1.0, section 8.1.2), but for what tells its
		// receiver that it is disabled: this is called for every change of the stream, and
		// that event may not have been fetched yet
		_, err := d.store.DiscardQueued(ctx, owner, types)
		return err
	case stream.IsEnabled():
		if _, err := d.store.Release(ctx, owner); err != nil {
			return err
		}
		if stream.IsPush() {
			d.wake(0)
		}
		return nil
	default:
		// the same for a paused stream: the event that says so stays due
		hold := d.store.Hold
		if held {
			hold = d.store.HoldClaimed
		}
		_, err := hold(ctx, owner, types)
		return err
	}
}

// handOver is for a SET the drainer found waiting to be pushed for a stream that is polled by
// now: the stream was changed while the SET was queued in a transaction that had not
// committed, so that the change did not see it. What waits for the stream is put right as for
// any change of it, under the lock streams are changed under and for the stream as it is
// then; the entry the drainer holds goes with the others. If the lock is not to be had,
// somebody is changing a stream: the drainer puts the SET off and comes here again, as it
// does after the error of a store, which is returned.
func (d *OutboxSETDelivery) handOver(ctx context.Context, seen *EventStream) error {
	name, holder := StreamsLockName(seen.Issuer()), newID()
	if acquired, err := d.streamLock.TryAcquire(ctx, name, holder, streamLockLease); err != nil || !acquired {
		return err
	}
	defer func() { _ = d.streamLock.Release(context.WithoutCancel(ctx), name, holder) }()
	current, err := d.streamStore.Find(ctx, seen.Issuer(), seen.StreamID())
	switch {
	case err != nil:
		return err
	case current != nil:
		return d.streamChanged(ctx, current, true)
	default:
		return d.StreamDeleted(ctx, seen)
	}
}

// StreamDeleted implements SETDelivery.
func (d *OutboxSETDelivery) StreamDeleted(ctx context.Context, stream *EventStream) error {
	owner := OutboxOwnerOf(stream)
	for _, kind := range []string{OutboxPush, OutboxPoll} {
		if _, err := d.store.DiscardQueued(ctx, owner.WithKind(kind), nil); err != nil {
			return err
		}
	}
	return nil
}

// PushOutcome is what became of a push.
type PushOutcome int

const (
	// PushAccepted: the receiver took the SET (RFC 8935, section 2.2).
	PushAccepted PushOutcome = iota + 1
	// PushRefused: the receiver answered with an error (RFC 8935, section 2.3): it would
	// refuse the same SET again.
	PushRefused
	// PushFailed: the receiver could not be reached or failed: the SET is worth another try.
	PushFailed
)

// PushRequest is one SET for the push endpoint of a receiver.
type PushRequest struct {
	// Endpoint is the push endpoint of the receiver.
	Endpoint *url.URL
	// AuthorizationHeader is the Authorization header the receiver asked for (SSF 1.0, section
	// 6.1.1), "" to send none.
	AuthorizationHeader string
	// EncodedSET is the SET in JWS compact serialization.
	EncodedSET string
	// Issuer, Receiver and StreamID say which stream the SET is for, for a pusher that
	// authorizes its pushes by the stream: with an access token of the transmitter's own, or
	// a client certificate per receiver. "" for a push that is for no stream.
	Issuer, Receiver, StreamID string
	// Registration finds what the transmitter knows of the receiver, nil for a receiver that
	// is not registered; nothing if nil.
	Registration func(ctx context.Context) (*ReceiverRegistration, error)
	// TraceHeaders are the headers that carry the trace context of the transmitter to the
	// receiver (traceparent, tracestate); empty unless the registration of the receiver says
	// that its pushes carry it and the transmitter is traced.
	TraceHeaders map[string]string
}

// PushContext is the stream a push is for, and what the transmitter adds to the request, as a
// PushAuthorizer is told it (SsfPushAuthorizer.Context in Java).
type PushContext struct {
	// Issuer is the issuer of the transmitter.
	Issuer string
	// Receiver is the name of the receiver of the stream.
	Receiver string
	// StreamID is the identifier of the stream.
	StreamID string
	// AuthorizationHeader is the Authorization header the receiver named for the stream, as
	// the SecretStore of the transmitter has it; "" if it named none.
	AuthorizationHeader string
	// TraceHeaders are the headers that carry the trace context of the transmitter to the
	// receiver; an HTTPSETPusher has them on the request it hands over.
	TraceHeaders map[string]string

	registration func(ctx context.Context) (*ReceiverRegistration, error)
}

// ReceiverRegistration is what the transmitter knows of the receiver, nil for one that is not
// registered.
func (c PushContext) ReceiverRegistration(ctx context.Context) (*ReceiverRegistration, error) {
	if c.registration == nil {
		return nil, nil
	}
	return c.registration(ctx)
}

// String is the context without the Authorization header, which is a secret.
func (c PushContext) String() string {
	header := "(none)"
	if c.AuthorizationHeader != "" {
		header = "(set)"
	}
	names := make([]string, 0, len(c.TraceHeaders))
	for name := range c.TraceHeaders {
		names = append(names, name)
	}
	sort.Strings(names)
	return fmt.Sprintf("PushContext[issuer=%s, receiver=%s, streamId=%s, authorizationHeader=%s, traceHeaders=%v]", c.Issuer, c.Receiver,
		c.StreamID, header, names)
}

// GoString is the context without the Authorization header, as String.
func (c PushContext) GoString() string { return c.String() }

// PushAuthorizer sends the request of a push in the way its receiver takes it for authorized
// (SsfPushAuthorizer in Java). SSF knows one way, the Authorization header the receiver names
// for its stream (SSF 1.0, section 6.1.1), which HeaderPushAuthorizer adds and which is the
// default. RFC 8935, section 3 leaves the rest to the two sides: a receiver may want an access
// token the transmitter gets for itself, a proof of possession with a nonce it hands out
// (DPoP, RFC 9449), or a client certificate of its own.
//
// So an authorizer is handed the whole exchange: the request, as the pusher made it and
// without any authorization, the stream it is for, and the client to send it with. It may add
// headers, send with another client (one that presents a certificate for this receiver), and
// send again when the first answer asks for something, such as a nonce: request.GetBody gives
// the body of the request anew. What it returns is the answer the pusher judges the push by
// (RFC 8935, sections 2.2 to 2.4), and an error if the receiver could not be reached or what
// authorizes the push could not be had: the push has failed and is tried again.
//
// It is called on the goroutine that pushes, for every push of a stream by an HTTPSETPusher.
type PushAuthorizer func(ctx context.Context, request *http.Request, of PushContext, client *http.Client) (*http.Response, error)

// HeaderPushAuthorizer is an authorizer that sends the Authorization header the receiver named
// for its stream, and nothing if it named none.
func HeaderPushAuthorizer() PushAuthorizer {
	return func(_ context.Context, request *http.Request, of PushContext, client *http.Client) (*http.Response, error) {
		if of.AuthorizationHeader != "" {
			request.Header.Set("Authorization", of.AuthorizationHeader)
		}
		return client.Do(request)
	}
}

// PushResult is what became of a push.
type PushResult struct {
	// Outcome is what became of it.
	Outcome PushOutcome
	// Status is the HTTP status of the receiver, 0 if there was no response.
	Status int
	// Error is the err of the receiver (RFC 8935, section 2.4) or what went wrong, "" if the
	// SET was accepted.
	Error string
	// Description is what a SETPusher of the application has to say besides the error code,
	// may be "". HTTPSETPusher leaves it empty: the description of a receiver is text of the
	// receiver, which may quote the push endpoint with its query or the header of the push,
	// and the result is kept with the entry of the outbox.
	Description string
	// RetryAfter is, for a push that failed, how long the receiver asks to wait before the
	// next one (Retry-After, RFC 9110, section 10.2.3); AsksToWait says whether it did.
	RetryAfter time.Duration
	// AsksToWait says whether the receiver named a time to wait.
	AsksToWait bool
}

// SETPusher sends one SET to the push endpoint of a receiver (RFC 8935, section 2);
// SsfSetPusher in Java. It does not fail for a receiver that cannot be reached: that is a
// result.
type SETPusher interface {
	Push(ctx context.Context, request PushRequest) PushResult
}

// the longest a Retry-After of a receiver is waited for
const maxRetryAfter = 24 * time.Hour

// HTTPSETPusher is a SETPusher over HTTP (SsfHttpSetPusher in Java): POST with the content
// type application/secevent+jwt. A redirect is not followed: a SET, and the Authorization
// header of its receiver, go to the endpoint of the stream and nowhere else.
type HTTPSETPusher struct {
	client *http.Client
	// Timeout is how long one push may take, 10 seconds by default.
	Timeout time.Duration
	// Authorizer sends the request of a push in the way its receiver takes it for authorized:
	// HeaderPushAuthorizer if nil, which sends the Authorization header its receiver asked
	// for. It is asked for a push that is for a stream; one that names none is sent with its
	// header.
	Authorizer PushAuthorizer
}

// NewHTTPSETPusher pushes with the client, a client without a timeout of its own if nil.
func NewHTTPSETPusher(client *http.Client) *HTTPSETPusher {
	copied := http.Client{}
	if client != nil {
		copied = *client
	}
	copied.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &HTTPSETPusher{client: &copied, Timeout: 10 * time.Second}
}

// Push implements SETPusher.
func (p *HTTPSETPusher) Push(ctx context.Context, push PushRequest) PushResult {
	if push.Endpoint == nil {
		return PushResult{Outcome: PushFailed, Error: "no push endpoint"}
	}
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, push.Endpoint.String(), strings.NewReader(push.EncodedSET))
	if err != nil {
		// what http.NewRequest says quotes the endpoint
		return PushResult{Outcome: PushFailed, Error: "the request could not be made: " + reasonOf(err)}
	}
	request.Header.Set("Content-Type", ssf.SETMediaType)
	request.Header.Set("Accept", "application/json")
	for name, value := range push.TraceHeaders {
		request.Header.Set(name, value)
	}
	authorizer := p.Authorizer
	if authorizer == nil || push.StreamID == "" {
		authorizer = HeaderPushAuthorizer()
	}
	response, err := authorizer(ctx, request, PushContext{Issuer: push.Issuer, Receiver: push.Receiver, StreamID: push.StreamID,
		AuthorizationHeader: push.AuthorizationHeader, TraceHeaders: push.TraceHeaders, registration: push.Registration}, p.client)
	if err == nil && response == nil {
		err = said(nil, "the push was not sent")
	}
	if err != nil {
		// kept with the entry of the outbox: the error of an HTTP client, or of a
		// PushAuthorizer of the application, may name the push endpoint with its query, and is
		// named by its type. An authorizer that has something to say returns an *ssf.HTTPError
		return PushResult{Outcome: PushFailed, Error: reasonOf(err)}
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(response.Body, 64<<10))
	status := response.StatusCode
	switch {
	case status >= 200 && status < 300:
		return PushResult{Outcome: PushAccepted, Status: status}
	case status == http.StatusBadRequest:
		// RFC 8935, section 2.3: the receiver refuses a SET with 400 and a JSON object;
		// anything else says nothing about the SET
		var refusal map[string]any
		_ = json.Unmarshal(body, &refusal)
		// kept with the entry of the outbox: the error code if it is one that is known, and
		// not the description, which is text of the receiver and may quote the push endpoint
		// with its query or the header of the push
		result := PushResult{Outcome: PushRefused, Status: status, Error: ssf.ErrorCodeInvalidRequest}
		if code := ssf.KnownErrorCode(refusal[ssf.ErrorErr]); code != "" {
			result.Error = code
		}
		return result
	}
	result := PushResult{Outcome: PushFailed, Status: status, Error: "HTTP " + strconv.Itoa(status)}
	result.RetryAfter, result.AsksToWait = retryAfterOf(response, time.Now())
	return result
}

func retryAfterOf(response *http.Response, now time.Time) (time.Duration, bool) {
	value := strings.TrimSpace(response.Header.Get("Retry-After"))
	if (response.StatusCode != http.StatusTooManyRequests && response.StatusCode != http.StatusServiceUnavailable) || value == "" {
		return 0, false
	}
	var asked time.Duration
	if seconds, err := strconv.ParseInt(value, 10, 64); err == nil {
		if seconds > int64(maxRetryAfter/time.Second) {
			return maxRetryAfter, true
		}
		asked = time.Duration(seconds) * time.Second
	} else if at, err := http.ParseTime(value); err == nil {
		asked = at.Sub(now)
	} else {
		return 0, false
	}
	return min(max(asked, 0), maxRetryAfter), true
}

// OutboxResultOf is what a push means for the SET in the outbox. For whoever pushes from
// somewhere else, a consumer of a topic for example, and wants the same rules.
func OutboxResultOf(push PushResult) OutboxResult {
	switch push.Outcome {
	case PushAccepted:
		return Delivered()
	case PushRefused:
		// the receiver would refuse the same SET again (RFC 8935, section 2.3)
		message := fmt.Sprintf("HTTP %d %s", push.Status, push.Error)
		if push.Description != "" {
			message += ": " + push.Description
		}
		return DeadLetter(message)
	}
	// a receiver that asks for patience is not counted a failed attempt
	if push.AsksToWait {
		return DeferFor(push.RetryAfter, push.Error)
	}
	return Retry(push.Error)
}

// how long a SET of a paused stream is put off, should one be found pending: pausing holds
// what waits, so that is a SET queued while the stream was being paused
const pausedDelay = 30 * time.Second

// handOverDelay is how long a SET of a stream that is polled by now is put off if it could not
// be handed over at once.
const handOverDelay = 5 * time.Second

// PushDeliveryHandler pushes the SETs of the outbox to their receivers (RFC 8935): the handler
// of the kind OutboxPush (SsfPushDeliveryHandler in Java).
//
// The stream of a SET is read when the SET is pushed, so that it goes to the endpoint and with
// the authorization the stream has then. A SET whose stream is gone, disabled or no longer
// pushed to is given up as orphaned, and so is one for an endpoint the transmitter does not
// push to any more.
type PushDeliveryHandler struct {
	// StreamStore is where the streams are kept.
	StreamStore StreamStore
	// Pusher sends a SET to a push endpoint.
	Pusher SETPusher
	// PushEndpointRefusal says why the transmitter does not push to the endpoint of a stream,
	// "" if it does; every endpoint is pushed to if nil.
	PushEndpointRefusal func(ctx context.Context, stream *EventStream) (refusal string, err error)
	// SecretStore is where the header a receiver wants on its pushes is kept; the header is
	// the one kept with the stream if nil. A push whose header cannot be had is tried again.
	SecretStore SecretStore
	// StatusIndependent gives the event types a stream gets also while it is paused or
	// disabled; the stream updated event if nil.
	StatusIndependent StatusIndependentEventTypes
	// Metrics is told of every push and of every SET that has nowhere to go; NoopMetrics if
	// nil.
	Metrics Metrics
	// Observations lets a tracer see every push, linked to where its SET was queued;
	// NoopObservations if nil.
	Observations Observations
	// ReceiverRegistrations is where the registration of the receiver of a push is found,
	// nowhere if nil: it says whether the pushes of the receiver carry the trace context, and
	// is what a PushAuthorizer is told of the receiver.
	ReceiverRegistrations ReceiverRegistrationStore
	// NoLongerPushed is told of a stream that has a SET waiting to be pushed and is polled by
	// now, so that what waits for it is handed over to the poll, and of one that is paused by
	// now, so that what waits for it is held. A stream is changed while a
	// SET for it is queued in a transaction that has not committed: the change does not see
	// the SET, and the drainer may come to it before anything else does. The SET is put off
	// and not given up; whoever is told moves it, OutboxSETDelivery does. If it returns an
	// error, the SET is put off all the same and no attempt is counted. Nobody is told if
	// nil, and the SET waits until the delivery hears of the stream another way.
	NoLongerPushed func(ctx context.Context, stream *EventStream) error
}

// orphaned gives up a SET that has nowhere to go.
func (h *PushDeliveryHandler) orphaned(entry OutboxEntry, reason string) (OutboxDelivery, error) {
	orNoMetrics(h.Metrics).Pushed(entry.Issuer, entry.Container, PushOrphaned, 0)
	return Settled(OrphanedEntry(reason)), nil
}

// pushMetricOf is what a push counts as.
func pushMetricOf(push PushResult) PushMetric {
	switch {
	case push.Outcome == PushAccepted:
		return PushDelivered
	case push.Outcome == PushRefused:
		return PushRefusedByReceiver
	case push.AsksToWait:
		return PushDeferred
	}
	return PushRetry
}

// Kind implements OutboxDeliveryHandler.
func (h *PushDeliveryHandler) Kind() string { return OutboxPush }

// Prepare implements OutboxDeliveryHandler.
func (h *PushDeliveryHandler) Prepare(ctx context.Context, entry OutboxEntry) (OutboxDelivery, error) {
	stream, err := h.StreamStore.Find(ctx, entry.Issuer, entry.Owner)
	if err != nil {
		// nothing was pushed, so no attempt is counted: it might be the last one, of a SET
		// whose stream is polled by now and that is to be fetched. Put off as after a push
		// that failed, see unlessPolledNow
		return Settled(DeferFor(handOverDelay, "the stream could not be read: "+typeOf(err))), nil
	}
	if stream == nil || (entry.Container != "" && entry.Container != stream.Receiver) {
		return h.orphaned(entry, "the stream is gone")
	}
	// the event that tells of a status goes to a paused and a disabled stream too, and so
	// does a verification event where the registration of the receiver says so. Which events
	// those are is asked when it matters only: for a stream that is not enabled, and for a SET
	// that was queued before its stream was last disabled
	earlier := isOfAnEarlierGeneration(entry, stream.Metadata.Generation)
	whatever := false
	if !stream.IsEnabled() || earlier {
		types, err := h.StatusIndependent.of(ctx, stream)
		if err != nil {
			// as for a stream that cannot be read: nothing was pushed, so no attempt is
			// counted. What the registration of the receiver says could not be read
			return Settled(DeferFor(handOverDelay, "what the stream gets whatever its status could not be told: "+typeOf(err))), nil
		}
		whatever = oneOf(types, entry.Type)
	}
	aboutStatus := !stream.IsEnabled() && whatever
	switch {
	case stream.IsDisabled() && !aboutStatus:
		return h.orphaned(entry, "the stream is disabled")
	case earlier && !whatever:
		return h.orphaned(entry, "queued before the stream was disabled")
	case !stream.IsPush():
		return Settled(h.handedOver(ctx, stream)), nil
	case !stream.IsEnabled() && !aboutStatus:
		// found pending by a tick that holds it: a tick claims the entries of a batch before
		// it delivers the first one, and a stream that is paused meanwhile leaves them to
		// that tick. What is told holds the SET with whatever else waits for the stream, so
		// that it is due at once when the stream is enabled, and putting it off changes
		// nothing then; if it could not be held, it is looked at again
		if h.NoLongerPushed != nil {
			_ = h.NoLongerPushed(ctx, stream)
		}
		return Settled(DeferFor(pausedDelay, "the stream is paused")), nil
	}
	endpoint := stream.Configuration.DeliveryEndpointURL()
	if endpoint == nil {
		return Settled(DeadLetter("the stream has no push endpoint")), nil
	}
	metrics := orNoMetrics(h.Metrics)
	set := ObservedSET{Issuer: entry.Issuer, Receiver: stream.Receiver, StreamID: stream.StreamID(), JTI: entry.CorrelationID, EventType: entry.Type}
	push := func(ctx context.Context) OutboxResult {
		if h.PushEndpointRefusal != nil {
			refusal, err := h.PushEndpointRefusal(ctx, stream)
			if err != nil {
				// whether the endpoint is one to push to could not be told: not pushed, and
				// not given up for it either
				metrics.Pushed(entry.Issuer, stream.Receiver, PushRetry, 0)
				return Retry("whether the push endpoint is allowed could not be told: " + reasonOf(err))
			}
			if refusal != "" {
				metrics.Pushed(entry.Issuer, stream.Receiver, PushNotAllowed, 0)
				// not tried again: the operator sees it among what was given up, and queues
				// it anew when the endpoint is one to push to again
				return DeadLetter("the push endpoint is not allowed: " + refusal)
			}
		}
		// what stands for the header, see SecretStore
		header := stream.PushAuthorizationReference()
		if header != "" && h.SecretStore != nil {
			resolved, err := h.SecretStore.Resolve(ctx, SecretContext{Issuer: entry.Issuer, Receiver: stream.Receiver, StreamID: stream.StreamID()}, header)
			if err != nil {
				// where secrets are kept may be away for a moment; never pushed without the
				// header the receiver asked for
				metrics.Pushed(entry.Issuer, stream.Receiver, PushRetry, 0)
				// by its type, whatever the type: a vault that is away may name its URL with a
				// token, and the result is the last error of the entry
				return Retry("the authorization of the push could not be had: " + typeOf(err))
			}
			if resolved == "" {
				metrics.Pushed(entry.Issuer, stream.Receiver, PushRetry, 0)
				return Retry("the authorization of the push could not be had: it is gone")
			}
			header = resolved
		}
		started := time.Now()
		request := PushRequest{Endpoint: endpoint, AuthorizationHeader: header, EncodedSET: entry.Payload,
			Issuer: entry.Issuer, Receiver: stream.Receiver, StreamID: stream.StreamID(), Registration: h.registrationOf(entry.Issuer, stream.Receiver)}
		var push PushResult
		// agreed with this receiver: its pushes carry the trace of the transmitter. Asked only
		// where something is traced
		propagates := false
		if _, untraced := orNoObservations(h.Observations).(NoopObservations); !untraced {
			registration, err := request.Registration(ctx)
			if err != nil {
				metrics.Pushed(entry.Issuer, stream.Receiver, PushRetry, 0)
				return Retry("the registration of the receiver could not be read: " + reasonOf(err))
			}
			propagates = registration != nil && registration.TracePropagation
		}
		if propagates {
			h.Observations.Send(ctx, set, func(ctx context.Context, headers map[string]string) {
				request.TraceHeaders = headers
				push = h.Pusher.Push(ctx, request)
			})
		} else {
			push = h.Pusher.Push(ctx, request)
		}
		metrics.Pushed(entry.Issuer, stream.Receiver, pushMetricOf(push), time.Since(started))
		return OutboxResultOf(push)
	}
	carried := carriedOf(entry.Metadata)
	return func(ctx context.Context) (result OutboxResult, err error) {
		orNoObservations(h.Observations).Push(ctx, set, carried, func(ctx context.Context) string {
			result = h.unlessPolledNow(ctx, entry, push(ctx))
			return outcomeWord(result)
		})
		return result, nil
	}, nil
}

// handedOver is the result for the SET of a stream that is polled by now. It is not given up:
// it is one of the stream. What is told moves it to the poll, and the entry with it, so that
// putting it off changes nothing then; if it could not be moved, it is looked at again. What
// is told may fail, a store that cannot be reached for instance: that is no attempt to push,
// so the SET is put off as well and no attempt is counted.
func (h *PushDeliveryHandler) handedOver(ctx context.Context, stream *EventStream) OutboxResult {
	reason := "the stream is polled now, the SET is handed over"
	if h.NoLongerPushed != nil {
		if err := h.NoLongerPushed(ctx, stream); err != nil {
			reason = "the stream is polled now, the SET could not be handed over: " + typeOf(err)
		}
	}
	return DeferFor(handOverDelay, reason)
}

// unlessPolledNow is the result of a push, unless the push failed for a stream that became a
// polled one while it was under way. A push that failed is tried again by the rules of a
// push, and given up by them: after the last attempt, or when the receiver asked for more
// patience than a SET may wait. None of that is for such a stream. A change of the stream
// leaves the entry of the push to its tick, so the tick looks at the stream once more before
// it says that the push failed, and hands the SET over. A SET the receiver refused is given
// up all the same: the receiver has seen it (RFC 8935, section 2.3).
func (h *PushDeliveryHandler) unlessPolledNow(ctx context.Context, entry OutboxEntry, result OutboxResult) OutboxResult {
	if result.Outcome != OutcomeRetry && result.Outcome != OutcomeDefer {
		return result
	}
	current, err := h.StreamStore.Find(ctx, entry.Issuer, entry.Owner)
	if err != nil {
		// not known: put off without an attempt counted, as the attempt that would be
		// counted may be the last one of a SET that is to be fetched
		return DeferFor(handOverDelay, "the push failed and the stream could not be read: "+typeOf(err))
	}
	if current != nil && !current.IsPush() {
		return h.handedOver(ctx, current)
	}
	return result
}

// registrationOf finds the registration of a receiver when it is asked for, once.
func (h *PushDeliveryHandler) registrationOf(issuer, receiver string) func(ctx context.Context) (*ReceiverRegistration, error) {
	var looked bool
	var found *ReceiverRegistration
	return func(ctx context.Context) (*ReceiverRegistration, error) {
		if looked || h.ReceiverRegistrations == nil {
			return found, nil
		}
		registration, err := h.ReceiverRegistrations.FindByName(ctx, issuer, receiver)
		if err != nil {
			return nil, err
		}
		looked, found = true, registration
		return found, nil
	}
}

// PollResponder answers the poll requests of receivers (RFC 8936): what stands behind the poll
// endpoint of a transmitter (SsfPollService in Java). PollService is the one of the library;
// an application gives another with Options.Polls to answer in another way.
type PollResponder interface {
	// Poll answers a poll request (RFC 8936, section 2.2): it removes what the receiver
	// acknowledges or reports as erroneous, and returns what waits. request has the members
	// of the request body, maxEvents, returnImmediately, ack and setErrs, and the answer the
	// ones of the response, sets and moreAvailable. A request for a stream the receiver does
	// not have or that is not polled, or one that cannot be read, is refused with an *Error.
	Poll(ctx context.Context, receiver, streamID string, request ssf.Claims) (ssf.Claims, error)
}

// PollResponderFunc is a function as a PollResponder.
type PollResponderFunc func(ctx context.Context, receiver, streamID string, request ssf.Claims) (ssf.Claims, error)

// Poll implements PollResponder.
func (f PollResponderFunc) Poll(ctx context.Context, receiver, streamID string, request ssf.Claims) (ssf.Claims, error) {
	return f(ctx, receiver, streamID, request)
}

// how often one poll reads what waits for a stream, where it drops SETs of an earlier
// generation of it and reads again for the places they took
const maxPollReads = 4

// PollService answers the poll requests of receivers (RFC 8936) from the OutboxStore, at once,
// also for returnImmediately: false: long polling is optional (RFC 8936, section 2.2), and
// this one does not hold requests (DefaultSsfPollService in Java). What the receiver
// acknowledges is recorded as delivered. A SET the receiver reports an error for is given up,
// as the receiver would refuse it again. A paused or disabled stream returns nothing but the
// event that says so.
//
// It reads the entries of the kind OutboxPoll that OutboxSETDelivery wrote for the stream.
type PollService struct {
	// StatusIndependent gives the event types a stream hands out also while it is paused or
	// disabled; the stream updated event if nil.
	StatusIndependent StatusIndependentEventTypes
	// Metrics is told of every poll that is answered and of every SET a receiver reports an
	// error for; NoopMetrics if nil.
	Metrics Metrics

	settings Settings
	streams  *StreamService
	store    OutboxStore
	listener OutboxListener
	log      *slog.Logger
}

// NewPollService answers polls for the streams of the stream service from the outbox.
// listener is told of a SET the receiver reported an error for (RFC 8936, section 2.4,
// setErrs): it is given up with the cause ReceiverError.
func NewPollService(settings Settings, streams *StreamService, store OutboxStore, listener OutboxListener, log *slog.Logger) *PollService {
	return &PollService{settings: settings.normalized(), streams: streams, store: store, listener: listener, log: orDiscard(log)}
}

// Poll answers the poll request of a receiver for its stream: the members of the request body
// in, those of the response out. It is refused with an *Error for a stream the receiver does
// not have or that is not polled, and for a request that cannot be read.
func (p *PollService) Poll(ctx context.Context, receiver, streamID string, request ssf.Claims) (ssf.Claims, error) {
	stream, err := p.streams.EventStream(ctx, receiver, streamID)
	if err != nil {
		return nil, err
	}
	if stream.IsPush() {
		return nil, refused(NotFound, "The stream is not polled")
	}
	owner := OutboxOwner{Kind: OutboxPoll, Issuer: p.settings.Issuer, Name: stream.StreamID()}
	// the whole request is read before any of it is acted on: a request that is refused (RFC
	// 8936, section 2.4.4 answers with 400) has acknowledged nothing
	acknowledged, err := stringsOf(request[ssf.PollAck], ssf.PollAck)
	if err != nil {
		return nil, err
	}
	// the receiver would report the same error for the same SET again
	reasons := map[string]string{}
	if reported := request[ssf.PollSetErrs]; reported != nil {
		setErrs, ok := reported.(map[string]any)
		if !ok {
			return nil, refused(InvalidRequest, "setErrs must be an object")
		}
		for jti, reason := range setErrs {
			encoded, _ := json.Marshal(reason)
			reasons[jti] = string(encoded)
		}
	}
	maxEvents := p.settings.MaxPollEvents
	if asked := request[ssf.PollMaxEvents]; asked != nil {
		// as a float: a number that is too large or too small for an int would wrap to one
		// that looks good, and -0.5 would be cut to 0
		number := math.NaN()
		switch value := asked.(type) {
		case float64:
			number = value
		case json.Number:
			if parsed, err := value.Float64(); err == nil {
				number = parsed
			}
		case int:
			number = float64(value)
		case int64:
			number = float64(value)
		}
		if math.IsNaN(number) || number < 0 || number != math.Trunc(number) {
			return nil, refused(InvalidRequest, "maxEvents must be an integer that is not negative")
		}
		if number < float64(maxEvents) {
			maxEvents = int(number)
		}
	}
	settled, refusedByReceiver := 0, 0
	if len(acknowledged) > 0 {
		// what the receiver names without having it is not counted
		taken, err := p.store.Acknowledge(ctx, owner, acknowledged)
		if err != nil {
			return nil, err
		}
		settled = len(taken)
	}
	if len(reasons) > 0 {
		rejected, err := p.store.Reject(ctx, owner, reasons)
		if err != nil {
			return nil, err
		}
		refusedByReceiver = len(rejected)
		for _, dead := range rejected {
			p.givenUp(stream, dead, reasons[dead.CorrelationID])
		}
	}
	sets := map[string]any{}
	now := stream
	// read again where SETs of an earlier generation were dropped: they took places of the
	// answer that the SETs behind them are to have, or a receiver that asks for one SET at a
	// time waits an interval for each that was dropped. No more often than this, so that one
	// poll does not clear an outbox of any size
	for read := 0; read < maxPollReads; read++ {
		pending, err := p.store.FindPending(ctx, owner, maxEvents)
		if err != nil {
			return nil, err
		}
		// the stream as it is now that what waits for it is read, not as it was when the poll
		// began: disabled and enabled again meanwhile, it has another generation, and what
		// was read may be of the one before as well as of this one
		if now, err = p.streams.Refresh(ctx, stream); err != nil {
			return nil, err
		}
		// the answer is of this read alone
		sets = map[string]any{}
		if now.IsPush() {
			// pushed to by now: what waited went that way with the change
			break
		}
		// asked when it matters only, and once: it may take a look at the registration of
		// the receiver
		var types []string
		whatever := func(eventType string) (bool, error) {
			if types == nil {
				if types, err = p.StatusIndependent.of(ctx, now); err != nil {
					return false, err
				}
			}
			return oneOf(types, eventType), nil
		}
		var earlier []string
		for _, entry := range pending {
			// never what was queued for the stream as it was before it was last disabled, by
			// a publisher that had read it before: that is dropped
			if isOfAnEarlierGeneration(entry, now.Metadata.Generation) {
				independent, err := whatever(entry.Type)
				if err != nil {
					return nil, err
				}
				if !independent {
					earlier = append(earlier, entry.ID)
					continue
				}
			}
			// a stream that is paused or disabled hands out the event that says so (SSF 1.0,
			// section 8.1.5) and nothing else; what else waits for it is held
			if !now.IsEnabled() {
				independent, err := whatever(entry.Type)
				if err != nil {
					return nil, err
				}
				if !independent {
					continue
				}
			}
			sets[entry.CorrelationID] = entry.Payload
		}
		if len(earlier) == 0 {
			break
		}
		if _, err := p.store.Delete(ctx, OutboxPoll, earlier); err != nil {
			return nil, err
		}
	}
	waiting, err := p.store.Count(ctx, owner, OutboxPending)
	if err != nil {
		return nil, err
	}
	orNoMetrics(p.Metrics).Polled(p.settings.Issuer, stream.Receiver, len(sets), settled, refusedByReceiver)
	return ssf.Claims{ssf.PollSets: sets, ssf.PollMoreAvailable: now.IsEnabled() && waiting > int64(len(sets))}, nil
}

// givenUp: a SET the receiver reported an error for counts as a dead letter like one that was
// given up for another cause, and the listener of the outbox is told of it.
func (p *PollService) givenUp(stream *EventStream, dead OutboxEntry, reason string) {
	p.log.Warn("The receiver of a stream reported an error for a SET; it is not sent again", "stream", stream.StreamID(), "jti", dead.CorrelationID)
	p.log.Debug("The error a receiver reported for a SET", "jti", dead.CorrelationID, "error", reason)
	orNoMetrics(p.Metrics).DeadLettered(p.settings.Issuer, stream.Receiver, ssf.Poll, strings.ToLower(string(ReceiverError)))
	if p.listener.OnDeadLetter == nil {
		return
	}
	defer func() {
		// as with the drainer: what a listener does changes nothing
		if recovered := recover(); recovered != nil {
			p.log.Warn("A listener of the outbox panicked", "panic", recovered)
		}
	}()
	p.listener.OnDeadLetter(dead, ReceiverError, reason)
}

func stringsOf(value any, name string) ([]string, error) {
	if value == nil {
		return nil, nil
	}
	values, ok := value.([]any)
	if !ok {
		if typed, ok := value.([]string); ok {
			return typed, nil
		}
		return nil, refused(InvalidRequest, "%s must be an array of strings", name)
	}
	result := make([]string, 0, len(values))
	for _, element := range values {
		text, ok := element.(string)
		if !ok {
			return nil, refused(InvalidRequest, "%s must be an array of strings", name)
		}
		result = append(result, text)
	}
	return result, nil
}
