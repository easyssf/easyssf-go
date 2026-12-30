package transmitter

import "context"

// ObservedSET is a SET of a stream, as a tracer is told of it.
type ObservedSET struct {
	// Issuer is the issuer of the transmitter.
	Issuer string
	// Receiver is the name of the receiver of the stream.
	Receiver string
	// StreamID is the identifier of the stream.
	StreamID string
	// JTI is the jti of the SET.
	JTI string
	// EventType is the event type of the SET, as a URI.
	EventType string
}

// Observations lets a tracer follow an event through a transmitter: from where the
// application publishes it, over the SET that is queued for each stream, to the push that
// delivers that SET, which may happen later and on another node (SsfTransmitterObservations in
// Java). NoopObservations observes nothing and is what a transmitter has unless it is given
// another; embed it to observe only some of it.
//
// The interface knows no tracing library. An implementation for OpenTelemetry starts a span of
// kind internal, producer, consumer and client in the four methods, and is the application's
// or a module of its own when it comes: the Java library names its observations
// easyssf.transmitter.publish, .enqueue, .deliver and .send.
//
// Each method is handed what it observes as a function, which it runs exactly once, on the
// calling goroutine, with a context that carries its span; what the function returns is
// returned.
//
// What links a push to its publication is a small map a tracer hands over when a SET is
// queued (Queued) and gets back when it is pushed (Push): the headers of W3C Trace Context,
// traceparent and tracestate, for most tracers. The transmitter keeps the map with the SET in
// its outbox and does not look into it.
//
// A receiver is told nothing of a trace, unless its registration says that its pushes carry
// the trace context (ReceiverRegistration.TracePropagation): then the request of a push gets
// the headers Send hands out.
type Observations interface {
	// Publish observes the publication of an event: finding its streams, and signing and
	// queueing a SET for each. Not a push, which follows by itself. eventType is a URI.
	Publish(ctx context.Context, issuer, eventType string, action func(ctx context.Context) error) error
	// Queued: a SET is queued, on the goroutine that publishes its event and inside Publish
	// if the event was published by the application: a SET about a stream itself, such as a
	// verification event, is queued without. store queues the SET. It is handed what a push
	// of the SET is linked to this moment by, which is kept with the SET: nil if nothing is
	// traced, names and values short strings, as HTTP headers are. It says whether the SET was
	// queued: not if its stream had it already, as it has when an event is published twice at
	// the same moment under one idempotency key.
	Queued(ctx context.Context, set ObservedSET, store func(ctx context.Context, carried map[string]string) (bool, error)) (bool, error)
	// Push observes one push of a SET, on the goroutine that pushes. carried is what Queued
	// handed over for the SET, nil if nothing. action pushes and names what became of it in a
	// word: delivered, retry, defer, dead_letter or orphaned.
	Push(ctx context.Context, set ObservedSET, carried map[string]string, action func(ctx context.Context) (outcome string))
	// Send observes the request of a push to a receiver that continues the trace of the
	// transmitter: called inside Push, and only where the registration of the receiver says
	// that its pushes carry the trace context. exchange sends the request with the headers it
	// is handed: the trace context as the receiver reads it, traceparent and tracestate for
	// most tracers; nil if nothing is traced.
	Send(ctx context.Context, set ObservedSET, exchange func(ctx context.Context, headers map[string]string))
}

// NoopObservations observes nothing. Embed it in an Observations implementation to observe
// only some of what a transmitter does.
type NoopObservations struct{}

// Publish implements Observations.
func (NoopObservations) Publish(ctx context.Context, _, _ string, action func(ctx context.Context) error) error {
	return action(ctx)
}

// Queued implements Observations.
func (NoopObservations) Queued(ctx context.Context, _ ObservedSET, store func(ctx context.Context, carried map[string]string) (bool, error)) (bool, error) {
	return store(ctx, nil)
}

// Push implements Observations.
func (NoopObservations) Push(ctx context.Context, _ ObservedSET, _ map[string]string, action func(ctx context.Context) string) {
	action(ctx)
}

// Send implements Observations.
func (NoopObservations) Send(ctx context.Context, _ ObservedSET, exchange func(ctx context.Context, headers map[string]string)) {
	exchange(ctx, nil)
}

func orNoObservations(observations Observations) Observations {
	if observations == nil {
		return NoopObservations{}
	}
	return observations
}

// outcomeWord names what became of an entry for a tracer.
func outcomeWord(result OutboxResult) string {
	switch result.Outcome {
	case OutcomeDelivered:
		return "delivered"
	case OutcomeRetry:
		return "retry"
	case OutcomeDefer:
		return "defer"
	case OutcomeDeadLetter:
		return "dead_letter"
	case OutcomeOrphaned:
		return "orphaned"
	}
	return "unknown"
}
