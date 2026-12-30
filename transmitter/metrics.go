package transmitter

import (
	"strings"
	"time"

	"github.com/easyssf/easyssf-go/ssf"
)

// SuppressReason is why a stream did not get an event that was published.
type SuppressReason string

const (
	// SuppressedStreamDisabled: the stream is disabled (SSF 1.0, section 8.1.2).
	SuppressedStreamDisabled SuppressReason = "stream_disabled"
	// SuppressedEventNotRequested: the stream does not deliver the event type.
	SuppressedEventNotRequested SuppressReason = "event_not_requested"
	// SuppressedSubject: what the receiver registered about the subject rules the event out
	// (SSF 1.0, section 8.1.3).
	SuppressedSubject SuppressReason = "subject"
	// SuppressedFilter: the filter of the application refused the event for the stream.
	SuppressedFilter SuppressReason = "filter"
	// SuppressedDuplicate: the event was published before under the same idempotency key, and
	// the stream has its SET from then.
	SuppressedDuplicate SuppressReason = "duplicate"
	// SuppressedTooLarge: the SET of the event is larger than the transmitter allows
	// (Settings.MaxSETSize); publishing the event failed.
	SuppressedTooLarge SuppressReason = "too_large"
)

// PushMetric is what became of one push request, as the metrics tell pushes apart.
type PushMetric string

const (
	// PushDelivered: the receiver took the SET.
	PushDelivered PushMetric = "delivered"
	// PushRefusedByReceiver: the receiver refused the SET (RFC 8935, section 2.3); it is not
	// sent again.
	PushRefusedByReceiver PushMetric = "refused"
	// PushDeferred: the receiver asked for patience (Retry-After).
	PushDeferred PushMetric = "deferred"
	// PushRetry: the push failed and is tried again, unless it was the last attempt.
	PushRetry PushMetric = "retry"
	// PushOrphaned: nothing was sent: the stream of the SET is gone.
	PushOrphaned PushMetric = "orphaned"
	// PushNotAllowed: nothing was sent: the transmitter does not push to the endpoint of the
	// stream (any more), as its PushEndpointPolicy says.
	PushNotAllowed PushMetric = "not_allowed"
)

// Metrics is told what a transmitter does, to count and time it (SsfTransmitterMetrics in
// Java). NoopMetrics records nothing and is the default; embed it in an implementation to
// record only some of it. An implementation for OpenTelemetry or Prometheus is the
// application's, or a module of its own when it comes: the Java library records with
// Micrometer under the names in the comments, which an implementation does well to keep.
//
// A transmitter is named by its issuer and a receiver by its name, which become labels: the
// number of series grows with the number of receivers. The methods are called from the
// goroutines that publish, push and answer requests, so an implementation is safe for
// concurrent use and does not block.
type Metrics interface {
	// TransmitterStarted: a transmitter was made, and its outbox can be looked at from now on:
	// the gauge easyssf.transmitter.outbox.entries by delivery and status, from
	// OutboxStore.CountByStatus.
	TransmitterStarted(issuer string, outbox OutboxStore)
	// TransmitterStopped: a transmitter was stopped.
	TransmitterStopped(issuer string)
	// EventQueued: a SET was made for a stream and handed to the delivery
	// (easyssf.transmitter.events). eventType is a URI.
	EventQueued(issuer, receiver string, delivery ssf.DeliveryMethod, eventType string)
	// EventSuppressed: a stream did not get an event that was published
	// (easyssf.transmitter.events.suppressed).
	EventSuppressed(issuer, receiver string, reason SuppressReason)
	// Pushed: a SET was pushed, or found to have nowhere to go (easyssf.transmitter.push).
	// duration is how long the receiver took to answer, 0 if nothing was sent.
	Pushed(issuer, receiver string, outcome PushMetric, duration time.Duration)
	// DeadLettered: a SET was given up (easyssf.transmitter.dead.letters). cause is why, the
	// DeadLetterCause in lower case: attempts_exhausted, handler for a SET the receiver
	// refused, orphaned, pending_max_age or receiver_error.
	DeadLettered(issuer, receiver string, delivery ssf.DeliveryMethod, cause string)
	// Polled: a poll request was answered (RFC 8936; easyssf.transmitter.poll.requests,
	// .served, .acknowledged and .rejected). served is how many SETs the response carried,
	// acknowledged how many the request acknowledged, rejected how many it reported an error
	// for.
	Polled(issuer, receiver string, served, acknowledged, rejected int)
	// VerificationRequested: a verification event was queued for a stream (SSF 1.0, section
	// 8.1.4; easyssf.transmitter.verifications).
	VerificationRequested(issuer, receiver string)
	// VerificationRefused: a verification request of a receiver was refused with 429: it came
	// sooner after the one before than min_verification_interval allows (SSF 1.0, section
	// 8.1.4.2; easyssf.transmitter.verifications.refused). Many of them tell of a receiver
	// that asks in a loop.
	VerificationRefused(issuer, receiver string)
}

// NoopMetrics records nothing. Embed it in a Metrics implementation to record only some of
// the metrics.
type NoopMetrics struct{}

// TransmitterStarted implements Metrics.
func (NoopMetrics) TransmitterStarted(string, OutboxStore) {}

// TransmitterStopped implements Metrics.
func (NoopMetrics) TransmitterStopped(string) {}

// EventQueued implements Metrics.
func (NoopMetrics) EventQueued(string, string, ssf.DeliveryMethod, string) {}

// EventSuppressed implements Metrics.
func (NoopMetrics) EventSuppressed(string, string, SuppressReason) {}

// Pushed implements Metrics.
func (NoopMetrics) Pushed(string, string, PushMetric, time.Duration) {}

// DeadLettered implements Metrics.
func (NoopMetrics) DeadLettered(string, string, ssf.DeliveryMethod, string) {}

// Polled implements Metrics.
func (NoopMetrics) Polled(string, string, int, int, int) {}

// VerificationRequested implements Metrics.
func (NoopMetrics) VerificationRequested(string, string) {}

// VerificationRefused implements Metrics.
func (NoopMetrics) VerificationRefused(string, string) {}

func orNoMetrics(metrics Metrics) Metrics {
	if metrics == nil {
		return NoopMetrics{}
	}
	return metrics
}

// deliveryOf is the delivery method the entries of a kind are delivered by.
func deliveryOf(kind string) ssf.DeliveryMethod {
	if kind == OutboxPush {
		return ssf.Push
	}
	return ssf.Poll
}

// withDeadLetters is a listener of the outbox that tells the metrics of every SET that is
// given up, pushed or polled, before it tells the listener of the application.
func withDeadLetters(listener OutboxListener, metrics Metrics) OutboxListener {
	if _, noop := metrics.(NoopMetrics); metrics == nil || noop {
		return listener
	}
	application := listener.OnDeadLetter
	listener.OnDeadLetter = func(entry OutboxEntry, cause DeadLetterCause, message string) {
		metrics.DeadLettered(entry.Issuer, entry.Container, deliveryOf(entry.Kind), strings.ToLower(string(cause)))
		if application != nil {
			application(entry, cause, message)
		}
	}
	return listener
}
