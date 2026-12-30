package transmitter_test

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/ssf/eventtypes"
	"github.com/easyssf/easyssf-go/transmitter"
)

// SsfTransmitterMetricsTests: what a transmitter tells its metrics. The pushes run when a
// test says so and time passes when it says so.

// recordingMetrics counts what it is told by what would be the labels of a meter.
type recordingMetrics struct {
	mu     sync.Mutex
	counts map[string]int
	outbox transmitter.OutboxStore
}

func (m *recordingMetrics) add(n int, name string, labels ...any) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.counts == nil {
		m.counts = map[string]int{}
	}
	m.counts[strings.TrimSpace(name+" "+strings.TrimSpace(fmt.Sprintln(labels...)))] += n
}

// count is how often something was counted under a name and its labels.
func (m *recordingMetrics) count(key string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.counts[key]
}

// named is how much was counted under a name, whatever the labels.
func (m *recordingMetrics) named(name string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	total := 0
	for key, count := range m.counts {
		if key == name || strings.HasPrefix(key, name+" ") {
			total += count
		}
	}
	return total
}

func (m *recordingMetrics) TransmitterStarted(issuer string, outbox transmitter.OutboxStore) {
	m.add(1, "started", issuer)
	m.mu.Lock()
	m.outbox = outbox
	m.mu.Unlock()
}
func (m *recordingMetrics) TransmitterStopped(issuer string) { m.add(1, "stopped", issuer) }
func (m *recordingMetrics) EventQueued(issuer, receiver string, delivery ssf.DeliveryMethod, eventType string) {
	m.add(1, "events", issuer, receiver, delivery, eventtypes.AliasOf(eventType))
}
func (m *recordingMetrics) EventSuppressed(_, receiver string, reason transmitter.SuppressReason) {
	m.add(1, "events.suppressed", receiver, reason)
}
func (m *recordingMetrics) Pushed(_, receiver string, outcome transmitter.PushMetric, _ time.Duration) {
	m.add(1, "push", receiver, outcome)
}
func (m *recordingMetrics) DeadLettered(_, receiver string, delivery ssf.DeliveryMethod, cause string) {
	m.add(1, "dead.letters", receiver, delivery, cause)
}
func (m *recordingMetrics) Polled(_, receiver string, served, acknowledged, rejected int) {
	m.add(1, "poll.requests", receiver)
	m.add(served, "poll.served", receiver)
	m.add(acknowledged, "poll.acknowledged", receiver)
	m.add(rejected, "poll.rejected", receiver)
}
func (m *recordingMetrics) VerificationRequested(_, receiver string) {
	m.add(1, "verifications", receiver)
}
func (m *recordingMetrics) VerificationRefused(_, receiver string) {
	m.add(1, "verifications.refused", receiver)
}

// entries is the gauge of the outbox: how many SETs of a delivery have a status.
func (m *recordingMetrics) entries(t *testing.T, kind string, status transmitter.OutboxStatus) int64 {
	t.Helper()
	counts, err := m.outbox.CountByStatus(ctx, kind, issuer)
	if err != nil {
		t.Fatal(err)
	}
	return counts[status]
}

func (m *recordingMetrics) assert(t *testing.T, expected int, key string) {
	t.Helper()
	if counted := m.count(key); counted != expected {
		m.mu.Lock()
		defer m.mu.Unlock()
		t.Fatalf("%q was counted %d times, not %d: %v", key, counted, expected, m.counts)
	}
}

// measured is a transmitter that tells the metrics, with a backoff of two attempts a second
// apart and without an interval between verifications, as the tests ask in quick succession.
func measured(t *testing.T, customize ...func(settings *transmitter.Settings, options *transmitter.Options)) (*fixture, *recordingMetrics) {
	t.Helper()
	metrics := &recordingMetrics{}
	return newFixture(t, append([]func(settings *transmitter.Settings, options *transmitter.Options){
		func(settings *transmitter.Settings, options *transmitter.Options) {
			settings.MinVerificationInterval = 0
			options.Metrics = metrics
			push := transmitter.DefaultOutboxSettings(transmitter.OutboxPush)
			push.Backoff = transmitter.OutboxBackoff{MaxAttempts: 2, Delays: []time.Duration{time.Second}}
			options.PushSettings = &push
		}}, customize...)...), metrics
}

func TestStreamsThatGetNoEventAreCountedByReason(t *testing.T) {
	f, metrics := measured(t)
	f.create("other", ssf.PollRequest([]string{"CaepCredentialChange"}, ""))
	f.setStatus("disabled", f.create("disabled", polling()), "disabled")
	f.publish("CaepSessionRevoked", "alice")
	metrics.assert(t, 1, "events.suppressed other event_not_requested")
	metrics.assert(t, 1, "events.suppressed disabled stream_disabled")
	if queued := metrics.named("events"); queued != 0 {
		t.Fatalf("%d events are counted as queued", queued)
	}
}

func TestStreamThatIsRuledOutBySubjectOrFilterIsCountedByReason(t *testing.T) {
	f, metrics := measured(t, func(_ *transmitter.Settings, options *transmitter.Options) {
		options.EventFilter = func(stream *transmitter.EventStream, _ string, _ *ssf.Subject) bool {
			return stream.Receiver != "filtered"
		}
	})
	f.create("filtered", polling())
	excluding := f.create("excluding", polling())
	if err := f.transmitter.Streams().RemoveSubject(ctx, "excluding", excluding.StreamID(), ssf.IssSub(issuer, "alice")); err != nil {
		t.Fatal(err)
	}
	f.publish("CaepSessionRevoked", "alice")
	metrics.assert(t, 1, "events.suppressed filtered filter")
	metrics.assert(t, 1, "events.suppressed excluding subject")
}

func TestEventWhoseSETIsTooLargeIsCountedAndNotAsQueued(t *testing.T) {
	f, metrics := measured(t)
	f.create("acme", polling())
	large := ssf.NewGenericEvent("CaepSessionRevoked", ssf.Claims{"reason_admin": ssf.Claims{"en": strings.Repeat("x", 70_000)}})
	if _, err := f.transmitter.Publish(ctx, large, ssf.IssSub(issuer, "alice")); err == nil {
		t.Fatal("a SET that is too large is published")
	}
	metrics.assert(t, 1, "events.suppressed acme too_large")
	if queued := metrics.named("events"); queued != 0 {
		t.Fatalf("%d events are counted as queued", queued)
	}
}

func publishUnder(t *testing.T, f *fixture, key string) []string {
	t.Helper()
	jtis, err := f.transmitter.PublishWith(ctx, ssf.NewGenericEvent("CaepSessionRevoked", nil), ssf.IssSub(issuer, "alice"),
		transmitter.Publication{IdempotencyKey: key})
	if err != nil {
		t.Fatal(err)
	}
	return jtis
}

// forgetfulOutbox is asked before the other publish stored its SET: it has none.
type forgetfulOutbox struct {
	*transmitter.InMemoryOutboxStore
}

func (forgetfulOutbox) Find(context.Context, transmitter.OutboxOwner, string) (*transmitter.OutboxEntry, error) {
	return nil, nil
}

func TestEventPublishedTwiceAtTheSameMomentUnderItsKeyIsCountedOnce(t *testing.T) {
	f, metrics := measured(t, func(_ *transmitter.Settings, options *transmitter.Options) {
		options.OutboxStore = forgetfulOutbox{transmitter.NewInMemoryOutboxStore(options.Clock)}
	})
	f.create("acme", polling())
	first, second := publishUnder(t, f, "logout-1"), publishUnder(t, f, "logout-1")
	if len(first) != 1 || len(second) != 1 || first[0] != second[0] {
		t.Fatalf("%v %v", first, second)
	}
	metrics.assert(t, 1, "events "+issuer+" acme poll CaepSessionRevoked")
	metrics.assert(t, 1, "events.suppressed acme duplicate")
}

func TestEventPublishedAgainUnderItsKeyIsCountedOnce(t *testing.T) {
	f, metrics := measured(t)
	f.create("acme", polling())
	publishUnder(t, f, "logout-4711")
	publishUnder(t, f, "logout-4711")
	metrics.assert(t, 1, "events "+issuer+" acme poll CaepSessionRevoked")
	metrics.assert(t, 1, "events.suppressed acme duplicate")
}

func TestPushesAreCountedByOutcome(t *testing.T) {
	f, metrics := measured(t)
	stream := f.create("acme", pushTo(t, "acme"))
	f.publish("CaepSessionRevoked", "alice")
	f.push()
	metrics.assert(t, 1, "events "+issuer+" acme push CaepSessionRevoked")
	metrics.assert(t, 1, "push acme delivered")
	if delivered := metrics.entries(t, transmitter.OutboxPush, transmitter.OutboxDelivered); delivered != 1 {
		t.Fatalf("%d delivered", delivered)
	}

	if err := f.verify("acme", stream, "state"); err != nil {
		t.Fatal(err)
	}
	f.push()
	metrics.assert(t, 1, "verifications acme")

	// refused once, then down until the attempts are used up
	f.pusher.answer(transmitter.PushResult{Outcome: transmitter.PushRefused, Status: 400, Error: "invalid_request"})
	f.publish("CaepSessionRevoked", "alice")
	f.push()
	metrics.assert(t, 1, "push acme refused")
	metrics.assert(t, 1, "dead.letters acme push handler")

	down := transmitter.PushResult{Outcome: transmitter.PushFailed, Status: 503, Error: "HTTP 503"}
	f.pusher.answer(down, down)
	f.publish("CaepSessionRevoked", "alice")
	f.push()
	if pending := metrics.entries(t, transmitter.OutboxPush, transmitter.OutboxPending); pending != 1 {
		t.Fatalf("%d pending", pending)
	}
	f.clock.Advance(time.Second)
	f.push()
	metrics.assert(t, 2, "push acme retry")
	metrics.assert(t, 1, "dead.letters acme push attempts_exhausted")
	if dead := metrics.entries(t, transmitter.OutboxPush, transmitter.OutboxDeadLetter); dead != 2 {
		t.Fatalf("%d dead letters", dead)
	}

	// a receiver that asks for patience is another outcome than one that is down
	f.pusher.answer(transmitter.PushResult{Outcome: transmitter.PushFailed, Status: 429, AsksToWait: true, RetryAfter: time.Minute})
	f.publish("CaepSessionRevoked", "alice")
	f.push()
	metrics.assert(t, 1, "push acme deferred")
}

func TestSETThatHasNowhereToGoIsCountedAndNotPushed(t *testing.T) {
	allowed := true
	streams := transmitter.NewInMemoryStreamStore()
	f, metrics := measured(t, func(_ *transmitter.Settings, options *transmitter.Options) {
		options.StreamStore = streams
		options.PushEndpointPolicy = transmitter.StandardPushEndpointPolicy().And(
			func(context.Context, *url.URL, transmitter.PushEndpointContext) string {
				if allowed {
					return ""
				}
				return "not any more"
			})
	})
	f.create("acme", pushTo(t, "acme"))
	gone := f.create("gone", pushTo(t, "gone"))
	f.publish("CaepSessionRevoked", "alice")
	// the transmitter does not push to the one any more, and the stream of the other is gone
	allowed = false
	if _, err := streams.Delete(ctx, issuer, gone.StreamID()); err != nil {
		t.Fatal(err)
	}
	f.push()
	metrics.assert(t, 1, "push acme not_allowed")
	metrics.assert(t, 1, "push gone orphaned")
	metrics.assert(t, 1, "dead.letters gone push orphaned")
	if pushed := len(f.pusher.requests()); pushed != 0 {
		t.Fatalf("%d SETs were pushed", pushed)
	}
}

func TestPollsAreCountedWithWhatTheyFetchAndSettle(t *testing.T) {
	var givenUp []string
	f, metrics := measured(t, func(_ *transmitter.Settings, options *transmitter.Options) {
		options.OutboxListener = transmitter.OutboxListener{OnDeadLetter: func(entry transmitter.OutboxEntry, cause transmitter.DeadLetterCause, _ string) {
			givenUp = append(givenUp, fmt.Sprint(entry.CorrelationID, " ", cause, " ", entry.DeadLetterCause))
		}}
	})
	stream := f.create("acme", polling())
	first, second := f.publish("CaepSessionRevoked", "alice")[0], f.publish("CaepSessionRevoked", "alice")[0]
	if pending := metrics.entries(t, transmitter.OutboxPoll, transmitter.OutboxPending); pending != 2 {
		t.Fatalf("%d pending", pending)
	}
	polls := f.transmitter.PollService()
	if _, err := polls.Poll(ctx, "acme", stream.StreamID(), ssf.Claims{}); err != nil {
		t.Fatal(err)
	}
	if _, err := polls.Poll(ctx, "acme", stream.StreamID(), ssf.Claims{"ack": []any{first, "unknown"},
		"setErrs": map[string]any{second: map[string]any{"err": "invalid_key"}}}); err != nil {
		t.Fatal(err)
	}
	metrics.assert(t, 2, "poll.requests acme")
	metrics.assert(t, 2, "poll.served acme")
	// what the receiver names without having it is not counted
	metrics.assert(t, 1, "poll.acknowledged acme")
	metrics.assert(t, 1, "poll.rejected acme")
	// and what the receiver refused is a dead letter like any other, counted once
	metrics.assert(t, 1, "dead.letters acme poll receiver_error")
	// the listener hears of it with the entry as it is stored
	if len(givenUp) != 1 || givenUp[0] != second+" RECEIVER_ERROR RECEIVER_ERROR" {
		t.Fatalf("%v", givenUp)
	}
	if pending := metrics.entries(t, transmitter.OutboxPoll, transmitter.OutboxPending); pending != 0 {
		t.Fatalf("%d pending", pending)
	}
}

func TestVerificationThatComesTooSoonIsCountedAsRefused(t *testing.T) {
	f, metrics := measured(t, func(settings *transmitter.Settings, _ *transmitter.Options) {
		settings.MinVerificationInterval = time.Minute
	})
	stream := f.create("acme", polling())
	if err := f.verify("acme", stream, "first"); err != nil {
		t.Fatal(err)
	}
	if err := f.verify("acme", stream, "at once"); err == nil {
		t.Fatal("a verification that comes too soon is taken")
	}
	metrics.assert(t, 1, "verifications acme")
	metrics.assert(t, 1, "verifications.refused acme")
}

func TestMetricsOfATransmitterAreToldWhenItComesAndGoes(t *testing.T) {
	f, metrics := measured(t)
	metrics.assert(t, 1, "started "+issuer)
	metrics.assert(t, 0, "stopped "+issuer)
	f.transmitter.Stop(ctx)
	f.transmitter.Stop(ctx)
	metrics.assert(t, 1, "stopped "+issuer)
	// a transmitter without metrics counts nothing and works as before
	plain := newFixture(t)
	plain.create("acme", polling())
	if len(plain.publish("CaepSessionRevoked", "alice")) != 1 {
		t.Fatal("not published")
	}
}
