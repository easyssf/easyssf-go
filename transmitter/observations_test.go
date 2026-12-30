package transmitter_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/ssf/eventtypes"
	"github.com/easyssf/easyssf-go/transmitter"
)

// SsfTransmitterObservationsTests: what a tracer is told of an event on its way through a
// transmitter, and how a push is linked to the publication it comes from.

// tracer stands for a tracer: it gives every span that is sent from a name of its own, as a
// propagator writes a traceparent, and notes the spans as they end, with what a span that
// receives was handed.
type tracer struct {
	mu    sync.Mutex
	spans []string
	ids   int
}

func (r *tracer) next() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ids++
	return fmt.Sprintf("span-%d", r.ids)
}

func (r *tracer) ended(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.spans = append(r.spans, fmt.Sprintf(format, args...))
}

func (r *tracer) all() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.spans...)
}

func (r *tracer) clear() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.spans = nil
}

func (r *tracer) Publish(ctx context.Context, _, eventType string, action func(ctx context.Context) error) error {
	err := action(ctx)
	if err != nil {
		r.ended("publish [event=%s] error=%v", eventtypes.AliasOf(eventType), err)
	} else {
		r.ended("publish [event=%s]", eventtypes.AliasOf(eventType))
	}
	return err
}

func (r *tracer) Queued(ctx context.Context, set transmitter.ObservedSET, store func(ctx context.Context, carried map[string]string) (bool, error)) (bool, error) {
	queued, err := store(ctx, map[string]string{"traceparent": r.next()})
	outcome := "duplicate"
	if queued {
		outcome = "queued"
	}
	r.ended("enqueue [event=%s, outcome=%s, receiver=%s]", eventtypes.AliasOf(set.EventType), outcome, set.Receiver)
	return queued, err
}

func (r *tracer) Push(ctx context.Context, set transmitter.ObservedSET, carried map[string]string, action func(ctx context.Context) string) {
	outcome := action(ctx)
	r.ended("deliver [event=%s, outcome=%s, receiver=%s] parent=%s", eventtypes.AliasOf(set.EventType), outcome, set.Receiver, carried["traceparent"])
}

func (r *tracer) Send(ctx context.Context, set transmitter.ObservedSET, exchange func(ctx context.Context, headers map[string]string)) {
	exchange(ctx, map[string]string{"traceparent": r.next()})
	r.ended("send [event=%s, receiver=%s]", eventtypes.AliasOf(set.EventType), set.Receiver)
}

// observed is a transmitter a tracer follows, whose pushes run on the goroutine that
// publishes.
func observed(t *testing.T, observations transmitter.Observations, customize ...func(settings *transmitter.Settings, options *transmitter.Options)) *fixture {
	t.Helper()
	return newFixture(t, append([]func(settings *transmitter.Settings, options *transmitter.Options){
		func(settings *transmitter.Settings, options *transmitter.Options) {
			settings.MinVerificationInterval = 0
			options.Observations, options.Execute = observations, func(tick func()) { tick() }
		}}, customize...)...)
}

func (f *fixture) pushEntries(status transmitter.OutboxStatus) []transmitter.OutboxEntry {
	f.t.Helper()
	entries, err := f.transmitter.Outbox().Entries(ctx, transmitter.OutboxPush, status, 10)
	if err != nil {
		f.t.Fatal(err)
	}
	return entries
}

func TestNothingIsKeptWithASETWhenNothingIsTraced(t *testing.T) {
	for _, observations := range []transmitter.Observations{nil, transmitter.NoopObservations{}} {
		f := observed(t, observations)
		f.create("acme", pushTo(t, "acme"))
		f.publish("CaepSessionRevoked", "alice")
		if delivered := f.pushEntries(transmitter.OutboxDelivered); len(f.pusher.requests()) != 1 || len(delivered) != 1 || delivered[0].Metadata != "" {
			t.Fatalf("%v", delivered)
		}
	}
}

// pushingTo is a transmitter that pushes over HTTP to a receiver that notes the headers it
// gets, with the registrations of some of its receivers.
func pushingTo(t *testing.T, receiver *lined, observations transmitter.Observations, known ...*transmitter.ReceiverRegistration) *fixture {
	t.Helper()
	store := registrations(t, known...)
	return observed(t, observations, func(_ *transmitter.Settings, options *transmitter.Options) {
		options.ReceiverRegistrations, options.Pusher = store, transmitter.NewHTTPSETPusher(receiver.client())
	})
}

func propagating(propagates bool) func(registration *transmitter.ReceiverRegistration) {
	return func(registration *transmitter.ReceiverRegistration) { registration.TracePropagation = propagates }
}

func TestReceiverThatDidNotAgreeIsToldNothingOfATrace(t *testing.T) {
	receiver, spans := &lined{}, &tracer{}
	// not registered, registered without a word on it, and registered with a no
	f := pushingTo(t, receiver, spans, registered("globex", nil), registered("initech", propagating(false)))
	for _, name := range []string{"acme", "globex", "initech"} {
		f.create(name, pushTo(t, name))
	}
	f.publish("CaepSessionRevoked", "alice")
	if len(receiver.headers) != 3 {
		t.Fatalf("%d pushes", len(receiver.headers))
	}
	for _, headers := range receiver.headers {
		if headers.Get("traceparent") != "" {
			t.Fatalf("%v", headers)
		}
	}
	for _, span := range spans.all() {
		if strings.HasPrefix(span, "send") {
			t.Fatalf("%v", spans.all())
		}
	}
}

func TestPushCarriesTheTraceContextWhereTheRegistrationOfTheReceiverSaysSo(t *testing.T) {
	receiver, spans := &lined{}, &tracer{}
	f := pushingTo(t, receiver, spans, registered("acme", propagating(true)))
	f.create("acme", ssf.PushRequest(mustURL(t, "https://receiver.example/push"), "Bearer s3cret", []string{"CaepSessionRevoked"}, ""))
	spans.clear()
	f.publish("CaepSessionRevoked", "alice")
	// the context of the span around the request, not of the one that queued
	if len(receiver.headers) != 1 || receiver.headers[0].Get("traceparent") != "span-2" || receiver.headers[0].Get("Authorization") != "Bearer s3cret" {
		t.Fatalf("%v", receiver.headers)
	}
	expected := []string{
		"enqueue [event=CaepSessionRevoked, outcome=queued, receiver=acme]",
		"send [event=CaepSessionRevoked, receiver=acme]",
		"deliver [event=CaepSessionRevoked, outcome=delivered, receiver=acme] parent=span-1",
		"publish [event=CaepSessionRevoked]"}
	if !reflect.DeepEqual(spans.all(), expected) {
		t.Fatalf("%q", spans.all())
	}
	// and nothing where nothing is traced
	untraced := &lined{}
	plain := pushingTo(t, untraced, nil, registered("acme", propagating(true)))
	plain.create("acme", pushTo(t, "acme"))
	plain.publish("CaepSessionRevoked", "alice")
	if len(untraced.headers) != 1 || untraced.headers[0].Get("traceparent") != "" {
		t.Fatalf("%v", untraced.headers)
	}
}

func TestPublicationThatFailsIsObservedWithItsErrorAndReturned(t *testing.T) {
	spans := &tracer{}
	f := observed(t, spans, func(settings *transmitter.Settings, _ *transmitter.Options) { settings.MaxSETSize = 300 })
	f.create("acme", pushTo(t, "acme"))
	large := ssf.NewGenericEvent("CaepSessionRevoked", ssf.Claims{"reason_admin": ssf.Claims{"en": strings.Repeat("x", 4000)}})
	_, err := f.transmitter.Publish(ctx, large, ssf.IssSub(issuer, "alice"))
	if err == nil || !strings.Contains(err.Error(), "MaxSETSize") {
		t.Fatalf("%v", err)
	}
	all := spans.all()
	if last := all[len(all)-1]; !strings.HasPrefix(last, "publish [event=CaepSessionRevoked] error=") || !strings.Contains(last, "MaxSETSize") {
		t.Fatalf("%q", all)
	}
}

func TestPushIsLinkedToThePublicationAcrossTheOutbox(t *testing.T) {
	spans := &tracer{}
	streams, outbox := transmitter.NewInMemoryStreamStore(), (*transmitter.InMemoryOutboxStore)(nil)
	shared := func(_ *transmitter.Settings, options *transmitter.Options) {
		if outbox == nil {
			outbox = transmitter.NewInMemoryOutboxStore(options.Clock)
		}
		options.StreamStore, options.OutboxStore = streams, outbox
	}
	first := observed(t, spans, shared)
	first.pusher.answer(transmitter.PushResult{Outcome: transmitter.PushFailed, Status: 503, Error: "HTTP 503"})
	first.create("acme", pushTo(t, "acme"))
	// the stream is new: its spans are not what this is about
	spans.clear()
	first.publish("CaepSessionRevoked", "alice")
	waiting := first.pushEntries(transmitter.OutboxPending)
	// as the Java library writes it, so that a push by either is linked to a publication by
	// the other
	if len(waiting) != 1 || waiting[0].Metadata != `{"trace":{"traceparent":"span-1"}}` {
		t.Fatalf("%v", waiting)
	}
	// the SET is queued with what links it, and its first push failed
	expected := []string{
		"enqueue [event=CaepSessionRevoked, outcome=queued, receiver=acme]",
		"deliver [event=CaepSessionRevoked, outcome=retry, receiver=acme] parent=span-1",
		"publish [event=CaepSessionRevoked]"}
	if !reflect.DeepEqual(spans.all(), expected) {
		t.Fatalf("%q", spans.all())
	}
	first.transmitter.Stop(ctx)

	// later, on another node: the same parent, from what the outbox kept
	spans.clear()
	second := observed(t, spans, shared, func(_ *transmitter.Settings, options *transmitter.Options) { options.Clock = first.clock.Now })
	first.clock.Advance(time.Minute)
	if summary := second.push(); summary.Delivered != 1 {
		t.Fatalf("%+v", summary)
	}
	if !reflect.DeepEqual(spans.all(), []string{"deliver [event=CaepSessionRevoked, outcome=delivered, receiver=acme] parent=span-1"}) {
		t.Fatalf("%q", spans.all())
	}
}

func TestSETAboutAStreamItselfIsQueuedAndPushedWithoutAPublication(t *testing.T) {
	spans := &tracer{}
	f := observed(t, spans)
	stream := f.create("acme", pushTo(t, "acme"))
	f.publish("CaepSessionRevoked", "alice")
	spans.clear()
	if err := f.verify("acme", stream, "state"); err != nil {
		t.Fatal(err)
	}
	expected := []string{"enqueue [event=SsfStreamVerification, outcome=queued, receiver=acme]",
		"deliver [event=SsfStreamVerification, outcome=delivered, receiver=acme] parent=span-2"}
	if !reflect.DeepEqual(spans.all(), expected) {
		t.Fatalf("%q", spans.all())
	}
}

// An event that is published twice under its key is queued once, and a tracer hears so.
func TestTracerHearsThatAStreamHadItsSETAlready(t *testing.T) {
	spans := &tracer{}
	f := observed(t, spans, func(_ *transmitter.Settings, options *transmitter.Options) {
		options.OutboxStore = forgetfulOutbox{transmitter.NewInMemoryOutboxStore(options.Clock)}
	})
	f.create("acme", polling())
	publishUnder(t, f, "logout-1")
	publishUnder(t, f, "logout-1")
	queued, duplicates := 0, 0
	for _, span := range spans.all() {
		if strings.Contains(span, "outcome=queued") {
			queued++
		}
		if strings.Contains(span, "outcome=duplicate") {
			duplicates++
		}
	}
	if queued != 1 || duplicates != 1 {
		t.Fatalf("%q", spans.all())
	}
}

// awayStore is a store of registrations that is away when a test says so.
type awayStore struct {
	transmitter.ReceiverRegistrationStore
	away bool
}

func (s *awayStore) FindByName(ctx context.Context, issuer, name string) (*transmitter.ReceiverRegistration, error) {
	if s.away {
		return nil, errors.New("the database is away")
	}
	return s.ReceiverRegistrationStore.FindByName(ctx, issuer, name)
}

// Whether a receiver is told of a trace is in its registration: a push for which that cannot
// be read is tried again, and nothing is sent without knowing.
func TestPushIsTriedAgainWhenTheRegistrationOfItsReceiverCannotBeRead(t *testing.T) {
	receiver := &lined{}
	store := &awayStore{ReceiverRegistrationStore: transmitter.NewInMemoryReceiverRegistrationStore()}
	f := newFixture(t, func(_ *transmitter.Settings, options *transmitter.Options) {
		options.Observations, options.ReceiverRegistrations = &tracer{}, store
		options.Pusher = transmitter.NewHTTPSETPusher(receiver.client())
	})
	f.create("acme", pushTo(t, "acme"))
	f.publish("CaepSessionRevoked", "alice")
	store.away = true
	if summary := f.push(); summary.Retried != 1 || len(receiver.headers) != 0 {
		t.Fatalf("%+v %v", summary, receiver.headers)
	}
	store.away = false
	f.clock.Advance(time.Minute)
	if summary := f.push(); summary.Delivered != 1 || len(receiver.headers) != 1 {
		t.Fatalf("%+v %v", summary, receiver.headers)
	}
}
