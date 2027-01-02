package transmitter_test

import (
	"context"
	"errors"
	"github.com/easyssf/easyssf-go/ssftest"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/ssf/eventtypes"
	"github.com/easyssf/easyssf-go/transmitter"
)

// SsfPushDeliveryTests

func pushed(t *testing.T) (*fixture, string) {
	t.Helper()
	f := newFixture(t)
	return f, f.createStream(pushDelivery("https://rx.example/push", ""))
}

func failed(status int) transmitter.PushResult {
	return transmitter.PushResult{Outcome: transmitter.PushFailed, Status: status, Error: "HTTP 503"}
}

func TestNothingIsPushedToAPausedStream(t *testing.T) {
	f, streamID := pushed(t)
	f.call("POST", "/status", bearer, ssf.Claims{"stream_id": streamID, "status": "paused"})
	f.publish("CaepSessionRevoked", "alice")
	if summary := f.push(); summary.Claimed != 0 || len(f.pusher.requests()) != 0 {
		t.Fatalf("%+v", summary)
	}
	f.call("POST", "/status", bearer, ssf.Claims{"stream_id": streamID, "status": "enabled"})
	if f.push(); len(f.pusher.requests()) != 1 {
		t.Fatalf("%v", f.pusher.requests())
	}
}

func TestNothingIsPushedToADisabledStream(t *testing.T) {
	f, streamID := pushed(t)
	f.publish("CaepSessionRevoked", "alice")
	// the transmitter disables the stream: what waits is dropped, and the event that says so
	// is the one that is still pushed
	if _, err := f.transmitter.Streams().SetStatus(ctx, streamID, "disabled", "abuse"); err != nil {
		t.Fatal(err)
	}
	f.publish("CaepSessionRevoked", "bob")
	f.push()
	requests := f.pusher.requests()
	if len(requests) != 1 {
		t.Fatalf("%d", len(requests))
	}
	token, _ := ssf.ParseEventToken(claimsOf(t, requests[0].EncodedSET))
	if updated := ssf.StreamEventsIn(token); len(updated) != 1 || updated[0].Status() != "disabled" {
		t.Fatalf("%v", token.Events())
	}
}

func TestNothingIsPushedAfterTheStreamWasDeleted(t *testing.T) {
	f, streamID := pushed(t)
	f.pusher.answer(failed(503))
	f.publish("CaepSessionRevoked", "alice")
	f.push()
	f.call("DELETE", "/streams?stream_id="+streamID, bearer, nil)
	f.clock.Advance(time.Hour)
	if summary := f.push(); summary.Claimed != 0 || len(f.pusher.requests()) != 1 {
		t.Fatalf("%+v", summary)
	}
}

func TestNoAuthorizationIsSentWhenTheReceiverAskedForNone(t *testing.T) {
	f, _ := pushed(t)
	f.publish("CaepSessionRevoked", "alice")
	f.push()
	if requests := f.pusher.requests(); len(requests) != 1 || requests[0].AuthorizationHeader != "" || requests[0].Issuer != issuer {
		t.Fatalf("%+v", requests)
	}
}

func TestRefusedSetIsNotSentAgain(t *testing.T) {
	var dead []string
	f := newFixture(t, func(_ *transmitter.Settings, options *transmitter.Options) {
		options.OutboxListener.OnDeadLetter = func(entry transmitter.OutboxEntry, cause transmitter.DeadLetterCause, message string) {
			dead = append(dead, string(cause)+" "+message)
		}
	})
	f.createStream(pushDelivery("https://rx.example/push", ""))
	f.pusher.answer(transmitter.PushResult{Outcome: transmitter.PushRefused, Status: 400, Error: "invalid_key", Description: "no such key"})
	jti := f.publish("CaepSessionRevoked", "alice")[0]
	if summary := f.push(); summary.DeadLettered != 1 {
		t.Fatalf("%+v", summary)
	}
	f.clock.Advance(48 * time.Hour)
	f.push()
	letters, _ := f.transmitter.Outbox().DeadLetters(ctx, transmitter.OutboxPush, 10)
	if len(f.pusher.requests()) != 1 || len(letters) != 1 || letters[0].CorrelationID != jti || letters[0].DeadLetterCause != transmitter.RefusedByHandler ||
		letters[0].LastError != "HTTP 400 invalid_key: no such key" || letters[0].Attempts != 1 || len(dead) != 1 || !strings.HasPrefix(dead[0], "HANDLER ") {
		t.Fatalf("%v %v", letters, dead)
	}
}

func TestSetThatCouldNotBePushedIsTriedAgainWhenItsBackoffHasPassed(t *testing.T) {
	f, _ := pushed(t)
	f.pusher.answer(failed(503))
	f.publish("CaepSessionRevoked", "alice")
	if summary := f.push(); summary.Retried != 1 {
		t.Fatalf("%+v", summary)
	}
	if summary := f.push(); summary.Claimed != 0 {
		t.Fatalf("%+v", summary)
	}
	f.clock.Advance(time.Second)
	if summary := f.push(); summary.Delivered != 1 || len(f.pusher.requests()) != 2 {
		t.Fatalf("%+v", summary)
	}
}

func TestSetIsGivenUpWhenEveryAttemptFailed(t *testing.T) {
	f, _ := pushed(t)
	f.pusher.fallback = failed(503)
	f.publish("CaepSessionRevoked", "alice")
	for attempt := 1; attempt <= 8; attempt++ {
		f.push()
		f.clock.Advance(24 * time.Hour)
	}
	// with the default backoff the age an entry may reach comes first for one that fails for
	// days; here the clock ran faster than that
	letters, _ := f.transmitter.Outbox().DeadLetters(ctx, transmitter.OutboxPush, 10)
	if len(letters) != 1 || (letters[0].DeadLetterCause != transmitter.AttemptsExhausted && letters[0].DeadLetterCause != transmitter.PendingMaxAge) {
		t.Fatalf("%v", letters)
	}
	sent := len(f.pusher.requests())
	f.clock.Advance(time.Hour)
	if f.push(); len(f.pusher.requests()) != sent {
		t.Fatal("a SET that was given up is not pushed again")
	}
}

func TestReceiverThatAsksForPatienceIsNotCountedAFailedAttempt(t *testing.T) {
	f, _ := pushed(t)
	f.pusher.answer(transmitter.PushResult{Outcome: transmitter.PushFailed, Status: 429, Error: "HTTP 429", RetryAfter: time.Minute, AsksToWait: true})
	f.publish("CaepSessionRevoked", "alice")
	if summary := f.push(); summary.Deferred != 1 {
		t.Fatalf("%+v", summary)
	}
	waiting, _ := f.transmitter.Outbox().Entries(ctx, transmitter.OutboxPush, transmitter.OutboxPending, 10)
	if len(waiting) != 1 || waiting[0].Attempts != 0 || waiting[0].NextAttemptAt.Sub(f.clock.Now()) != time.Minute {
		t.Fatalf("%v", waiting)
	}
	f.clock.Advance(59 * time.Second)
	if f.push(); len(f.pusher.requests()) != 1 {
		t.Fatal("pushed before the receiver asked for")
	}
	f.clock.Advance(time.Second)
	if summary := f.push(); summary.Delivered != 1 {
		t.Fatalf("%+v", summary)
	}
}

func TestSetThatIsQueuedAnewByItsOperatorIsPushedAtOnce(t *testing.T) {
	f, _ := pushed(t)
	f.pusher.answer(transmitter.PushResult{Outcome: transmitter.PushRefused, Status: 400, Error: "invalid_request"})
	f.publish("CaepSessionRevoked", "alice")
	f.push()
	letters, _ := f.transmitter.Outbox().DeadLetters(ctx, transmitter.OutboxPush, 10)
	entry, _ := f.transmitter.Outbox().Entry(ctx, letters[0].ID)
	if entry == nil || entry.Status != transmitter.OutboxDeadLetter {
		t.Fatalf("%v", entry)
	}
	queued, err := f.transmitter.Outbox().Retry(ctx, transmitter.OutboxPush, []string{letters[0].ID, "of-nobody"})
	if err != nil || queued != 1 {
		t.Fatalf("%d %v", queued, err)
	}
	if summary := f.push(); summary.Delivered != 1 || len(f.pusher.requests()) != 2 {
		t.Fatalf("%+v", summary)
	}
	delivered, _ := f.transmitter.Outbox().Entries(ctx, transmitter.OutboxPush, transmitter.OutboxDelivered, 10)
	if removed, err := f.transmitter.Outbox().Delete(ctx, transmitter.OutboxPush, []string{delivered[0].ID}); err != nil || removed != 1 {
		t.Fatalf("%d %v", removed, err)
	}
}

func TestNothingIsPushedToAnEndpointThePolicyRefusesByThen(t *testing.T) {
	allowed := true
	f := newFixture(t, func(_ *transmitter.Settings, options *transmitter.Options) {
		options.PushEndpointPolicy = transmitter.StandardPushEndpointPolicy().And(
			func(context.Context, *url.URL, transmitter.PushEndpointContext) string {
				if !allowed {
					return "delivery.endpoint_url must not lead into a private network"
				}
				return ""
			})
	})
	f.createStream(pushDelivery("https://rx.example/push", ""))
	f.publish("CaepSessionRevoked", "alice")
	allowed = false
	if summary := f.push(); summary.DeadLettered != 1 || len(f.pusher.requests()) != 0 {
		t.Fatalf("%+v", summary)
	}
	letters, _ := f.transmitter.Outbox().DeadLetters(ctx, transmitter.OutboxPush, 10)
	if !strings.Contains(letters[0].LastError, "not allowed") {
		t.Fatalf("%v", letters[0].LastError)
	}
}

func TestSetQueuedForAStreamThatIsGoneIsOrphaned(t *testing.T) {
	f, streamID := pushed(t)
	stream, _ := f.transmitter.Streams().FindEventStream(ctx, streamID)
	store := f.transmitter.OutboxDelivery().Store()
	for jti, owner := range map[string]transmitter.OutboxOwner{
		"gone":           {Kind: transmitter.OutboxPush, Issuer: issuer, Name: "no-such-stream"},
		"of-another-one": transmitter.OutboxOwnerOf(stream),
	} {
		entry := transmitter.NewOutboxEntry(owner, jti, eventtypes.CaepSessionRevoked, "a.b.c")
		entry.Container = map[string]string{"gone": receiverName, "of-another-one": "somebody-else"}[jti]
		if _, _, err := store.Enqueue(ctx, entry); err != nil {
			t.Fatal(err)
		}
	}
	if summary := f.push(); summary.DeadLettered != 2 || len(f.pusher.requests()) != 0 {
		t.Fatalf("%+v", summary)
	}
	letters, _ := f.transmitter.Outbox().DeadLetters(ctx, transmitter.OutboxPush, 10)
	if letters[0].DeadLetterCause != transmitter.Orphaned || letters[0].Attempts != 0 || letters[0].LastError != "the stream is gone" {
		t.Fatalf("%v", letters[0])
	}
}

func TestStreamThatBecomesPushedGetsWhatWaited(t *testing.T) {
	f := newFixture(t)
	streamID := f.createStream(nil)
	jti := f.publish("CaepSessionRevoked", "alice")[0]
	change := pushDelivery("https://rx.example/push", "")
	change["stream_id"] = streamID
	if answer := f.call("PATCH", "/streams", bearer, change); answer.status != 200 {
		t.Fatalf("%d %s", answer.status, answer.body)
	}
	f.push()
	if requests := f.pusher.requests(); len(requests) != 1 || claimsOf(t, requests[0].EncodedSET)["jti"] != jti {
		t.Fatalf("%v", requests)
	}
	// and it is not polled any more
	if answer := f.call("POST", "/poll/"+streamID, bearer, ssf.Claims{}); answer.status != 404 {
		t.Fatal(answer.status)
	}
}

func TestSetOfAPublisherThatReadItsStreamBeforeItWasDisabledIsNotPushedLater(t *testing.T) {
	f, streamID := pushed(t)
	asItWas, _ := f.transmitter.Streams().FindEventStream(ctx, streamID)
	f.call("POST", "/status", bearer, ssf.Claims{"stream_id": streamID, "status": "disabled"})
	f.call("POST", "/status", bearer, ssf.Claims{"stream_id": streamID, "status": "enabled"})
	if _, _, err := f.transmitter.OutboxDelivery().Store().Enqueue(ctx, transmitter.NewOutboxEntry(transmitter.OutboxOwnerOf(asItWas), "late", eventtypes.CaepSessionRevoked, "a.b.c")); err != nil {
		t.Fatal(err)
	}
	if summary := f.push(); summary.DeadLettered != 1 || len(f.pusher.requests()) != 0 {
		t.Fatalf("%+v", summary)
	}
	letters, _ := f.transmitter.Outbox().DeadLetters(ctx, transmitter.OutboxPush, 10)
	if letters[0].LastError != "queued before the stream was disabled" {
		t.Fatal(letters[0].LastError)
	}
}

// JdkSsfSetPusherTests

// answering is a receiver that answers pushes as it is told.
type answering struct {
	status  int
	header  http.Header
	body    string
	request *http.Request
	sent    string
}

func (a *answering) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.request = r
	body, _ := io.ReadAll(r.Body)
	a.sent = string(body)
	for name, values := range a.header {
		w.Header()[name] = values
	}
	w.WriteHeader(a.status)
	_, _ = w.Write([]byte(a.body))
}

func TestPusherSendsTheSETAndReadsWhatBecameOfIt(t *testing.T) {
	rx := &answering{status: 202}
	pusher := transmitter.NewHTTPSETPusher(&http.Client{Transport: routes{"rx.example": rx}})
	request := transmitter.PushRequest{Endpoint: mustURL(t, "https://rx.example/push"), AuthorizationHeader: "Bearer of-the-receiver", EncodedSET: "a.b.c"}
	if result := pusher.Push(ctx, request); result.Outcome != transmitter.PushAccepted || result.Status != 202 || rx.sent != "a.b.c" ||
		rx.request.Header.Get("Content-Type") != "application/secevent+jwt" || rx.request.Header.Get("Authorization") != "Bearer of-the-receiver" ||
		rx.request.Header.Get("Accept") != "application/json" || rx.request.Method != http.MethodPost {
		t.Fatalf("%+v %v", result, rx.request.Header)
	}
	// RFC 8935, section 2.3: refused with 400 and a JSON object
	rx.status, rx.body = 400, `{"err": "invalid_audience", "description": "not for us"}`
	// the description is text of the receiver and is not kept with the entry
	if result := pusher.Push(ctx, request); result.Outcome != transmitter.PushRefused || result.Error != "invalid_audience" || result.Description != "" {
		t.Fatalf("%+v", result)
	}
	// nor is something that is no error code where one belongs, the header of the push it
	// echoes for instance
	rx.body = `{"err": "push-credential-123", "description": "POST to https://receiver.example/push?key=push-secret refused"}`
	if result := pusher.Push(ctx, request); result.Outcome != transmitter.PushRefused || result.Error != "invalid_request" || result.Description != "" {
		t.Fatalf("%+v", result)
	}
	// a receiver of easyssf refuses a verification event with another state as invalid_state
	rx.body = `{"err": "invalid_state"}`
	if result := pusher.Push(ctx, request); result.Outcome != transmitter.PushRefused || result.Error != "invalid_state" {
		t.Fatalf("%+v", result)
	}
	rx.body = "<html>bad request</html>"
	if result := pusher.Push(ctx, request); result.Outcome != transmitter.PushRefused || result.Error != "invalid_request" {
		t.Fatalf("%+v", result)
	}
	// anything else says nothing about the SET
	rx.status, rx.header = 503, http.Header{"Retry-After": {"120"}}
	if result := pusher.Push(ctx, request); result.Outcome != transmitter.PushFailed || !result.AsksToWait || result.RetryAfter != 2*time.Minute {
		t.Fatalf("%+v", result)
	}
	rx.header = http.Header{"Retry-After": {"99999999"}}
	if result := pusher.Push(ctx, request); result.RetryAfter != 24*time.Hour {
		t.Fatalf("%+v", result)
	}
	rx.status = 500
	if result := pusher.Push(ctx, request); result.Outcome != transmitter.PushFailed || result.AsksToWait || result.Error != "HTTP 500" {
		t.Fatalf("%+v", result)
	}
	// a redirect is not followed: the SET and its header go to the endpoint and nowhere else
	rx.status, rx.header = 307, http.Header{"Location": {"https://elsewhere.example/push"}}
	if result := pusher.Push(ctx, request); result.Outcome != transmitter.PushFailed || result.Status != 307 {
		t.Fatalf("%+v", result)
	}
	// a receiver that cannot be reached is a result, without the URL in it
	request.Endpoint = mustURL(t, "https://gone.example/push?token=s3cret")
	if result := pusher.Push(ctx, request); result.Outcome != transmitter.PushFailed || result.Status != 0 || strings.Contains(result.Error, "s3cret") {
		t.Fatalf("%+v", result)
	}
}

// SsfIdempotentPublishTests, SsfTransactionIdTests, SsfMaxSetSizeTests

func publishWith(t *testing.T, f *fixture, eventType, user string, publication transmitter.Publication) []string {
	t.Helper()
	jtis, err := f.transmitter.PublishWith(ctx, ssf.NewGenericEvent(eventType, nil), ssf.IssSub(issuer, user), publication)
	if err != nil {
		t.Fatal(err)
	}
	return jtis
}

func TestEventPublishedTwiceUnderItsKeyIsPushedOnce(t *testing.T) {
	f, _ := pushed(t)
	key := transmitter.Publication{IdempotencyKey: "logout-4711"}
	first := publishWith(t, f, "CaepSessionRevoked", "alice", key)
	f.push()
	second := publishWith(t, f, "CaepSessionRevoked", "alice", key)
	f.push()
	if len(first) != 1 || first[0] != second[0] || len(f.pusher.requests()) != 1 {
		t.Fatalf("%v %v %d", first, second, len(f.pusher.requests()))
	}
	// the jti is a hash that tells nothing of the key
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(first[0]) || strings.Contains(first[0], "4711") {
		t.Fatal(first[0])
	}
}

func TestEventPublishedTwiceUnderItsKeyIsPolledOnce(t *testing.T) {
	f := newFixture(t)
	streamID := f.createStream(nil)
	key := transmitter.Publication{IdempotencyKey: "logout-4711"}
	first := publishWith(t, f, "CaepSessionRevoked", "alice", key)
	if sets, _ := f.poll(streamID, nil); len(sets) != 1 {
		t.Fatalf("%v", sets)
	}
	// also once it was acknowledged, for as long as the outbox keeps the entry
	f.poll(streamID, ssf.Claims{"ack": first})
	publishWith(t, f, "CaepSessionRevoked", "alice", key)
	if sets, _ := f.poll(streamID, nil); len(sets) != 0 {
		t.Fatalf("%v", sets)
	}
}

func TestEveryStreamGetsASetOfItsOwnForOneKey(t *testing.T) {
	f := newFixture(t)
	f.createStream(nil)
	if _, err := f.transmitter.Streams().CreateStream(ctx, "other", ssf.NewStreamRequestBuilder().MustBuild()); err != nil {
		t.Fatal(err)
	}
	key := transmitter.Publication{IdempotencyKey: "logout-4711"}
	first := publishWith(t, f, "CaepSessionRevoked", "alice", key)
	second := publishWith(t, f, "CaepSessionRevoked", "alice", key)
	if len(first) != 2 || first[0] == first[1] || first[0] != second[0] || first[1] != second[1] {
		t.Fatalf("%v %v", first, second)
	}
}

func TestAnotherKeyOrAnotherEventTypeIsAnotherEvent(t *testing.T) {
	f := newFixture(t)
	streamID := f.createStream(nil)
	jtis := map[string]bool{}
	for _, published := range [][]string{
		publishWith(t, f, "CaepSessionRevoked", "alice", transmitter.Publication{IdempotencyKey: "one"}),
		publishWith(t, f, "CaepSessionRevoked", "alice", transmitter.Publication{IdempotencyKey: "two"}),
		publishWith(t, f, "CaepCredentialChange", "alice", transmitter.Publication{IdempotencyKey: "one"}),
		// without a key a new SET every time
		publishWith(t, f, "CaepSessionRevoked", "alice", transmitter.Publication{}),
		publishWith(t, f, "CaepSessionRevoked", "alice", transmitter.Publication{}),
	} {
		jtis[published[0]] = true
	}
	if sets, _ := f.poll(streamID, nil); len(jtis) != 5 || len(sets) != 5 {
		t.Fatalf("%d %d", len(jtis), len(sets))
	}
}

func TestSetsOfOneEventShareATransactionAndThoseOfAnotherDoNot(t *testing.T) {
	f := newFixture(t)
	first := f.createStream(nil)
	other, _ := f.transmitter.Streams().CreateStream(ctx, "other", ssf.NewStreamRequestBuilder().MustBuild())
	txnOf := func(jti string) string {
		for _, owner := range []string{first, other.StreamID()} {
			if entry, _ := f.transmitter.OutboxDelivery().Store().Find(ctx, transmitter.OutboxOwner{Kind: transmitter.OutboxPoll, Issuer: issuer, Name: owner}, jti); entry != nil {
				txn, _ := claimsOf(t, entry.Payload)["txn"].(string)
				return txn
			}
		}
		t.Fatal(jti)
		return ""
	}
	one := f.publish("CaepSessionRevoked", "alice")
	two := f.publish("CaepSessionRevoked", "alice")
	if len(one) != 2 || txnOf(one[0]) == "" || txnOf(one[0]) != txnOf(one[1]) || txnOf(one[0]) == txnOf(two[0]) {
		t.Fatal("one txn for the SETs of one event")
	}
	// the application chooses the transaction: events of one occurrence
	chosen := transmitter.Publication{TransactionID: "incident-7"}
	revoked := publishWith(t, f, "CaepSessionRevoked", "alice", chosen)
	changed := publishWith(t, f, "CaepCredentialChange", "alice", chosen)
	if txnOf(revoked[0]) != "incident-7" || txnOf(changed[1]) != "incident-7" {
		t.Fatal("the txn of the application")
	}
}

func TestEventThatMakesALargerSetThanAllowedIsRefusedAndNothingIsQueued(t *testing.T) {
	f := newFixture(t, func(settings *transmitter.Settings, _ *transmitter.Options) { settings.MaxSETSize = 1024 })
	f.createStream(nil)
	_, err := f.transmitter.Publish(ctx, ssf.NewGenericEvent("CaepSessionRevoked", ssf.Claims{"note": strings.Repeat("x", 2048)}), ssf.IssSub(issuer, "alice"))
	if err == nil || !strings.Contains(err.Error(), "MaxSETSize") {
		t.Fatal(err)
	}
	if counts, _ := f.transmitter.Outbox().Counts(ctx, transmitter.OutboxPoll); len(counts) != 0 {
		t.Fatalf("%v", counts)
	}
	if jtis := f.publish("CaepSessionRevoked", "alice"); len(jtis) != 1 {
		t.Fatalf("%v", jtis)
	}
	// the default is what the outbox holds on every database
	if transmitter.NewSettings(issuer).MaxSETSize != 65535 {
		t.Fatal(transmitter.NewSettings(issuer).MaxSETSize)
	}
}

// SsfOutboxDrainerTests

// scripted is a handler of a kind of its own that answers by the payload of an entry.
type scripted struct {
	mu        sync.Mutex
	delivered []string
	results   map[string][]transmitter.OutboxResult
	failing   map[string]bool
}

func (s *scripted) Kind() string { return "test" }

func (s *scripted) Prepare(_ context.Context, entry transmitter.OutboxEntry) (transmitter.OutboxDelivery, error) {
	return func(context.Context) (transmitter.OutboxResult, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.delivered = append(s.delivered, entry.Owner+"/"+entry.CorrelationID)
		if s.failing[entry.CorrelationID] {
			return transmitter.OutboxResult{}, errors.New("the destination is away")
		}
		if results := s.results[entry.CorrelationID]; len(results) > 0 {
			s.results[entry.CorrelationID] = results[1:]
			return results[0], nil
		}
		return transmitter.Delivered(), nil
	}, nil
}

func (s *scripted) all() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.delivered...)
}

type drained struct {
	t       *testing.T
	clock   *testClock
	store   *transmitter.InMemoryOutboxStore
	handler *scripted
	drainer *transmitter.OutboxDrainer
}

func newDrained(t *testing.T, change func(settings *transmitter.OutboxSettings), listener transmitter.OutboxListener) *drained {
	t.Helper()
	clock := newTestClock()
	d := &drained{t: t, clock: clock, store: transmitter.NewInMemoryOutboxStore(clock.Now),
		handler: &scripted{results: map[string][]transmitter.OutboxResult{}, failing: map[string]bool{}}}
	settings := transmitter.DefaultOutboxSettings("test")
	settings.Interval = 0
	if change != nil {
		change(&settings)
	}
	drainer, err := transmitter.NewOutboxDrainer(settings, d.store, transmitter.OutboxDrainerOptions{Handler: d.handler, Clock: clock.Now, Listener: listener})
	if err != nil {
		t.Fatal(err)
	}
	d.drainer = drainer
	t.Cleanup(func() { drainer.Stop(ctx) })
	return d
}

func (d *drained) queue(owner, id string) transmitter.OutboxEntry {
	d.t.Helper()
	stored, queued, err := d.store.Enqueue(ctx, transmitter.NewOutboxEntry(transmitter.OutboxOwner{Kind: "test", Issuer: issuer, Name: owner}, id, "event", "payload"))
	if err != nil || !queued {
		d.t.Fatalf("%v %v", queued, err)
	}
	return *stored
}

func (d *drained) entry(owner, id string) transmitter.OutboxEntry {
	d.t.Helper()
	entry, err := d.store.Find(ctx, transmitter.OutboxOwner{Kind: "test", Issuer: issuer, Name: owner}, id)
	if err != nil || entry == nil {
		d.t.Fatalf("%s/%s: %v", owner, id, err)
	}
	return *entry
}

func TestDueEntriesAreDeliveredInTheOrderTheyWereQueued(t *testing.T) {
	d := newDrained(t, nil, transmitter.OutboxListener{})
	for _, id := range []string{"1", "2", "3"} {
		d.queue("a", id)
	}
	summary := d.drainer.Tick(ctx)
	if !summary.Ran || summary.Claimed != 3 || summary.Delivered != 3 || strings.Join(d.handler.all(), " ") != "a/1 a/2 a/3" {
		t.Fatalf("%+v %v", summary, d.handler.all())
	}
	if entry := d.entry("a", "1"); entry.Status != transmitter.OutboxDelivered || entry.Attempts != 1 || entry.SettledAt.IsZero() || entry.ClaimToken != "" {
		t.Fatalf("%v", entry)
	}
	// queueing is idempotent, whatever became of the entry
	if stored, queued, err := d.store.Enqueue(ctx, transmitter.NewOutboxEntry(transmitter.OutboxOwner{Kind: "other", Issuer: issuer, Name: "a"}, "1", "event", "again")); err != nil || queued ||
		stored.Payload != "payload" {
		t.Fatalf("%v %v %v", stored, queued, err)
	}
}

func TestFailedEntryIsTriedAgainAfterTheBackoffAndGivenUpAfterTheLastAttempt(t *testing.T) {
	var scheduled, dead []string
	d := newDrained(t, func(settings *transmitter.OutboxSettings) {
		settings.Backoff = transmitter.OutboxBackoff{MaxAttempts: 3, Delays: []time.Duration{time.Second, time.Minute}}
	}, transmitter.OutboxListener{
		OnRetryScheduled: func(entry transmitter.OutboxEntry, nextAttemptAt time.Time, failure string) {
			scheduled = append(scheduled, failure)
		},
		OnDeadLetter: func(entry transmitter.OutboxEntry, cause transmitter.DeadLetterCause, message string) {
			dead = append(dead, string(cause))
		},
	})
	d.queue("a", "1")
	d.handler.results["1"] = []transmitter.OutboxResult{transmitter.Retry("first"), transmitter.Retry("second"), transmitter.Retry("third")}
	if summary := d.drainer.Tick(ctx); summary.Retried != 1 || d.entry("a", "1").Attempts != 1 || d.entry("a", "1").LastError != "first" {
		t.Fatalf("%+v", summary)
	}
	if summary := d.drainer.Tick(ctx); summary.Claimed != 0 {
		t.Fatalf("%+v", summary)
	}
	d.clock.Advance(time.Second)
	if summary := d.drainer.Tick(ctx); summary.Retried != 1 || d.entry("a", "1").NextAttemptAt.Sub(d.clock.Now()) != time.Minute {
		t.Fatalf("%+v", summary)
	}
	d.clock.Advance(time.Minute)
	summary := d.drainer.Tick(ctx)
	entry := d.entry("a", "1")
	if summary.DeadLettered != 1 || entry.Status != transmitter.OutboxDeadLetter || entry.DeadLetterCause != transmitter.AttemptsExhausted || entry.Attempts != 3 ||
		entry.LastError != "third" || len(scheduled) != 2 || len(dead) != 1 || dead[0] != "ATTEMPTS_EXHAUSTED" {
		t.Fatalf("%+v %v %v %v", summary, entry, scheduled, dead)
	}
}

func TestDeferredEntryCostsNoAttempt(t *testing.T) {
	d := newDrained(t, nil, transmitter.OutboxListener{})
	d.queue("a", "1")
	d.handler.results["1"] = []transmitter.OutboxResult{transmitter.DeferFor(time.Minute, "asked to wait"), transmitter.DeferUntil(d.clock.Now().Add(time.Hour), "again")}
	if summary := d.drainer.Tick(ctx); summary.Deferred != 1 || d.entry("a", "1").Attempts != 0 || d.entry("a", "1").LastError != "asked to wait" {
		t.Fatalf("%+v", summary)
	}
	d.clock.Advance(time.Minute)
	d.drainer.Tick(ctx)
	if entry := d.entry("a", "1"); entry.Attempts != 0 || entry.NextAttemptAt.Sub(d.clock.Now()) != 59*time.Minute {
		t.Fatalf("%v", entry)
	}
}

func TestRefusedAndOrphanedEntriesAreGivenUpAtOnce(t *testing.T) {
	d := newDrained(t, nil, transmitter.OutboxListener{})
	d.queue("a", "refused")
	d.queue("a", "orphaned")
	d.queue("a", "fine")
	d.handler.results["refused"] = []transmitter.OutboxResult{transmitter.DeadLetter("no")}
	d.handler.results["orphaned"] = []transmitter.OutboxResult{transmitter.OrphanedEntry("gone")}
	// the next entry of the owner is worth trying after both
	if summary := d.drainer.Tick(ctx); summary.DeadLettered != 2 || summary.Delivered != 1 {
		t.Fatalf("%+v", summary)
	}
	refused, orphaned := d.entry("a", "refused"), d.entry("a", "orphaned")
	if refused.DeadLetterCause != transmitter.RefusedByHandler || refused.Attempts != 1 || orphaned.DeadLetterCause != transmitter.Orphaned || orphaned.Attempts != 0 {
		t.Fatalf("%v %v", refused, orphaned)
	}
}

func TestDestinationThatFailsIsTriedOncePerTick(t *testing.T) {
	d := newDrained(t, nil, transmitter.OutboxListener{})
	for _, id := range []string{"1", "2", "3"} {
		d.queue("down", id)
	}
	d.queue("up", "4")
	d.handler.failing["1"] = true
	summary := d.drainer.Tick(ctx)
	// a handler that fails counts as a failed attempt, and the rest of the owner is handed back.
	// By its type: what an error of somebody else says may name the endpoint
	if summary.Retried != 1 || summary.Released != 2 || summary.Delivered != 1 || strings.Join(d.handler.all(), " ") != "down/1 up/4" ||
		d.entry("down", "1").LastError != "*errors.errorString" || d.entry("down", "2").ClaimToken != "" {
		t.Fatalf("%+v %v", summary, d.handler.all())
	}
}

func TestResultForAnEntryThatWasHeldMeanwhileIsDropped(t *testing.T) {
	d := newDrained(t, nil, transmitter.OutboxListener{})
	queued := d.queue("a", "1")
	owner := queued.OwnedBy()
	claimed, err := d.store.ClaimDue(ctx, transmitter.OutboxClaim{Kind: "test", Token: "tick", Lease: time.Minute, Limit: 10})
	if err != nil || len(claimed) != 1 || claimed[0].ClaimToken != "tick" {
		t.Fatalf("%v %v", claimed, err)
	}
	// its stream is paused while it is under way: it stays the tick's, whose result counts
	if held, _ := d.store.Hold(ctx, owner, nil); held != 0 {
		t.Fatal("an entry a tick holds was held")
	}
	if handed, err := d.store.ReleaseClaims(ctx, []string{queued.ID}, "tick"); handed != 1 || err != nil {
		t.Fatalf("%d %v", handed, err)
	}
	// the tick is over: held now, and what a tick says of it afterwards is dropped
	if held, _ := d.store.Hold(ctx, owner, nil); held != 1 {
		t.Fatal("hold")
	}
	if delivered, err := d.store.MarkDelivered(ctx, queued.ID, "tick"); delivered != nil || err != nil {
		t.Fatalf("%v %v", delivered, err)
	}
	if entry := d.entry("a", "1"); entry.Status != transmitter.OutboxHeld {
		t.Fatalf("%v", entry)
	}
	// and released in the order it was queued, due at once
	d.queue("a", "2")
	if _, err := d.store.Hold(ctx, owner, nil); err != nil {
		t.Fatal(err)
	}
	d.clock.Advance(time.Minute)
	if released, _ := d.store.Release(ctx, owner); released != 2 {
		t.Fatal("release")
	}
	if d.drainer.Tick(ctx); strings.Join(d.handler.all(), " ") != "a/1 a/2" {
		t.Fatalf("%v", d.handler.all())
	}
}

func TestTickHandsBackWhatItDoesNotGetToWithinItsBudget(t *testing.T) {
	var d *drained
	// time passes with every delivery
	d = newDrained(t, func(settings *transmitter.OutboxSettings) { settings.TickBudget = time.Second },
		transmitter.OutboxListener{OnDelivered: func(transmitter.OutboxEntry) { d.clock.Advance(2 * time.Second) }})
	for _, id := range []string{"1", "2", "3"} {
		d.queue("a", id)
	}
	// the first entry is delivered whatever the budget; then the budget is used up
	summary := d.drainer.Tick(ctx)
	if summary.Delivered != 1 || summary.Released != 2 || d.entry("a", "2").Status != transmitter.OutboxPending || d.entry("a", "2").ClaimToken != "" {
		t.Fatalf("%+v", summary)
	}
}

func TestOwnersAreDeliveredToAtTheSameTimeAndEachInOrder(t *testing.T) {
	d := newDrained(t, func(settings *transmitter.OutboxSettings) { settings.DeliveryConcurrency = 4 }, transmitter.OutboxListener{})
	for _, owner := range []string{"a", "b", "c"} {
		for _, id := range []string{"1", "2", "3"} {
			d.queue(owner, owner+id)
		}
	}
	if summary := d.drainer.Tick(ctx); summary.Delivered != 9 {
		t.Fatalf("%+v", summary)
	}
	position := map[string]int{}
	for index, delivered := range d.handler.all() {
		position[delivered] = index
	}
	for _, owner := range []string{"a", "b", "c"} {
		if position[owner+"/"+owner+"1"] > position[owner+"/"+owner+"2"] || position[owner+"/"+owner+"2"] > position[owner+"/"+owner+"3"] {
			t.Fatalf("%v", d.handler.all())
		}
	}
}

func TestParallelDrainerDeliversAllOfAnOwnerInOrderAndWithoutTheLock(t *testing.T) {
	lock := &countingLock{}
	clock := newTestClock()
	store := transmitter.NewInMemoryOutboxStore(clock.Now)
	handler := &scripted{results: map[string][]transmitter.OutboxResult{}, failing: map[string]bool{"b1": true}}
	settings := transmitter.DefaultOutboxSettings("test")
	settings.Parallel, settings.BatchSize = true, 5
	drainer, err := transmitter.NewOutboxDrainer(settings, store, transmitter.OutboxDrainerOptions{Handler: handler, Clock: clock.Now, Lock: lock})
	if err != nil {
		t.Fatal(err)
	}
	for _, queued := range [][2]string{{"a", "a1"}, {"a", "a2"}, {"b", "b1"}, {"b", "b2"}, {"a", "a3"}, {"a", "a4"}, {"a", "a5"}} {
		if _, _, err := store.Enqueue(ctx, transmitter.NewOutboxEntry(transmitter.OutboxOwner{Kind: "test", Issuer: issuer, Name: queued[0]}, queued[1], "event", "payload")); err != nil {
			t.Fatal(err)
		}
	}
	summary := drainer.Tick(ctx)
	// round after round the oldest of each owner; a destination that fails is tried once, and
	// the tick stops at its batch size
	if summary.Claimed != 5 || summary.Delivered != 4 || summary.Retried != 1 || strings.Join(handler.all(), " ") != "a/a1 b/b1 a/a2 a/a3 a/a4" || lock.asked != 0 {
		t.Fatalf("%+v %v %d", summary, handler.all(), lock.asked)
	}
}

// countingLock is a lock that counts how often it is asked for.
type countingLock struct {
	asked int
	taken bool
}

func (l *countingLock) TryAcquire(context.Context, string, string, time.Duration) (bool, error) {
	l.asked++
	return !l.taken, nil
}

func (l *countingLock) Release(context.Context, string, string) error { return nil }

func TestTickDoesNotRunWhileAnotherDrainerOfTheSameEntriesHasTheLock(t *testing.T) {
	lock := &countingLock{taken: true}
	clock := newTestClock()
	store := transmitter.NewInMemoryOutboxStore(clock.Now)
	handler := &scripted{}
	drainer, err := transmitter.NewOutboxDrainer(transmitter.DefaultOutboxSettings("test"), store, transmitter.OutboxDrainerOptions{Handler: handler, Clock: clock.Now, Lock: lock})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.Enqueue(ctx, transmitter.NewOutboxEntry(transmitter.OutboxOwner{Kind: "test", Issuer: issuer, Name: "a"}, "1", "event", "payload")); err != nil {
		t.Fatal(err)
	}
	if summary := drainer.Tick(ctx); summary.Ran || lock.asked != 1 || len(handler.all()) != 0 {
		t.Fatalf("%+v", summary)
	}
	lock.taken = false
	if summary := drainer.Tick(ctx); !summary.Ran || summary.Delivered != 1 {
		t.Fatalf("%+v", summary)
	}
}

func TestEntriesThatWaitedTooLongAreGivenUpAndSettledOnesRemoved(t *testing.T) {
	d := newDrained(t, func(settings *transmitter.OutboxSettings) {
		settings.PendingMaxAge, settings.DeliveredRetention, settings.DeadLetterRetention = time.Hour, 10*time.Minute, 24*time.Hour
	}, transmitter.OutboxListener{})
	d.queue("a", "delivered")
	d.drainer.Tick(ctx)
	d.queue("a", "waits")
	d.handler.results["waits"] = []transmitter.OutboxResult{transmitter.DeferFor(100*time.Hour, "later")}
	d.drainer.Tick(ctx)
	if _, err := d.store.Hold(ctx, transmitter.OutboxOwner{Kind: "test", Issuer: issuer, Name: "b"}, nil); err != nil {
		t.Fatal(err)
	}
	d.clock.Advance(61 * time.Minute)
	summary := d.drainer.Tick(ctx)
	if summary.Expired != 1 || summary.Purged != 1 || d.entry("a", "waits").DeadLetterCause != transmitter.PendingMaxAge {
		t.Fatalf("%+v", summary)
	}
	if entry, _ := d.store.Find(ctx, transmitter.OutboxOwner{Kind: "test", Issuer: issuer, Name: "a"}, "delivered"); entry != nil {
		t.Fatalf("%v", entry)
	}
	// a dead letter is kept for its retention from when it was given up
	d.clock.Advance(23 * time.Hour)
	if summary := d.drainer.Tick(ctx); summary.Purged != 0 {
		t.Fatalf("%+v", summary)
	}
	d.clock.Advance(2 * time.Hour)
	if summary := d.drainer.Tick(ctx); summary.Purged != 1 {
		t.Fatalf("%+v", summary)
	}
}

func TestDrainerWithoutAHandlerOnlyKeepsTheOutboxTidy(t *testing.T) {
	clock := newTestClock()
	store := transmitter.NewInMemoryOutboxStore(clock.Now)
	settings := transmitter.DefaultOutboxSettings("test")
	settings.PendingMaxAge = time.Hour
	drainer, err := transmitter.NewOutboxDrainer(settings, store, transmitter.OutboxDrainerOptions{Clock: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	owner := transmitter.OutboxOwner{Kind: "test", Issuer: issuer, Name: "a"}
	if _, _, err := store.Enqueue(ctx, transmitter.NewOutboxEntry(owner, "1", "event", "payload")); err != nil {
		t.Fatal(err)
	}
	if summary := drainer.Tick(ctx); summary.Claimed != 0 || summary.Expired != 0 {
		t.Fatalf("%+v", summary)
	}
	clock.Advance(2 * time.Hour)
	if summary := drainer.Tick(ctx); summary.Expired != 1 {
		t.Fatalf("%+v", summary)
	}
}

func TestDrainerForAnIssuerLeavesTheEntriesOfOthers(t *testing.T) {
	d := newDrained(t, func(settings *transmitter.OutboxSettings) { settings.Issuer = issuer }, transmitter.OutboxListener{})
	d.queue("a", "1")
	if _, _, err := d.store.Enqueue(ctx, transmitter.NewOutboxEntry(transmitter.OutboxOwner{Kind: "test", Issuer: "https://other.example", Name: "a"}, "1", "event", "payload")); err != nil {
		t.Fatal(err)
	}
	if summary := d.drainer.Tick(ctx); summary.Delivered != 1 {
		t.Fatalf("%+v", summary)
	}
	counts, _ := d.store.CountByStatus(ctx, "test", "https://other.example")
	if counts[transmitter.OutboxPending] != 1 {
		t.Fatalf("%v", counts)
	}
}

func TestWakingRunsATickAndAClosedDrainerStaysAsleep(t *testing.T) {
	d := newDrained(t, nil, transmitter.OutboxListener{})
	d.queue("a", "1")
	d.drainer.Wake()
	deadline := time.Now().Add(5 * time.Second)
	for len(d.handler.all()) != 1 {
		if time.Now().After(deadline) {
			t.Fatal("a drainer that is woken runs a tick")
		}
		time.Sleep(time.Millisecond)
	}
	d.drainer.Stop(ctx)
	d.queue("a", "2")
	d.drainer.Wake()
	if summary := d.drainer.Tick(ctx); summary.Ran || len(d.handler.all()) != 1 {
		t.Fatalf("%+v", summary)
	}
}

func TestListenerThatThrowsChangesNothing(t *testing.T) {
	d := newDrained(t, nil, transmitter.OutboxListener{OnDelivered: func(transmitter.OutboxEntry) { panic("listener") },
		OnTickEnd: func(transmitter.OutboxTickSummary) { panic("listener") }})
	d.queue("a", "1")
	d.queue("a", "2")
	if summary := d.drainer.Tick(ctx); summary.Delivered != 2 {
		t.Fatalf("%+v", summary)
	}
}

// SsfOutboxBackoffTests

func TestBackoffWithoutAttemptsOrDelaysIsRefused(t *testing.T) {
	for _, change := range []func(settings *transmitter.OutboxSettings){
		func(settings *transmitter.OutboxSettings) { settings.Backoff.MaxAttempts = 0 },
		func(settings *transmitter.OutboxSettings) { settings.Backoff.Delays = nil },
		func(settings *transmitter.OutboxSettings) { settings.Backoff.Delays = []time.Duration{-time.Second} },
		func(settings *transmitter.OutboxSettings) { settings.BatchSize = 0 },
		func(settings *transmitter.OutboxSettings) { settings.Kind = "" },
		// the tick budget has to be shorter than the lease
		func(settings *transmitter.OutboxSettings) { settings.TickBudget = settings.ClaimLease },
	} {
		settings := transmitter.DefaultOutboxSettings("test")
		change(&settings)
		if settings.Validate() == nil {
			t.Fatalf("%+v", settings)
		}
	}
}

func TestDelaysFollowTheAttemptsAndTheLastOneRepeats(t *testing.T) {
	backoff := transmitter.OutboxBackoff{MaxAttempts: 5, Delays: []time.Duration{time.Second, time.Minute}}
	if backoff.DelayAfter(0) != time.Second || backoff.DelayAfter(1) != time.Second || backoff.DelayAfter(2) != time.Minute || backoff.DelayAfter(9) != time.Minute ||
		backoff.IsExhausted(4) || !backoff.IsExhausted(5) || backoff.MaxRetryDuration() != time.Second+3*time.Minute {
		t.Fatal(backoff.MaxRetryDuration())
	}
	// entries may wait longer than the default backoff takes
	settings := transmitter.DefaultOutboxSettings(transmitter.OutboxPush)
	if settings.Backoff.MaxRetryDuration() >= settings.PendingMaxAge || settings.Validate() != nil {
		t.Fatal(settings.Backoff.MaxRetryDuration())
	}
}

func TestDefaultBackoffWaitsEveryOneOfItsDelays(t *testing.T) {
	backoff := transmitter.DefaultOutboxBackoff()
	// an attempt more than there are delays, or the last delay is never waited
	if backoff.MaxAttempts != len(backoff.Delays)+1 {
		t.Fatalf("%d attempts for %d delays", backoff.MaxAttempts, len(backoff.Delays))
	}
	var all time.Duration
	for _, delay := range backoff.Delays {
		all += delay
	}
	if took := backoff.MaxRetryDuration(); took != all || took < 31*time.Hour || took > 32*time.Hour {
		t.Fatal(took)
	}
}

// A transport of the application that fails says whatever it says, the endpoint it could not
// reach with its query for instance. What is kept with the entry is its type.
func TestPushFailureOfATransportDoesNotCopyTheEndpointIntoTheOutbox(t *testing.T) {
	d := newDrained(t, nil, transmitter.OutboxListener{})
	d.queue("a", "1")
	pusher := transmitter.NewHTTPSETPusher(&http.Client{Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		return nil, errors.New("cannot POST to " + r.URL.String())
	})})
	pushed := pusher.Push(ctx, transmitter.PushRequest{Endpoint: mustURL(t, "https://receiver.example/push?token=push-secret"), EncodedSET: "set"})
	if pushed.Outcome != transmitter.PushFailed || pushed.Error != "*errors.errorString" {
		t.Fatalf("%+v", pushed)
	}
	d.handler.results["1"] = []transmitter.OutboxResult{transmitter.Retry(pushed.Error)}
	if summary := d.drainer.Tick(ctx); summary.Retried != 1 || strings.Contains(d.entry("a", "1").LastError, "push-secret") {
		t.Fatalf("%+v %s", summary, d.entry("a", "1").LastError)
	}
}

// A handler of the application may return an error of easyssf with words of its own. They are
// not kept with the entry either, and nor is what it panics with.
func TestHandlerThatReturnsAnErrorOfEasyssfIsNamedByItsTypeAsWell(t *testing.T) {
	failure := error(&transmitter.Error{Reason: transmitter.InvalidRequest, Message: "POST https://receiver.example/push?token=push-secret failed"})
	var panics bool
	handler := deliveringWith(func(context.Context) (transmitter.OutboxResult, error) {
		if panics {
			panic(failure)
		}
		return transmitter.OutboxResult{}, failure
	})
	clock := newTestClock()
	store := transmitter.NewInMemoryOutboxStore(clock.Now)
	settings := transmitter.DefaultOutboxSettings("test")
	settings.Interval = 0
	var logged strings.Builder
	drainer, err := transmitter.NewOutboxDrainer(settings, store, transmitter.OutboxDrainerOptions{Handler: handler, Clock: clock.Now,
		Log: slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelDebug}))})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { drainer.Stop(ctx) })
	owner := transmitter.OutboxOwner{Kind: "test", Issuer: issuer, Name: "a"}
	if _, _, err := store.Enqueue(ctx, transmitter.NewOutboxEntry(owner, "1", "event", "payload")); err != nil {
		t.Fatal(err)
	}
	if summary := drainer.Tick(ctx); summary.Retried != 1 {
		t.Fatalf("%+v", summary)
	}
	if entry, _ := store.Find(ctx, owner, "1"); entry.LastError != "*transmitter.Error" {
		t.Fatal(entry.LastError)
	}
	panics = true
	clock.Advance(time.Hour)
	if summary := drainer.Tick(ctx); summary.Retried != 1 {
		t.Fatalf("%+v", summary)
	}
	if entry, _ := store.Find(ctx, owner, "1"); entry.LastError != "panic: *transmitter.Error" {
		t.Fatal(entry.LastError)
	}
	if strings.Contains(logged.String(), "push-secret") {
		t.Fatal(logged.String())
	}
}

// deliveringWith is a handler of the kind test whose deliveries are a function.
type deliveringWith func(context.Context) (transmitter.OutboxResult, error)

func (d deliveringWith) Kind() string { return "test" }

func (d deliveringWith) Prepare(context.Context, transmitter.OutboxEntry) (transmitter.OutboxDelivery, error) {
	return transmitter.OutboxDelivery(d), nil
}

// retryBox is an outbox whose stream is enabled after the publisher read it, right before the
// SET is queued, and that cannot release what is held the next time it is asked.
type retryBox struct {
	transmitter.OutboxStore
	fail   atomic.Bool
	enable func()
}

func (s *retryBox) Release(c context.Context, o transmitter.OutboxOwner) (int, error) {
	if s.fail.Swap(false) {
		return 0, errors.New("temporary outage")
	}
	return s.OutboxStore.Release(c, o)
}

func (s *retryBox) Enqueue(c context.Context, e transmitter.OutboxEntry) (*transmitter.OutboxEntry, bool, error) {
	if s.enable != nil && e.Status == transmitter.OutboxHeld {
		s.enable()
		s.fail.Store(true)
	}
	return s.OutboxStore.Enqueue(c, e)
}

type retryStreams struct {
	transmitter.StreamStore
	fail atomic.Bool
}

func (s *retryStreams) FindAll(c context.Context, i string) ([]*transmitter.EventStream, error) {
	if s.fail.Swap(false) {
		return nil, errors.New("temporary outage")
	}
	return s.StreamStore.FindAll(c, i)
}

// A SET that was queued as held for a stream that is enabled by now is released, also when
// the store was away at the moment the delivery was told, or the streams could not be read
// when the transmitter started: both are tried again.
func TestHeldSETIsReleasedOnceTheStoreIsBackThatWasAwayWhenItsStreamWasEnabled(t *testing.T) {
	for _, which := range []string{"publish", "startupRelease", "startupFindAll", "control"} {
		t.Run(which, func(t *testing.T) {
			t.Parallel()
			box := &retryBox{OutboxStore: transmitter.NewInMemoryOutboxStore(nil)}
			streams := &retryStreams{StreamStore: transmitter.NewInMemoryStreamStore()}
			f := newFixture(t, func(_ *transmitter.Settings, o *transmitter.Options) {
				o.OutboxStore = box
				o.StreamStore = streams
			})
			id := f.createStream(nil)
			status := func(state string) {
				if r := f.call("POST", "/status", bearer, ssf.Claims{"stream_id": id, "status": state}); r.status != 200 {
					t.Fatalf("%v", r)
				}
			}
			status("paused")
			if which == "publish" {
				box.enable = func() { status("enabled") }
			}
			jti := f.publish("CaepSessionRevoked", "alice")[0]
			if which != "publish" {
				// Simulate a restart after saving the enabled status but before releasing the SET.
				stream, err := streams.Find(ctx, issuer, id)
				must(t, err)
				stream.Status.Status = ssf.StateEnabled.String()
				must(t, streams.Save(ctx, stream))
				box.fail.Store(which == "startupRelease")
				streams.fail.Store(which == "startupFindAll")
				f.transmitter.Start(ctx)
			}
			ssftest.Eventually(t, 3*time.Second, "held SET released after store recovers", func() bool {
				sets, _ := f.poll(id, nil)
				return sets[jti] != ""
			})
		})
	}
}

// The status of a stream is stored before the delivery is told. Whoever operates the
// transmitter and sets the status again after that failed has the delivery told again, and
// what was held is released.
func TestSettingTheStatusOfAStreamAgainTellsTheDeliveryThatCouldNotBeToldTheFirstTime(t *testing.T) {
	box := &retryBox{OutboxStore: transmitter.NewInMemoryOutboxStore(nil)}
	f := newFixture(t, func(_ *transmitter.Settings, o *transmitter.Options) { o.OutboxStore = box })
	id := f.createStream(nil)
	_, err := f.transmitter.Streams().UpdateStatus(ctx, receiverName, id, "paused", "")
	must(t, err)
	jti := f.publish("CaepSessionRevoked", "alice")[0]
	box.fail.Store(true)
	if _, err = f.transmitter.Streams().SetStatus(ctx, id, "enabled", ""); err == nil {
		t.Fatal("expected transient error")
	}
	changed, err := f.transmitter.Streams().SetStatus(ctx, id, "enabled", "")
	must(t, err)
	if !changed.IsEnabled() {
		t.Fatal("resume did not take effect")
	}
	ssftest.Eventually(t, 2*time.Second, "the held SET after a successful retry", func() bool {
		sets, _ := f.poll(id, nil)
		return sets[jti] != ""
	})
}

// changingBox is an outbox before whose next entry something happens: what changes the stream
// then does not see the SET that is about to be queued.
type changingBox struct {
	transmitter.OutboxStore
	beforeQueued func()
	// failNextMove has the next move to the poll fail, once
	failNextMove atomic.Bool
}

func (s *changingBox) HandOver(c context.Context, owner transmitter.OutboxOwner, kind string) (int, error) {
	if kind == transmitter.OutboxPoll && s.failNextMove.CompareAndSwap(true, false) {
		return 0, errors.New("temporary store failure")
	}
	return s.OutboxStore.HandOver(c, owner, kind)
}

func (s *changingBox) Enqueue(c context.Context, e transmitter.OutboxEntry) (*transmitter.OutboxEntry, bool, error) {
	if change := s.beforeQueued; change != nil {
		s.beforeQueued = nil
		change()
	}
	return s.OutboxStore.Enqueue(c, e)
}

// The handler alone, as an application may use it: a SET whose stream is polled by now is put
// off and whoever is to hand it over is told of the stream; it is not given up, as it is one
// of the stream still.
func TestSETQueuedForAStreamThatIsPolledNowIsPutOffAndNotGivenUp(t *testing.T) {
	streams := transmitter.NewInMemoryStreamStore()
	f := newFixture(t, func(_ *transmitter.Settings, o *transmitter.Options) { o.StreamStore = streams })
	id := f.createStream(nil)
	entry := transmitter.NewOutboxEntry(transmitter.OutboxOwner{Kind: transmitter.OutboxPush, Issuer: issuer, Name: id},
		"queued-for-push", eventtypes.CaepSessionRevoked, "a.b.c")
	var told []string
	handler := &transmitter.PushDeliveryHandler{StreamStore: streams, Pusher: f.pusher,
		NoLongerPushed: func(_ context.Context, stream *transmitter.EventStream) error {
			told = append(told, stream.StreamID())
			return nil
		}}
	outcome := func(handler *transmitter.PushDeliveryHandler) transmitter.OutboxOutcome {
		t.Helper()
		delivery, err := handler.Prepare(ctx, entry)
		must(t, err)
		result, err := delivery(ctx)
		must(t, err)
		return result.Outcome
	}
	if outcome(handler) != transmitter.OutcomeDefer || len(told) != 1 || told[0] != id {
		t.Fatalf("told of %v", told)
	}
	// nobody to tell: put off all the same
	if outcome(&transmitter.PushDeliveryHandler{StreamStore: streams, Pusher: f.pusher}) != transmitter.OutcomeDefer {
		t.Fatal("given up")
	}
}

// The hand-over may fail, a store that is away for a moment. That is no attempt to push: with a
// single attempt allowed the SET would be given up without ever having been pushed, and
// nothing would move it to the poll afterwards.
func TestHandOverThatFailsCostsNoAttempt(t *testing.T) {
	streams := transmitter.NewInMemoryStreamStore()
	f := newFixture(t, func(_ *transmitter.Settings, o *transmitter.Options) { o.StreamStore = streams })
	id := f.createStream(nil)
	entry := transmitter.NewOutboxEntry(transmitter.OutboxOwner{Kind: transmitter.OutboxPush, Issuer: issuer, Name: id},
		"queued-for-push", eventtypes.CaepSessionRevoked, "a.b.c")
	handler := &transmitter.PushDeliveryHandler{StreamStore: streams, Pusher: f.pusher,
		NoLongerPushed: func(context.Context, *transmitter.EventStream) error {
			return errors.New("postgres://db.internal/outbox is away")
		}}
	delivery, err := handler.Prepare(ctx, entry)
	must(t, err)
	result, err := delivery(ctx)
	must(t, err)
	if result.Outcome != transmitter.OutcomeDefer {
		t.Fatalf("outcome %v", result.Outcome)
	}
	if !strings.Contains(result.Message, "*errors.errorString") || strings.Contains(result.Message, "db.internal") {
		t.Fatalf("message %q", result.Message)
	}
}

// awayAfter is a stream store that can be read a number of times and is away after that.
type awayAfter struct {
	transmitter.StreamStore
	reads, readable int
}

func (s *awayAfter) Find(c context.Context, issuer, streamID string) (*transmitter.EventStream, error) {
	if s.reads++; s.reads > s.readable {
		return nil, errors.New("postgres://db.internal/streams is away")
	}
	return s.StreamStore.Find(c, issuer, streamID)
}

// After a push that failed the handler looks at the stream once more, as it may be polled by
// now. If the stream cannot be read, the attempt is not counted: it might be the last one of a
// SET that is to be fetched.
func TestFailedPushOfAStreamThatCannotBeReadAfterwardsCostsNoAttempt(t *testing.T) {
	streams := &awayAfter{StreamStore: transmitter.NewInMemoryStreamStore(), readable: 1 << 30}
	f := newFixture(t, func(_ *transmitter.Settings, o *transmitter.Options) { o.StreamStore = streams })
	id := f.createStream(pushDelivery("https://rx.example/push", ""))
	f.pusher.fallback = transmitter.PushResult{Outcome: transmitter.PushFailed, Error: "down"}
	entry := transmitter.NewOutboxEntry(transmitter.OutboxOwner{Kind: transmitter.OutboxPush, Issuer: issuer, Name: id},
		"queued-for-push", eventtypes.CaepSessionRevoked, "a.b.c")
	streams.reads, streams.readable = 0, 1
	delivery, err := (&transmitter.PushDeliveryHandler{StreamStore: streams, Pusher: f.pusher}).Prepare(ctx, entry)
	must(t, err)
	result, err := delivery(ctx)
	must(t, err)
	if streams.reads != 2 || result.Outcome != transmitter.OutcomeDefer {
		t.Fatalf("%d reads, outcome %v", streams.reads, result.Outcome)
	}
	if !strings.Contains(result.Message, "*errors.errorString") || strings.Contains(result.Message, "db.internal") {
		t.Fatalf("message %q", result.Message)
	}
}

// The stream of a SET cannot be read, a store that is away for a moment: nothing was pushed, so
// no attempt is counted. With a single attempt allowed the SET would be given up without ever
// having been pushed, and it might be one of a stream that is polled by now.
func TestSETWhoseStreamCannotBeReadCostsNoAttempt(t *testing.T) {
	streams := &awayAfter{StreamStore: transmitter.NewInMemoryStreamStore(), readable: 1 << 30}
	f := newFixture(t, func(_ *transmitter.Settings, o *transmitter.Options) {
		o.StreamStore = streams
		push := transmitter.DefaultOutboxSettings(transmitter.OutboxPush)
		push.Interval = 0
		push.Backoff = transmitter.OutboxBackoff{MaxAttempts: 1, Delays: []time.Duration{time.Second}}
		o.PushSettings = &push
	})
	f.createStream(pushDelivery("https://rx.example/push", ""))
	f.push()
	pushedBefore := len(f.pusher.requests())
	jti := f.publish("CaepSessionRevoked", "alice")[0]
	streams.readable = streams.reads
	if summary := f.push(); summary.Deferred != 1 || summary.DeadLettered != 0 || len(f.pusher.requests()) != pushedBefore {
		t.Fatalf("%+v, %d pushed", summary, len(f.pusher.requests())-pushedBefore)
	}
	waiting, err := f.transmitter.Outbox().Entries(ctx, transmitter.OutboxPush, transmitter.OutboxPending, 10)
	must(t, err)
	if len(waiting) != 1 || waiting[0].CorrelationID != jti || waiting[0].Attempts != 0 ||
		!strings.Contains(waiting[0].LastError, "*errors.errorString") || strings.Contains(waiting[0].LastError, "db.internal") {
		t.Fatalf("%+v", waiting)
	}
	// the store is back
	streams.readable = 1 << 30
	f.clock.Advance(6 * time.Second)
	if summary := f.push(); summary.Delivered != 1 {
		t.Fatalf("%+v", summary)
	}
}

// changedBack is a stream store in which a stream is what it was before, from a read on: a
// stream that is changed between two looks at it.
type changedBack struct {
	transmitter.StreamStore
	mu     sync.Mutex
	before *transmitter.EventStream
	reads  int
}

func (s *changedBack) Find(c context.Context, issuer, streamID string) (*transmitter.EventStream, error) {
	s.mu.Lock()
	restore := s.before != nil
	if restore {
		s.reads++
		restore = s.reads == 2
	}
	before := s.before
	s.mu.Unlock()
	if restore {
		if err := s.Save(c, before); err != nil {
			return nil, err
		}
	}
	return s.StreamStore.Find(c, issuer, streamID)
}

// The drainer finds a SET to push for a stream that is polled, and by the time it hands the
// SET over the stream is pushed to again. What puts right what waits for the stream wakes the
// drainer, which is the one that is running: with an executor that runs a tick where it is
// asked for, that tick is not waited for, but followed by another.
func TestHandOverForAStreamThatIsPushedToAgainDoesNotWaitForItsOwnTick(t *testing.T) {
	streams := &changedBack{StreamStore: transmitter.NewInMemoryStreamStore()}
	box := &changingBox{OutboxStore: transmitter.NewInMemoryOutboxStore(nil)}
	f := newFixture(t, func(_ *transmitter.Settings, o *transmitter.Options) {
		o.StreamStore, o.OutboxStore = streams, box
		o.Execute = func(tick func()) { tick() }
	})
	id := f.createStream(pushDelivery("https://rx.example/push", ""))
	pushed, err := streams.StreamStore.Find(ctx, issuer, id)
	must(t, err)
	pushedBefore := len(f.pusher.requests())
	box.beforeQueued = func() {
		_, err := f.transmitter.Streams().UpdateStream(ctx, receiverName, id, ssf.NewStreamRequestBuilder().Delivery(ssf.PollDelivery()).MustBuild())
		must(t, err)
	}
	inTransaction, committed := transmitter.InTransaction(ctx)
	jtis, err := f.transmitter.Publish(inTransaction, ssf.NewGenericEvent("CaepSessionRevoked", nil), ssf.IssSub(issuer, "alice"))
	must(t, err)
	// from the second look on, the one under the lock, the stream is pushed to again
	streams.mu.Lock()
	streams.before = pushed
	streams.mu.Unlock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		committed()
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the tick waits for itself")
	}
	dead, err := f.transmitter.Outbox().DeadLetters(ctx, transmitter.OutboxPush, 10)
	must(t, err)
	if len(dead) != 0 {
		t.Fatalf("given up: %s", dead[0].LastError)
	}
	// put off by the tick that found it, and pushed when it is due
	f.clock.Advance(6 * time.Second)
	ssftest.Eventually(t, 5*time.Second, "the SET is pushed", func() bool {
		f.push()
		requests := f.pusher.requests()
		return len(requests) == pushedBefore+1 && ssftest.JTIOf(requests[len(requests)-1].EncodedSET) == jtis[0]
	})
}

func TestFailedHandOverDoesNotSpendTheLastPushAttempt(t *testing.T) {
	box := &changingBox{OutboxStore: transmitter.NewInMemoryOutboxStore(nil)}
	f := newFixture(t, func(_ *transmitter.Settings, o *transmitter.Options) {
		o.OutboxStore = box
		push := transmitter.DefaultOutboxSettings(transmitter.OutboxPush)
		push.Interval = 0
		push.Backoff = transmitter.OutboxBackoff{MaxAttempts: 1, Delays: []time.Duration{time.Second}}
		o.PushSettings = &push
		// the tick the drainer is woken for runs at once
		o.Execute = func(tick func()) { tick() }
	})
	id := f.createStream(pushDelivery("https://rx.example/push", ""))
	pushedBefore := len(f.pusher.pushed)
	box.beforeQueued = func() {
		_, err := f.transmitter.Streams().UpdateStream(ctx, receiverName, id, ssf.NewStreamRequestBuilder().Delivery(ssf.PollDelivery()).MustBuild())
		must(t, err)
	}
	inTransaction, committed := transmitter.InTransaction(ctx)
	jtis, err := f.transmitter.Publish(inTransaction, ssf.NewGenericEvent("CaepSessionRevoked", nil), ssf.IssSub(issuer, "alice"))
	must(t, err)
	if len(jtis) != 1 || box.beforeQueued != nil {
		t.Fatalf("%v", jtis)
	}
	// the commit: the drainer first, then the look at the stream
	box.failNextMove.Store(true)
	committed()
	if box.failNextMove.Load() {
		t.Fatal("nothing tried to move the SET")
	}
	// The store is back. Reconcile synchronously even if the background check has yet to run.
	_, err = f.transmitter.Streams().UpdateStream(ctx, receiverName, id, ssf.NewStreamRequestBuilder().Description("reconcile").MustBuild())
	must(t, err)

	if len(f.pusher.pushed) != pushedBefore {
		t.Fatal("pushed to a stream that is polled")
	}
	dead, err := f.transmitter.Outbox().DeadLetters(ctx, transmitter.OutboxPush, 10)
	must(t, err)
	if len(dead) != 0 {
		t.Fatalf("given up: %s", dead[0].LastError)
	}
	if sets, _ := f.poll(id, nil); sets[jtis[0]] == "" {
		t.Fatalf("not to be had with a poll: %v", sets)
	}
}

// A SET is published in a transaction for a stream that is pushed to, and before the
// transaction commits the receiver has its stream polled. The change does not see the SET, and
// after the commit the drainer may come to it before the look at what became of the stream
// does. The SET is one of the stream all the same: it is to be had with a poll, and not given
// up.
func TestSETQueuedForAStreamThatIsPolledByTheTimeItIsPushedGoesToThePoll(t *testing.T) {
	box := &changingBox{OutboxStore: transmitter.NewInMemoryOutboxStore(nil)}
	f := newFixture(t, func(_ *transmitter.Settings, o *transmitter.Options) {
		o.OutboxStore = box
		// the tick the drainer is woken for runs at once
		o.Execute = func(tick func()) { tick() }
	})
	id := f.createStream(pushDelivery("https://rx.example/push", ""))
	pushedBefore := len(f.pusher.pushed)
	box.beforeQueued = func() {
		_, err := f.transmitter.Streams().UpdateStream(ctx, receiverName, id, ssf.NewStreamRequestBuilder().Delivery(ssf.PollDelivery()).MustBuild())
		must(t, err)
	}
	inTransaction, committed := transmitter.InTransaction(ctx)
	jtis, err := f.transmitter.Publish(inTransaction, ssf.NewGenericEvent("CaepSessionRevoked", nil), ssf.IssSub(issuer, "alice"))
	must(t, err)
	if len(jtis) != 1 || box.beforeQueued != nil {
		t.Fatalf("%v", jtis)
	}
	// the commit: the drainer first, then the look at the stream
	committed()

	if len(f.pusher.pushed) != pushedBefore {
		t.Fatal("pushed to a stream that is polled")
	}
	dead, err := f.transmitter.Outbox().DeadLetters(ctx, transmitter.OutboxPush, 10)
	must(t, err)
	if len(dead) != 0 {
		t.Fatalf("given up: %s", dead[0].LastError)
	}
	if sets, _ := f.poll(id, nil); sets[jtis[0]] == "" {
		t.Fatalf("not to be had with a poll: %v", sets)
	}
}

// An entry a tick holds does not change its kind with its stream: a push may be under way for
// it, and what the tick says of it afterwards has to count, or the SET would be delivered the
// other way as well. One whose tick is gone, its claim run out, goes with the others.
func TestEntryATickHoldsKeepsItsKindWhenItsStreamChangesUntilTheClaimHasRunOut(t *testing.T) {
	clock := newTestClock()
	store := transmitter.NewInMemoryOutboxStore(clock.Now)
	alice := transmitter.OutboxOwner{Kind: transmitter.OutboxPush, Issuer: issuer, Name: "alice"}
	enqueue := func(id string) {
		t.Helper()
		_, _, err := store.Enqueue(ctx, transmitter.NewOutboxEntry(alice, id, eventtypes.CaepSessionRevoked, "payload"))
		must(t, err)
	}
	claim := func(token string) []transmitter.OutboxEntry {
		t.Helper()
		claimed, err := store.ClaimDue(ctx, transmitter.OutboxClaim{Kind: transmitter.OutboxPush, Token: token, Lease: time.Minute, Limit: 1})
		must(t, err)
		return claimed
	}
	pendingOf := func(owner transmitter.OutboxOwner) string {
		t.Helper()
		pending, err := store.FindPending(ctx, owner, 10)
		must(t, err)
		ids := make([]string, 0, len(pending))
		for _, entry := range pending {
			ids = append(ids, entry.CorrelationID)
		}
		return strings.Join(ids, ",")
	}
	enqueue("a1")
	held := claim("t1")
	if len(held) != 1 {
		t.Fatalf("%d claimed", len(held))
	}
	enqueue("a2")
	polled := alice.WithKind(transmitter.OutboxPoll)
	if moved, err := store.ChangeKind(ctx, alice, transmitter.OutboxPoll); err != nil || moved != 1 || pendingOf(polled) != "a2" {
		t.Fatalf("%d %v, %s", moved, err, pendingOf(polled))
	}
	// the push went well, and the tick says so
	if delivered, err := store.MarkDelivered(ctx, held[0].ID, "t1"); err != nil || delivered == nil {
		t.Fatalf("%v %v", delivered, err)
	}
	if count, err := store.Count(ctx, alice, transmitter.OutboxDelivered); err != nil || count != 1 {
		t.Fatalf("%d %v", count, err)
	}

	enqueue("a3")
	claim("t2")
	clock.Advance(time.Minute + time.Second)
	if moved, err := store.ChangeKind(ctx, alice, transmitter.OutboxPoll); err != nil || moved != 1 || pendingOf(polled) != "a2,a3" {
		t.Fatalf("%d %v, %s", moved, err, pendingOf(polled))
	}
}

// An entry a tick holds is not held when its stream is paused: a push may be under way for it,
// and what the tick says of it afterwards has to count, or the SET would be delivered again
// when the stream is enabled. One whose tick is gone, its claim run out, is held with the
// others.
func TestEntryATickHoldsIsNotHeldWhenItsStreamIsPausedUntilTheClaimHasRunOut(t *testing.T) {
	clock := newTestClock()
	store := transmitter.NewInMemoryOutboxStore(clock.Now)
	alice := transmitter.OutboxOwner{Kind: transmitter.OutboxPush, Issuer: issuer, Name: "alice"}
	for _, id := range []string{"a1", "a2"} {
		_, _, err := store.Enqueue(ctx, transmitter.NewOutboxEntry(alice, id, eventtypes.CaepSessionRevoked, "payload"))
		must(t, err)
	}
	claim := func(token string) []transmitter.OutboxEntry {
		t.Helper()
		claimed, err := store.ClaimDue(ctx, transmitter.OutboxClaim{Kind: transmitter.OutboxPush, Token: token, Lease: time.Minute, Limit: 1})
		must(t, err)
		return claimed
	}
	held := claim("t1")
	if len(held) != 1 || held[0].CorrelationID != "a1" {
		t.Fatalf("%v claimed", held)
	}
	if paused, err := store.Hold(ctx, alice, nil); err != nil || paused != 1 {
		t.Fatalf("%d %v", paused, err)
	}
	// the push went well, and the tick says so
	if delivered, err := store.MarkDelivered(ctx, held[0].ID, "t1"); err != nil || delivered == nil {
		t.Fatalf("%v %v", delivered, err)
	}
	if released, err := store.Release(ctx, alice); err != nil || released != 1 {
		t.Fatalf("%d %v", released, err)
	}
	if again := claim("t2"); len(again) != 1 || again[0].CorrelationID != "a2" {
		t.Fatalf("%v claimed", again)
	}
	clock.Advance(time.Minute + time.Second)
	if paused, err := store.Hold(ctx, alice, nil); err != nil || paused != 1 {
		t.Fatalf("%d %v", paused, err)
	}
	// the tick that finds it has not begun with an entry it holds takes it as well
	_, _, err := store.Enqueue(ctx, transmitter.NewOutboxEntry(alice, "a3", eventtypes.CaepSessionRevoked, "payload"))
	must(t, err)
	unsent := claim("t3")
	if len(unsent) != 1 || unsent[0].CorrelationID != "a3" {
		t.Fatalf("%v claimed", unsent)
	}
	if paused, err := store.HoldClaimed(ctx, alice, nil); err != nil || paused != 1 {
		t.Fatalf("%d %v", paused, err)
	}
	// what the tick says of it afterwards changes nothing
	if deferred, err := store.Defer(ctx, unsent[0].ID, "t3", clock.Now().Add(30*time.Second), "the stream is paused"); err != nil || deferred != nil {
		t.Fatalf("%v %v", deferred, err)
	}
	if released, err := store.Release(ctx, alice); err != nil || released != 2 {
		t.Fatalf("%d %v", released, err)
	}
}

// A tick that finds an entry it holds to be of a stream that is not pushed to any more hands
// it over with the others, and the entry is not that tick's any more.
func TestEntryATickHoldsIsHandedOverAndIsNotThatTicksAnyMore(t *testing.T) {
	clock := newTestClock()
	store := transmitter.NewInMemoryOutboxStore(clock.Now)
	alice := transmitter.OutboxOwner{Kind: transmitter.OutboxPush, Issuer: issuer, Name: "alice"}
	_, _, err := store.Enqueue(ctx, transmitter.NewOutboxEntry(alice, "a1", eventtypes.CaepSessionRevoked, "payload"))
	must(t, err)
	claim := func(token string) []transmitter.OutboxEntry {
		claimed, err := store.ClaimDue(ctx, transmitter.OutboxClaim{Kind: transmitter.OutboxPush, Token: token, Lease: time.Minute, Limit: 10})
		must(t, err)
		return claimed
	}
	held := claim("t1")
	if len(held) != 1 {
		t.Fatalf("%d claimed", len(held))
	}
	if moved, err := store.HandOver(ctx, alice, transmitter.OutboxPoll); err != nil || moved != 1 {
		t.Fatalf("%d %v", moved, err)
	}
	// what the tick says of it afterwards changes nothing
	if deferred, err := store.Defer(ctx, held[0].ID, "t1", clock.Now().Add(5*time.Second), "handed over"); err != nil || deferred != nil {
		t.Fatalf("%v %v", deferred, err)
	}
	if given, err := store.MarkDeadLetter(ctx, held[0].ID, "t1", "orphaned", false, transmitter.Orphaned); err != nil || given != nil {
		t.Fatalf("%v %v", given, err)
	}
	polled := alice.WithKind(transmitter.OutboxPoll)
	pending, err := store.FindPending(ctx, polled, 10)
	must(t, err)
	count, err := store.Count(ctx, polled, transmitter.OutboxPending)
	must(t, err)
	if len(pending) != 1 || pending[0].CorrelationID != "a1" || count != 1 || len(claim("t2")) != 0 {
		t.Fatalf("%d pending, %d counted", len(pending), count)
	}
	if again, err := store.HandOver(ctx, polled, transmitter.OutboxPoll); err != nil || again != 0 {
		t.Fatalf("%d %v", again, err)
	}
}
