package receiver_test

// SsfPollerTests and SsfPollerRateLimitTests of the Java library.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/easyssf/easyssf-go/receiver"
	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/ssftest"
)

func pollerOptions() receiver.PollerOptions {
	o := receiver.DefaultPollerOptions()
	o.Interval = 100 * time.Millisecond
	o.EndpointRetry = 20 * time.Millisecond
	return o
}

func pollURL(t *testing.T, transmitter *ssftest.TestTransmitter) *url.URL {
	t.Helper()
	u, err := url.Parse(transmitter.PollURL())
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func pollerWith(t *testing.T, transmitter *ssftest.TestTransmitter, p *receiver.Processor, options receiver.PollerOptions) *receiver.Poller {
	t.Helper()
	return receiver.NewPoller(transmitter.Client, receiver.FixedToken(ssftest.AccessToken), receiver.FixedPollEndpoint(pollURL(t, transmitter)), p, options)
}

func poller(t *testing.T, transmitter *ssftest.TestTransmitter, r *recorder) *receiver.Poller {
	return pollerWith(t, transmitter, processor(t, transmitter, r), pollerOptions())
}

func queue(transmitter *ssftest.TestTransmitter) string {
	set := transmitter.Set("CaepSessionRevoked", alice(transmitter))
	transmitter.QueueSet(set)
	return ssftest.ClaimsOf(set)["jti"].(string)
}

func pollNow(t *testing.T, p *receiver.Poller) int {
	t.Helper()
	fetched, err := p.PollNow(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return fetched
}

func TestStartIsIdempotentAndStopEndsThePollingGoroutine(t *testing.T) {
	transmitter := ssftest.New()
	p := poller(t, transmitter, &recorder{})
	if p.IsRunning() {
		t.Fatal("not running")
	}
	p.Start(ctx)
	p.Start(ctx)
	if !p.IsRunning() {
		t.Fatal("running")
	}
	ssftest.Eventually(t, 5*time.Second, "a poll", func() bool { return transmitter.PollRequests() > 0 })
	p.Stop(ctx)
	if p.IsRunning() {
		t.Fatal("stopped")
	}
	polls := transmitter.PollRequests()
	ssftest.During(t, 250*time.Millisecond, "no more polls", func() bool { return transmitter.PollRequests() == polls })
	p.Stop(ctx)
}

func TestHandlesAndAcknowledgesAvailableSets(t *testing.T) {
	transmitter := ssftest.New()
	r := &recorder{}
	p := poller(t, transmitter, r)
	jti := queue(transmitter)
	if pollNow(t, p) != 1 || r.count.Load() != 1 {
		t.Fatal("fetched")
	}
	if acked := transmitter.AcknowledgedSets(); len(acked) != 1 || acked[0] != jti {
		t.Fatalf("acknowledged with a second, immediate request: %v", acked)
	}
	if transmitter.QueuedSetCount() != 0 || p.PendingAckCount(ctx) != 0 || p.LastSuccessfulPollAt().IsZero() || p.LastPollError() != "" {
		t.Fatal("state")
	}
	if pollNow(t, p) != 0 {
		t.Fatal("nothing more")
	}
}

func TestFetchesAllSetsWhenMoreAreAvailableThanFitInOneRequest(t *testing.T) {
	transmitter := ssftest.New()
	r := &recorder{}
	options := pollerOptions()
	options.MaxEvents = 2
	p := pollerWith(t, transmitter, processor(t, transmitter, r), options)
	for i := 0; i < 5; i++ {
		queue(transmitter)
	}
	if pollNow(t, p) != 5 || r.count.Load() != 5 || len(transmitter.AcknowledgedSets()) != 5 {
		t.Fatal("all five")
	}
}

func TestReportsInvalidSetToTheTransmitter(t *testing.T) {
	transmitter := ssftest.New()
	r := &recorder{}
	p := poller(t, transmitter, r)
	claims := transmitter.SetClaims("CaepSessionRevoked", alice(transmitter))
	claims["aud"] = "https://other.example"
	claims["jti"] = "bad"
	transmitter.QueueSetWithJTI("bad", transmitter.SignSET(claims))
	transmitter.QueueSetWithJTI("garbage", "not a set")
	if pollNow(t, p) != 2 || r.count.Load() != 0 {
		t.Fatal("fetched, not handled")
	}
	codes := map[string]string{}
	for _, reported := range transmitter.ReportedErrors() {
		codes[reported.JTI] = reported.Code
	}
	if codes["bad"] != "invalid_audience" || codes["garbage"] != "invalid_request" || len(transmitter.AcknowledgedSets()) != 0 {
		t.Fatalf("%v", codes)
	}
}

func TestReportsSETListedUnderAnotherJTIWithoutHandlingIt(t *testing.T) {
	transmitter := ssftest.New()
	r := &recorder{}
	p := poller(t, transmitter, r)
	transmitter.QueueSetWithJTI("other", transmitter.Set("CaepSessionRevoked", alice(transmitter)))
	if pollNow(t, p) != 1 || r.count.Load() != 0 {
		t.Fatal("fetched, not handled")
	}
	reported := transmitter.ReportedErrors()
	if len(reported) != 1 || reported[0].JTI != "other" || reported[0].Code != "invalid_request" || len(transmitter.AcknowledgedSets()) != 0 {
		t.Fatalf("%v", reported)
	}
}

func TestDoesNotAcknowledgeSetThatCouldNotBeHandledSoThatItIsDeliveredAgain(t *testing.T) {
	transmitter := ssftest.New()
	var attempts atomic.Int32
	failing := receiver.HandlerFunc(func(context.Context, *receiver.Context) error {
		if attempts.Add(1) == 1 {
			return errors.New("first attempt fails")
		}
		return nil
	})
	p := pollerWith(t, transmitter, processor(t, transmitter, failing), pollerOptions())
	jti := queue(transmitter)
	if pollNow(t, p) != 1 || len(transmitter.AcknowledgedSets()) != 0 || transmitter.QueuedSetCount() != 1 {
		t.Fatal("not acknowledged")
	}
	// delivered again with the next poll
	if pollNow(t, p) != 1 || transmitter.AcknowledgedSets()[0] != jti || attempts.Load() != 2 {
		t.Fatal("redelivered")
	}
}

func TestPollDoesNotAskForMoreWhenTheHandlerFailsOnEverySetOfAResponse(t *testing.T) {
	transmitter := ssftest.New()
	var attempts atomic.Int32
	var down atomic.Bool
	down.Store(true)
	failing := receiver.HandlerFunc(func(context.Context, *receiver.Context) error {
		attempts.Add(1)
		if down.Load() {
			return errors.New("the store is down")
		}
		return nil
	})
	options := pollerOptions()
	options.MaxEvents = 1
	p := pollerWith(t, transmitter, processor(t, transmitter, failing), options)
	queue(transmitter)
	queue(transmitter)
	// the transmitter said that there is more, and would have returned the same SET for 100
	// requests in a row
	if pollNow(t, p) != 1 || attempts.Load() != 1 || transmitter.PollRequests() != 1 {
		t.Fatalf("one request and one attempt per poll: %d requests, %d attempts", transmitter.PollRequests(), attempts.Load())
	}
	if pollNow(t, p) != 1 || attempts.Load() != 2 || transmitter.PollRequests() != 2 || transmitter.QueuedSetCount() != 2 {
		t.Fatalf("tried again with the next poll: %d requests, %d attempts", transmitter.PollRequests(), attempts.Load())
	}
	// the handler recovers: the backlog is fetched in one poll, request after request
	down.Store(false)
	if pollNow(t, p) != 2 || attempts.Load() != 4 || transmitter.QueuedSetCount() != 0 {
		t.Fatalf("the backlog: %d attempts, %d queued", attempts.Load(), transmitter.QueuedSetCount())
	}
}

func TestPollerObtainsNewAccessTokenWhenTheTransmitterRejectsTheCurrentOne(t *testing.T) {
	transmitter := ssftest.New()
	p := receiver.NewPoller(transmitter.Client, tokenProvider(t, transmitter), receiver.FixedPollEndpoint(pollURL(t, transmitter)), processor(t, transmitter, &recorder{}), pollerOptions())
	pollNow(t, p)
	transmitter.ExpireAccessTokens()
	queue(transmitter)
	if pollNow(t, p) != 1 || transmitter.TokenRequests() != 2 {
		t.Fatal("new token")
	}
}

type knownEndpoint struct {
	mu sync.Mutex
	u  *url.URL
}

func (k *knownEndpoint) get() *url.URL {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.u
}

func (k *knownEndpoint) set(u *url.URL) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.u = u
}

func TestDoesNotPollWhileThePollEndpointIsUnknown(t *testing.T) {
	transmitter := ssftest.New()
	known := &knownEndpoint{}
	p := receiver.NewPoller(transmitter.Client, receiver.FixedToken(ssftest.AccessToken), known.get, processor(t, transmitter), pollerOptions())
	if pollNow(t, p) != 0 || transmitter.PollRequests() != 0 || !p.LastPollAt().IsZero() || p.PendingAckCount(ctx) != 0 {
		t.Fatal("not polled")
	}
	known.set(pollURL(t, transmitter))
	pollNow(t, p)
	if transmitter.PollRequests() != 1 {
		t.Fatal("polled")
	}
}

func TestPollsSoonAfterTheEndpointBecomesKnownInsteadOfWaitingTheInterval(t *testing.T) {
	transmitter := ssftest.New()
	known := &knownEndpoint{}
	options := receiver.DefaultPollerOptions()
	options.Interval = time.Minute
	options.EndpointRetry = 20 * time.Millisecond
	p := receiver.NewPoller(transmitter.Client, receiver.FixedToken(ssftest.AccessToken), known.get, processor(t, transmitter), options)
	p.Start(ctx)
	defer p.Stop(ctx)
	ssftest.During(t, 100*time.Millisecond, "no poll without an endpoint", func() bool { return transmitter.PollRequests() == 0 })
	known.set(pollURL(t, transmitter))
	ssftest.Eventually(t, 2*time.Second, "a poll within the endpoint retry", func() bool { return transmitter.PollRequests() > 0 })
}

func TestWakeUpEndsThePauseAndPollsAtOnce(t *testing.T) {
	transmitter := ssftest.New()
	options := receiver.DefaultPollerOptions()
	options.Interval = time.Minute
	p := pollerWith(t, transmitter, processor(t, transmitter), options)
	p.Start(ctx)
	defer p.Stop(ctx)
	ssftest.Eventually(t, 2*time.Second, "the first poll", func() bool { return transmitter.PollRequests() == 1 })
	ssftest.During(t, 100*time.Millisecond, "the pause", func() bool { return transmitter.PollRequests() == 1 })
	p.WakeUp()
	ssftest.Eventually(t, 2*time.Second, "the second poll", func() bool { return transmitter.PollRequests() == 2 })
}

func TestWakeUpDoesNothingWhileThePollerIsNotRunning(t *testing.T) {
	transmitter := ssftest.New()
	poller(t, transmitter, &recorder{}).WakeUp()
	ssftest.During(t, 100*time.Millisecond, "no poll", func() bool { return transmitter.PollRequests() == 0 })
}

func TestReportsFailedPollRequest(t *testing.T) {
	transmitter := ssftest.New()
	p := poller(t, transmitter, &recorder{})
	transmitter.SetAvailable(false)
	_, err := p.PollNow(ctx)
	var pollError *receiver.PollError
	if !errors.As(err, &pollError) || !strings.Contains(err.Error(), "503") {
		t.Fatalf("%v", err)
	}
	if p.LastPollAt().IsZero() || !p.LastSuccessfulPollAt().IsZero() || !strings.Contains(p.LastPollError(), "503") {
		t.Fatal("state")
	}
	transmitter.SetAvailable(true)
	pollNow(t, p)
	if p.LastPollError() != "" {
		t.Fatal("recovered")
	}
}

func TestAcknowledgementsWaitInTheStoreUntilARequestCarriedThem(t *testing.T) {
	transmitter := ssftest.New()
	store := receiver.NewInMemoryPollAckStore()
	options := pollerOptions()
	options.AckStore = store
	options.Transmitter = transmitter.Issuer()
	p := pollerWith(t, transmitter, processor(t, transmitter), options)
	jti := queue(transmitter)
	pollNow(t, p)
	if acked := transmitter.AcknowledgedSets(); len(acked) != 1 || acked[0] != jti {
		t.Fatal("acknowledged")
	}
	if size, _ := store.Size(ctx, transmitter.Issuer()); size != 0 {
		t.Fatal("empty")
	}
	// an acknowledgement recorded by hand rides on the next request
	_ = store.Record(ctx, transmitter.Issuer(), receiver.Ack("manual"))
	if p.PendingAckCount(ctx) != 1 {
		t.Fatal("pending")
	}
	transmitter.SetAvailable(false)
	if _, err := p.PollNow(ctx); err == nil {
		t.Fatal("failed")
	}
	if p.PendingAckCount(ctx) != 1 {
		t.Fatal("kept after a failed request")
	}
	transmitter.SetAvailable(true)
	pollNow(t, p)
	if p.PendingAckCount(ctx) != 0 {
		t.Fatal("delivered")
	}
	if acks := ssf.Strings(transmitter.LastPollRequest()["ack"]); len(acks) != 1 || acks[0] != "manual" {
		t.Fatalf("delivered with the fetch: %v", transmitter.LastPollRequest())
	}
}

func TestAcknowledgementsAreSentInBatches(t *testing.T) {
	transmitter := ssftest.New()
	store := receiver.NewInMemoryPollAckStore()
	options := pollerOptions()
	options.AckStore = store
	options.MaxAckBatch = 2
	options.Transmitter = transmitter.Issuer()
	p := pollerWith(t, transmitter, processor(t, transmitter), options)
	for _, jti := range []string{"a", "b", "c"} {
		_ = store.Record(ctx, transmitter.Issuer(), receiver.Ack(jti))
	}
	pollNow(t, p)
	if acks := ssf.Strings(transmitter.LastPollRequest()["ack"]); len(acks) != 1 {
		t.Fatalf("two with the fetch, the third with the acknowledging request: %v", acks)
	}
	if p.PendingAckCount(ctx) != 0 {
		t.Fatal("all delivered")
	}
}

type gauge struct {
	receiver.NoopMetrics
	mu     sync.Mutex
	values []int
}

func (g *gauge) PendingAcksChanged(_ string, pending int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.values = append(g.values, pending)
}

func TestPendingAcknowledgementsAreAGauge(t *testing.T) {
	transmitter := ssftest.New()
	g := &gauge{}
	options := pollerOptions()
	options.Metrics = g
	p := pollerWith(t, transmitter, processor(t, transmitter), options)
	queue(transmitter)
	pollNow(t, p)
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.values) != 2 || g.values[0] != 1 || g.values[1] != 0 {
		t.Fatalf("%v", g.values)
	}
}

func TestStopFlushesThePendingAcknowledgements(t *testing.T) {
	transmitter := ssftest.New()
	store := receiver.NewInMemoryPollAckStore()
	options := receiver.DefaultPollerOptions()
	options.AckStore = store
	options.Transmitter = transmitter.Issuer()
	options.Interval = time.Minute
	p := pollerWith(t, transmitter, processor(t, transmitter), options)
	p.Start(ctx)
	ssftest.Eventually(t, 2*time.Second, "the first poll", func() bool { return transmitter.PollRequests() == 1 })
	_ = store.Record(ctx, transmitter.Issuer(), receiver.Ack("owed"))
	p.Stop(ctx)
	if acks := ssf.Strings(transmitter.LastPollRequest()["ack"]); len(acks) != 1 || acks[0] != "owed" {
		t.Fatalf("%v", transmitter.LastPollRequest())
	}
	if size, _ := store.Size(ctx, transmitter.Issuer()); size != 0 {
		t.Fatal("flushed")
	}
}

func TestStopDoesNotFlushWhileTheTransmitterAskedToWait(t *testing.T) {
	transmitter := ssftest.New()
	limited := &rateLimiting{next: transmitter.Client.Transport, status: 429, retryAfter: "60"}
	store := receiver.NewInMemoryPollAckStore()
	options := receiver.DefaultPollerOptions()
	options.AckStore = store
	options.Transmitter = transmitter.Issuer()
	options.Interval = time.Minute
	p := receiver.NewPoller(&http.Client{Transport: limited}, receiver.FixedToken(ssftest.AccessToken), receiver.FixedPollEndpoint(pollURL(t, transmitter)), processor(t, transmitter), options)
	p.Start(ctx)
	ssftest.Eventually(t, 2*time.Second, "the poll that is told to wait", func() bool { return !p.PausedUntil().IsZero() })
	_ = store.Record(ctx, transmitter.Issuer(), receiver.Ack("owed"))
	p.Stop(ctx)
	if requests := limited.requests.Load(); requests != 1 {
		t.Fatalf("no request while paused, there were %d", requests)
	}
	if size, _ := store.Size(ctx, transmitter.Issuer()); size != 1 {
		t.Fatal("the acknowledgement stays pending")
	}
}

// roundTripperFunc is an http.RoundTripper made of a function.
type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestStopDoesNotFlushToAPollEndpointThePolicyForbids(t *testing.T) {
	transmitter := ssftest.New()
	store := receiver.NewInMemoryPollAckStore()
	options := receiver.DefaultPollerOptions()
	options.AckStore = store
	options.Transmitter = transmitter.Issuer()
	options.Interval = time.Minute
	var endpoint atomic.Pointer[url.URL]
	endpoint.Store(pollURL(t, transmitter))
	var insecureRequests atomic.Int32
	client := &http.Client{Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme == "http" {
			insecureRequests.Add(1)
		}
		return transmitter.Client.Transport.RoundTrip(r)
	})}
	p := receiver.NewPoller(client, receiver.FixedToken(ssftest.AccessToken), endpoint.Load, processor(t, transmitter), options)
	p.Start(ctx)
	ssftest.Eventually(t, 2*time.Second, "the first poll", func() bool { return transmitter.PollRequests() == 1 })
	_ = store.Record(ctx, transmitter.Issuer(), receiver.Ack("owed"))
	// the stream moved its poll endpoint to plain http meanwhile
	insecure := *pollURL(t, transmitter)
	insecure.Scheme = "http"
	endpoint.Store(&insecure)
	p.Stop(ctx)
	if insecureRequests.Load() != 0 {
		t.Fatal("the acknowledgements and the token went to an http poll endpoint")
	}
	if size, _ := store.Size(ctx, transmitter.Issuer()); size != 1 {
		t.Fatal("the acknowledgement was dropped")
	}
}

func TestLongPollIsHeldUntilASetArrives(t *testing.T) {
	transmitter := ssftest.New()
	transmitter.SetLongPollHold(10 * time.Second)
	r := &recorder{}
	options := receiver.DefaultPollerOptions()
	options.LongPollingHold = 10 * time.Second
	options.Interval = time.Minute
	p := pollerWith(t, transmitter, processor(t, transmitter, r), options)
	if !p.IsLongPolling() {
		t.Fatal("long polling")
	}
	p.Start(ctx)
	defer p.Stop(ctx)
	ssftest.Eventually(t, 2*time.Second, "the held request", func() bool { return transmitter.PollRequests() == 1 })
	if transmitter.LastPollRequest()["returnImmediately"] != false {
		t.Fatal("held")
	}
	ssftest.During(t, 150*time.Millisecond, "held", func() bool { return r.count.Load() == 0 })
	queue(transmitter)
	ssftest.Eventually(t, 2*time.Second, "the SET", func() bool { return r.count.Load() == 1 })
	ssftest.Eventually(t, 2*time.Second, "the acknowledgement with the next held request", func() bool { return len(transmitter.AcknowledgedSets()) == 1 })
}

func TestLongPollAgainstATransmitterThatAnswersAtOnceWaitsTheInterval(t *testing.T) {
	transmitter := ssftest.New()
	options := receiver.DefaultPollerOptions()
	options.LongPollingHold = 10 * time.Second
	options.Interval = time.Minute
	p := pollerWith(t, transmitter, processor(t, transmitter), options)
	p.Start(ctx)
	defer p.Stop(ctx)
	ssftest.Eventually(t, 2*time.Second, "the first poll", func() bool { return transmitter.PollRequests() == 1 })
	ssftest.During(t, 300*time.Millisecond, "no tight loop", func() bool { return transmitter.PollRequests() == 1 })
}

func TestStopCancelsAHeldLongPoll(t *testing.T) {
	transmitter := ssftest.New()
	transmitter.SetLongPollHold(30 * time.Second)
	options := receiver.DefaultPollerOptions()
	options.LongPollingHold = 30 * time.Second
	p := pollerWith(t, transmitter, processor(t, transmitter), options)
	p.Start(ctx)
	ssftest.Eventually(t, 2*time.Second, "the held request", func() bool { return transmitter.PollRequests() == 1 })
	started := time.Now()
	p.Stop(ctx)
	if time.Since(started) > 2*time.Second || p.IsRunning() {
		t.Fatal("stop returned before the hold elapsed")
	}
}

func TestPollNowAsksForAnImmediateAnswerEvenWhenLongPolling(t *testing.T) {
	transmitter := ssftest.New()
	transmitter.SetLongPollHold(30 * time.Second)
	options := receiver.DefaultPollerOptions()
	options.LongPollingHold = 30 * time.Second
	p := pollerWith(t, transmitter, processor(t, transmitter), options)
	done := make(chan struct{})
	go func() {
		defer close(done)
		pollNow(t, p)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("held")
	}
	if transmitter.LastPollRequest()["returnImmediately"] != true {
		t.Fatal("immediate")
	}
}

// SsfPollerRateLimitTests

// rateLimiting answers the poll endpoint with a canned response, everything else goes to the
// transmitter.
type rateLimiting struct {
	next       http.RoundTripper
	status     int
	retryAfter string
	requests   atomic.Int32
}

func (r *rateLimiting) RoundTrip(request *http.Request) (*http.Response, error) {
	if strings.HasSuffix(request.URL.Path, "/poll") {
		r.requests.Add(1)
		response := &http.Response{StatusCode: r.status, Header: http.Header{}, Body: http.NoBody, Request: request}
		if r.retryAfter != "" {
			response.Header.Set("Retry-After", r.retryAfter)
		}
		return response, nil
	}
	return r.next.RoundTrip(request)
}

func pausedAfter(t *testing.T, status int, retryAfter string, options receiver.PollerOptions) time.Duration {
	t.Helper()
	transmitter := ssftest.New()
	client := &http.Client{Transport: &rateLimiting{next: transmitter.Client.Transport, status: status, retryAfter: retryAfter}}
	p := receiver.NewPoller(client, receiver.FixedToken(ssftest.AccessToken), receiver.FixedPollEndpoint(pollURL(t, transmitter)), processor(t, transmitter), options)
	if _, err := p.PollNow(ctx); err == nil {
		t.Fatal("failed")
	}
	until := p.PausedUntil()
	if until.IsZero() {
		return 0
	}
	return time.Until(until)
}

func TestPausesForRetryAfter(t *testing.T) {
	if pause := pausedAfter(t, 429, "120", pollerOptions()); pause <= 110*time.Second || pause > 120*time.Second {
		t.Fatalf("%v", pause)
	}
	if pause := pausedAfter(t, 503, "60", pollerOptions()); pause <= 50*time.Second {
		t.Fatalf("%v", pause)
	}
	// a date instead of seconds is treated like no header
	if pause := pausedAfter(t, 429, "Wed, 21 Oct 2026 07:28:00 GMT", pollerOptions()); pause != 0 {
		t.Fatalf("%v", pause)
	}
}

func TestPollsAgainAtTheRegularIntervalAfter429WithoutRetryAfterByDefault(t *testing.T) {
	if pause := pausedAfter(t, 429, "", pollerOptions()); pause != 0 {
		t.Fatalf("%v", pause)
	}
}

func TestPausesForTheFallbackAfter429WithoutRetryAfter(t *testing.T) {
	options := pollerOptions()
	options.RateLimitFallback = 90 * time.Second
	if pause := pausedAfter(t, 429, "", options); pause <= 80*time.Second {
		t.Fatalf("%v", pause)
	}
}

func TestFallbackDoesNotApplyTo503WithoutRetryAfter(t *testing.T) {
	options := pollerOptions()
	options.RateLimitFallback = 90 * time.Second
	if pause := pausedAfter(t, 503, "", options); pause != 0 {
		t.Fatalf("%v", pause)
	}
}

func TestPauseIsCappedAtTheMaximum(t *testing.T) {
	options := pollerOptions()
	options.MaxPause = 300 * time.Second
	if pause := pausedAfter(t, 429, "3600", options); pause > 300*time.Second || pause <= 290*time.Second {
		t.Fatalf("%v", pause)
	}
}

func TestPausedPollerSkipsPollsUntilThePauseIsOver(t *testing.T) {
	transmitter := ssftest.New()
	client := &http.Client{Transport: &rateLimiting{next: transmitter.Client.Transport, status: 429, retryAfter: "60"}}
	p := receiver.NewPoller(client, receiver.FixedToken(ssftest.AccessToken), receiver.FixedPollEndpoint(pollURL(t, transmitter)), processor(t, transmitter), pollerOptions())
	if _, err := p.PollNow(ctx); err == nil {
		t.Fatal("failed")
	}
	if pollNow(t, p) != 0 {
		t.Fatal("skipped while paused")
	}
}

func TestInMemoryPollAckStoreKeepsAcknowledgementsAndErrorsInOrderPerIssuer(t *testing.T) {
	store := receiver.NewInMemoryPollAckStore()
	_ = store.Record(ctx, "a", receiver.Ack("1"))
	_ = store.Record(ctx, "a", receiver.AckError("2", receiver.InvalidRequest, "bad"))
	_ = store.Record(ctx, "b", receiver.Ack("3"))
	pending, _ := store.Pending(ctx, "a", 10)
	if len(pending) != 2 || pending[0].JTI != "1" || pending[1].JTI != "2" || !pending[1].IsError() {
		t.Fatalf("%v", pending)
	}
	if limited, _ := store.Pending(ctx, "a", 1); len(limited) != 1 {
		t.Fatal("limit")
	}
	if size, _ := store.Size(ctx, "b"); size != 1 {
		t.Fatal("b")
	}
	if size, _ := store.Size(ctx, "c"); size != 0 {
		t.Fatal("c")
	}
	// recording the same SET again changes nothing
	_ = store.Record(ctx, "a", receiver.AckError("1", receiver.InvalidRequest, ""))
	pending, _ = store.Pending(ctx, "a", 10)
	if len(pending) != 2 || pending[0].IsError() {
		t.Fatal("unchanged")
	}
	// removes what the transmitter received
	_ = store.Remove(ctx, "a", []string{"1", "x"})
	pending, _ = store.Pending(ctx, "a", 10)
	if len(pending) != 1 || pending[0].JTI != "2" {
		t.Fatal("removed")
	}
	_ = store.Remove(ctx, "unknown", []string{"1"})
}

func TestPollerStartsAgainAfterTheContextOfStartWasCancelled(t *testing.T) {
	transmitter := ssftest.New()
	p := poller(t, transmitter, &recorder{})
	first, cancel := context.WithCancel(ctx)
	p.Start(first)
	if !p.IsRunning() {
		t.Fatal("not running")
	}
	cancel()
	ssftest.Eventually(t, 5*time.Second, "the poller to end", func() bool { return !p.IsRunning() })
	p.Start(ctx)
	if !p.IsRunning() {
		t.Fatal("not started again")
	}
	p.Stop(ctx)
	if p.IsRunning() {
		t.Fatal("not stopped")
	}
}

func TestPollerStartsAgainWhileTheGoroutineOfTheCancelledStartIsStillEnding(t *testing.T) {
	transmitter := ssftest.New()
	client, hold := holdFirstRequestOf(transmitter.Client)
	r := &recorder{}
	p := receiver.NewPoller(client, receiver.FixedToken(ssftest.AccessToken), receiver.FixedPollEndpoint(pollURL(t, transmitter)), processor(t, transmitter, r), pollerOptions())
	first, cancel := context.WithCancel(ctx)
	p.Start(first)
	<-hold.held
	cancel()
	// the goroutine of the first Start is stuck in its poll request and has not ended yet
	p.Start(ctx)
	if !p.IsRunning() {
		t.Fatal("not started again")
	}
	close(hold.release)
	queue(transmitter)
	ssftest.Eventually(t, 5*time.Second, "the SET to be polled by the second Start", func() bool { return r.count.Load() == 1 })
	if !p.IsRunning() {
		t.Fatal("the end of the first goroutine stopped the second")
	}
	p.Stop(ctx)
	if p.IsRunning() {
		t.Fatal("not stopped")
	}
}

func TestPollerRefusesPollEndpointThePolicyForbids(t *testing.T) {
	transmitter := ssftest.New()
	insecure, _ := url.Parse("http://transmitter.example/realms/test/ssf/poll")
	p := receiver.NewPoller(transmitter.Client, receiver.FixedToken(ssftest.AccessToken), receiver.FixedPollEndpoint(insecure), processor(t, transmitter, &recorder{}), pollerOptions())
	if _, err := p.PollNow(ctx); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("%v", err)
	}
}

// The poll endpoint is a URL of the transmitter, which may put a token into it. What says that a
// poll failed, or that the endpoint is refused, ends up in logs and in the health of the
// application, and does not name the URL at all.
func TestFailedPollDoesNotNameThePollEndpoint(t *testing.T) {
	transmitter := ssftest.New()
	failure := func(endpoint string, options receiver.PollerOptions) string {
		t.Helper()
		at, err := url.Parse(endpoint)
		if err != nil {
			t.Fatal(err)
		}
		p := receiver.NewPoller(transmitter.Client, receiver.FixedToken(ssftest.AccessToken), receiver.FixedPollEndpoint(at), processor(t, transmitter, &recorder{}), options)
		_, err = p.PollNow(ctx)
		var failed *receiver.PollError
		if !errors.As(err, &failed) {
			t.Fatalf("%s: %v", endpoint, err)
		}
		for _, shown := range []string{err.Error(), p.LastPollError()} {
			if strings.Contains(shown, "s3cr3t") || strings.Contains(shown, "pw0rd") || strings.Contains(shown, "transmitter.example") {
				t.Fatalf("%s: %v, %s", endpoint, err, p.LastPollError())
			}
		}
		// the health says what the poller said, and not the name of a type
		if p.LastPollError() != err.Error() {
			t.Fatalf("%s: %v, %s", endpoint, err, p.LastPollError())
		}
		return err.Error()
	}
	// an endpoint that is refused
	if refused := failure("http://transmitter.example/poll?token=s3cr3t", pollerOptions()); refused != "the poll endpoint of the SSF stream must use https" {
		t.Fatal(refused)
	}
	if refused := failure("https://transmitter.example/poll?token=s3cr3t#part", pollerOptions()); !strings.Contains(refused, "must not have a fragment") {
		t.Fatal(refused)
	}
	// a request that is not answered: the error of the http.Client quotes the URL
	insecure := pollerOptions()
	insecure.Policy = receiver.URIPolicy{AllowInsecureHTTP: true}
	if failed := failure("http://transmitter.example/poll?token=s3cr3t", insecure); !strings.HasPrefix(failed, "Poll request failed: no response was received: ") {
		t.Fatal(failed)
	}
	// an endpoint with user information is refused, with any policy
	if refused := failure("https://user:pw0rd@transmitter.example/poll", insecure); !strings.Contains(refused, "must not have user information") {
		t.Fatal(refused)
	}
	// and one that is answered with an error
	transmitter.SetAvailable(false)
	if answered := failure(pollURL(t, transmitter).String()+"?token=s3cr3t", pollerOptions()); answered != "Poll request failed with status 503" {
		t.Fatal(answered)
	}
}

// The acknowledgement store is asked under a key, which is the poll endpoint where the poller
// has no name of its transmitter. A store of the application may name that key in what it
// returns: what is kept as the last error is its type.
func TestFailureOfAStoreIsKeptByItsTypeAndNotByItsMessage(t *testing.T) {
	transmitter := ssftest.New()
	options := pollerOptions()
	options.AckStore = namingAckStore{PollAckStore: receiver.NewInMemoryPollAckStore()}
	p := receiver.NewPoller(transmitter.Client, receiver.FixedToken(ssftest.AccessToken), receiver.FixedPollEndpoint(pollURL(t, transmitter)), processor(t, transmitter), options)
	_, err := p.PollNow(ctx)
	if err == nil || p.LastPollError() != "Could not read the pending acknowledgements: *errors.errorString" || strings.Contains(err.Error(), "s3cr3t") {
		t.Fatalf("%v, %s", err, p.LastPollError())
	}
}

type namingAckStore struct{ receiver.PollAckStore }

func (namingAckStore) Pending(_ context.Context, key string, _ int) ([]receiver.PendingAck, error) {
	return nil, errors.New("no acknowledgements for " + key + "?token=s3cr3t")
}

// A token provider of an application may say what it called. Its words are not the words of
// easyssf, also where it makes an error of easyssf with them, and are not what the log and the
// health show; the provider of easyssf says what went wrong at the token endpoint, without
// what may be a secret.
func TestFailureOfATokenProviderThatIsNotTheOneOfEasyssfIsNamedByItsType(t *testing.T) {
	transmitter := ssftest.New()
	p := receiver.NewPoller(transmitter.Client, receiver.BearerToken(tokenProviderOfAnApplication{}), receiver.FixedPollEndpoint(pollURL(t, transmitter)), processor(t, transmitter), pollerOptions())
	if _, err := p.PollNow(ctx); err == nil || err.Error() != "Poll request failed: *receiver.TransmitterUnavailableError" || p.LastPollError() != err.Error() ||
		!receiver.IsTransmitterUnavailable(err) {
		t.Fatalf("%v, %s", err, p.LastPollError())
	}
	transmitter.SetAvailable(false)
	p = receiver.NewPoller(transmitter.Client, tokenProvider(t, transmitter), receiver.FixedPollEndpoint(pollURL(t, transmitter)), processor(t, transmitter), pollerOptions())
	if _, err := p.PollNow(ctx); err == nil || !strings.HasPrefix(err.Error(), "Poll request failed: could not obtain an access token for the SSF transmitter from "+
		transmitter.TokenURL()+": the token endpoint answered with status 503") || p.LastPollError() != err.Error() {
		t.Fatalf("%v, %s", err, p.LastPollError())
	}
}

func TestRejectedAccessTokenIsNotSentAgainWhenThereIsNoOther(t *testing.T) {
	transmitter := ssftest.New()
	// a configured token the transmitter no longer accepts; the Authorizers pass an Invalidate
	// on, which a fixed token has no use for
	stale := receiver.Authorizers{receiver.BearerToken(receiver.FixedToken("stale"))}
	p := receiver.NewPoller(transmitter.Client, stale, receiver.FixedPollEndpoint(pollURL(t, transmitter)), processor(t, transmitter), pollerOptions())
	before := transmitter.Requests()
	if _, err := p.PollNow(ctx); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatal(err)
	}
	if sent := transmitter.Requests() - before; sent != 1 {
		t.Fatalf("the same token was sent %d times", sent)
	}
}

func TestResponseThatIsNotAPollResponseFailsThePoll(t *testing.T) {
	for _, body := range []string{`{"sets": []}`, `{"sets": "none"}`, `{}`, ``, `   `, `[]`, `"sets"`, `<html>`, `{"sets": null}`} {
		transmitter := ssftest.New()
		transmitter.PublishDocument(pollURL(t, transmitter).Path, body)
		p := poller(t, transmitter, &recorder{})
		_, err := p.PollNow(ctx)
		if err == nil || !strings.Contains(err.Error(), "RFC 8936") {
			t.Fatalf("%q: %v", body, err)
		}
		if p.LastPollError() == "" || !p.LastSuccessfulPollAt().IsZero() {
			t.Fatalf("%q looks like a successful poll", body)
		}
	}
	transmitter := ssftest.New()
	transmitter.PublishDocument(pollURL(t, transmitter).Path, `{"sets": {}}`)
	p := poller(t, transmitter, &recorder{})
	if pollNow(t, p) != 0 || p.LastPollError() != "" || p.LastSuccessfulPollAt().IsZero() {
		t.Fatal("an empty sets object is a poll without SETs")
	}
}

func TestEmptyResponseCountsAsNoSetsOnlyWhereTheReceiverWasToldSo(t *testing.T) {
	options := pollerOptions()
	options.AllowEmptyResponse = true
	for _, body := range []string{``, `{}`, `{"moreAvailable": false}`} {
		transmitter := ssftest.New()
		transmitter.PublishDocument(pollURL(t, transmitter).Path, body)
		p := pollerWith(t, transmitter, processor(t, transmitter), options)
		if pollNow(t, p) != 0 || p.LastPollError() != "" {
			t.Fatalf("%q", body)
		}
	}
	// a sets member that is no object fails the poll in any case
	for _, body := range []string{`{"sets": []}`, `{"sets": "none"}`, `[]`} {
		transmitter := ssftest.New()
		transmitter.PublishDocument(pollURL(t, transmitter).Path, body)
		if _, err := pollerWith(t, transmitter, processor(t, transmitter), options).PollNow(ctx); err == nil {
			t.Fatalf("%q", body)
		}
	}
}

func TestAcknowledgementsStayPendingWhenTheResponseIsNotAPollResponse(t *testing.T) {
	transmitter := ssftest.New()
	store := receiver.NewInMemoryPollAckStore()
	options := pollerOptions()
	options.AckStore = store
	options.Transmitter = transmitter.Issuer()
	p := pollerWith(t, transmitter, processor(t, transmitter), options)
	_ = store.Record(ctx, transmitter.Issuer(), receiver.Ack("owed"))
	transmitter.PublishDocument(pollURL(t, transmitter).Path, `{}`)
	if _, err := p.PollNow(ctx); err == nil {
		t.Fatal("no poll response")
	}
	if size, _ := store.Size(ctx, transmitter.Issuer()); size != 1 {
		t.Fatal("nothing tells that the transmitter took the acknowledgement")
	}
	transmitter.RemoveDocument(pollURL(t, transmitter).Path)
	pollNow(t, p)
	if size, _ := store.Size(ctx, transmitter.Issuer()); size != 0 {
		t.Fatal("sent again")
	}
}

func TestStopFlushesThePendingAcknowledgementsOfSeveralBatches(t *testing.T) {
	transmitter := ssftest.New()
	store := receiver.NewInMemoryPollAckStore()
	options := receiver.DefaultPollerOptions()
	options.AckStore = store
	options.Transmitter = transmitter.Issuer()
	options.MaxAckBatch = 2
	p := pollerWith(t, transmitter, processor(t, transmitter), options)
	for _, jti := range []string{"a", "b", "c", "d", "e"} {
		_ = store.Record(ctx, transmitter.Issuer(), receiver.Ack(jti))
	}
	p.Stop(ctx)
	if size, _ := store.Size(ctx, transmitter.Issuer()); size != 0 || transmitter.PollRequests() != 3 {
		t.Fatalf("%d left after %d requests", size, transmitter.PollRequests())
	}
}

// failingAckStore fails or ignores what it is told to.
type failingAckStore struct {
	*receiver.InMemoryPollAckStore
	failSize     atomic.Bool
	keepAll      bool
	failRecordOf string
}

func (s *failingAckStore) Size(ctx context.Context, issuer string) (int, error) {
	if s.failSize.Load() {
		return 0, errors.New("the database is shutting down")
	}
	return s.InMemoryPollAckStore.Size(ctx, issuer)
}

func (s *failingAckStore) Remove(ctx context.Context, issuer string, jtis []string) error {
	if s.keepAll {
		return nil
	}
	return s.InMemoryPollAckStore.Remove(ctx, issuer, jtis)
}

func (s *failingAckStore) Record(ctx context.Context, issuer string, ack receiver.PendingAck) error {
	if s.failRecordOf == ack.JTI {
		return errors.New("the store fails on this SET")
	}
	return s.InMemoryPollAckStore.Record(ctx, issuer, ack)
}

func TestStopDoesNotFailWhenTheAckStoreDoes(t *testing.T) {
	transmitter := ssftest.New()
	store := &failingAckStore{InMemoryPollAckStore: receiver.NewInMemoryPollAckStore()}
	options := pollerOptions()
	options.AckStore = store
	p := pollerWith(t, transmitter, processor(t, transmitter), options)
	p.Start(ctx)
	ssftest.Eventually(t, 2*time.Second, "the first poll", func() bool { return transmitter.PollRequests() >= 1 })
	store.failSize.Store(true)
	p.Stop(ctx)
	if p.IsRunning() {
		t.Fatal("stopped")
	}
}

func TestStopGivesUpFlushingWhenTheTransmitterDoesNotTakeTheAcknowledgements(t *testing.T) {
	transmitter := ssftest.New()
	store := &failingAckStore{InMemoryPollAckStore: receiver.NewInMemoryPollAckStore(), keepAll: true}
	options := receiver.DefaultPollerOptions()
	options.AckStore = store
	options.Transmitter = transmitter.Issuer()
	p := pollerWith(t, transmitter, processor(t, transmitter), options)
	_ = store.Record(ctx, transmitter.Issuer(), receiver.Ack("owed"))
	started := time.Now()
	p.Stop(ctx)
	if transmitter.PollRequests() != 1 || time.Since(started) > 2*time.Second {
		t.Fatalf("%d requests in %v", transmitter.PollRequests(), time.Since(started))
	}
}

func TestRequestsOfTheFlushOnStopAreGivenTheTimeTheStopHasLeft(t *testing.T) {
	transmitter := ssftest.New()
	store := receiver.NewInMemoryPollAckStore()
	options := receiver.DefaultPollerOptions()
	options.AckStore = store
	options.Transmitter = transmitter.Issuer()
	options.Timeout = time.Minute
	// a transmitter that does not answer
	silent := &http.Client{Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		<-r.Context().Done()
		return nil, r.Context().Err()
	})}
	p := receiver.NewPoller(silent, receiver.FixedToken(ssftest.AccessToken), receiver.FixedPollEndpoint(pollURL(t, transmitter)), processor(t, transmitter), options)
	_ = store.Record(ctx, transmitter.Issuer(), receiver.Ack("owed"))
	stopping, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	started := time.Now()
	p.Stop(stopping)
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("the shutdown was held up for %v", elapsed)
	}
	if size, _ := store.Size(ctx, transmitter.Issuer()); size != 1 {
		t.Fatal("still owed")
	}
}

func TestLongPollWaitsTheIntervalWhenNoSetCouldBeSettled(t *testing.T) {
	transmitter := ssftest.New()
	transmitter.SetLongPollHold(10 * time.Second)
	failing := receiver.HandlerFunc(func(context.Context, *receiver.Context) error { return errors.New("the handler is down") })
	options := receiver.DefaultPollerOptions()
	options.LongPollingHold = 10 * time.Second
	options.Interval = time.Minute
	p := pollerWith(t, transmitter, processor(t, transmitter, failing), options)
	// the transmitter returns the SET at once, with every request
	queue(transmitter)
	p.Start(ctx)
	defer p.Stop(ctx)
	ssftest.Eventually(t, 2*time.Second, "the first poll", func() bool { return transmitter.PollRequests() == 1 })
	ssftest.During(t, 300*time.Millisecond, "no tight loop", func() bool { return transmitter.PollRequests() == 1 })
}

func TestSetTheAckStoreFailsOnDoesNotKeepTheOthersFromBeingHandled(t *testing.T) {
	transmitter := ssftest.New()
	store := &failingAckStore{InMemoryPollAckStore: receiver.NewInMemoryPollAckStore()}
	options := pollerOptions()
	options.AckStore = store
	options.Transmitter = transmitter.Issuer()
	r := &recorder{}
	p := pollerWith(t, transmitter, processor(t, transmitter, r), options)
	first, second, third := queue(transmitter), queue(transmitter), queue(transmitter)
	store.failRecordOf = second
	if pollNow(t, p) < 3 || r.count.Load() != 3 {
		t.Fatalf("%d handled", r.count.Load())
	}
	if !strings.Contains(p.LastPollError(), second) || p.LastSuccessfulPollAt().IsZero() {
		t.Fatalf("the poll succeeded and tells about the SET: %q", p.LastPollError())
	}
	acknowledged := strings.Join(transmitter.AcknowledgedSets(), " ")
	if !strings.Contains(acknowledged, first) || !strings.Contains(acknowledged, third) || strings.Contains(acknowledged, second) {
		t.Fatalf("%v", acknowledged)
	}
	// once the store works again the SET is delivered again, skipped as a duplicate and acknowledged
	store.failRecordOf = ""
	pollNow(t, p)
	if p.LastPollError() != "" || len(transmitter.AcknowledgedSets()) != 3 || r.count.Load() != 3 {
		t.Fatalf("%q %v", p.LastPollError(), transmitter.AcknowledgedSets())
	}
}

// failingDedupStore fails to claim the SET with the given jti.
type failingDedupStore struct {
	receiver.JTIDedupStore
	jti string
}

func (s *failingDedupStore) Claim(ctx context.Context, set *ssf.EventToken) (receiver.JTIClaim, error) {
	if set.JTI() == s.jti {
		return receiver.JTIClaim{}, errors.New("the dedup store fails on this SET")
	}
	return s.JTIDedupStore.Claim(ctx, set)
}

func TestSetAStoreFailsOnDoesNotFailThePollAndShowsInItsLastError(t *testing.T) {
	transmitter := ssftest.New()
	store := &failingDedupStore{JTIDedupStore: receiver.NewInMemoryJTIDedupStore(10, 0, nil)}
	r := &recorder{}
	p := pollerWith(t, transmitter, receiver.NewProcessor(verifier(t, transmitter), store, receiver.ProcessorOptions{}).AddHandler(r), pollerOptions())
	first, second := queue(transmitter), queue(transmitter)
	store.jti = first
	if pollNow(t, p) != 2 || r.count.Load() != 1 {
		t.Fatalf("%d handled", r.count.Load())
	}
	if acknowledged := transmitter.AcknowledgedSets(); len(acknowledged) != 1 || acknowledged[0] != second {
		t.Fatalf("%v", acknowledged)
	}
	if !strings.Contains(p.LastPollError(), first) {
		t.Fatalf("%q", p.LastPollError())
	}
}

// columnAckStore is an acknowledgement store that, like the sqlstore with its column of 255
// characters, cannot keep a longer jti, nor one that is not Unicode, nor, like PostgreSQL, one
// with U+0000.
type columnAckStore struct{ receiver.PollAckStore }

func storeWithAColumnForTheJTI() receiver.PollAckStore {
	return &columnAckStore{PollAckStore: receiver.NewInMemoryPollAckStore()}
}

func (s *columnAckStore) Record(ctx context.Context, issuer string, ack receiver.PendingAck) error {
	switch {
	case ack.JTI == "":
		// Oracle Database takes an empty string for NULL
		return errors.New(`ORA-01400: cannot insert NULL into ("EASYSSF_POLL_ACK"."JTI")`)
	case utf8.RuneCountInString(ack.JTI) > 255:
		return errors.New("value too long for column JTI")
	case !utf8.ValidString(ack.JTI):
		return errors.New("invalid byte sequence for encoding UTF8")
	case strings.Contains(ack.JTI, "\x00"):
		return errors.New(`invalid byte sequence for encoding "UTF8": 0x00`)
	case strings.Contains(ack.Description, "\x00") || !utf8.ValidString(ack.Description):
		return errors.New(`invalid byte sequence for encoding "UTF8" in the description`)
	}
	return s.PollAckStore.Record(ctx, issuer, ack)
}

// handled records the jti of every SET it is given and calls after, if set, then.
type handled struct {
	mu    sync.Mutex
	jtis  []string
	after func()
}

func (h *handled) Handle(_ context.Context, event *receiver.Context) error {
	h.mu.Lock()
	h.jtis = append(h.jtis, event.EventToken().JTI())
	after := h.after
	h.mu.Unlock()
	if after != nil {
		after()
	}
	return nil
}

func (h *handled) afterHandling(after func()) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.after = after
}

func (h *handled) only(jti string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.jtis) == 1 && h.jtis[0] == jti
}

func queueWithJTI(transmitter *ssftest.TestTransmitter, jti string) string {
	claims := transmitter.SetClaims("CaepSessionRevoked", alice(transmitter))
	claims["jti"] = jti
	transmitter.QueueSet(transmitter.SignSET(claims))
	return jti
}

// queueWithJTIText queues a SET whose jti is the JSON text given, an escape no writer produces
// for instance, and returns the jti as the transmitter knows it.
func queueWithJTIText(t *testing.T, transmitter *ssftest.TestTransmitter, key, jtiText string) string {
	t.Helper()
	claims := transmitter.SetClaims("CaepSessionRevoked", alice(transmitter))
	claims["jti"] = "PLACEHOLDER"
	text, _ := json.Marshal(claims)
	set := transmitter.SignSETJSON(strings.ReplaceAll(string(text), "PLACEHOLDER", jtiText))
	if key == "" {
		key = ssftest.JTIOf(set)
	}
	transmitter.QueueSetWithJTI(key, set)
	return key
}

func reported(transmitter *ssftest.TestTransmitter) map[string]ssftest.ReportedError {
	reports := map[string]ssftest.ReportedError{}
	for _, report := range transmitter.ReportedErrors() {
		reports[report.JTI] = report
	}
	return reports
}

func reportedOnly(transmitter *ssftest.TestTransmitter, jtis ...string) bool {
	reports := reported(transmitter)
	if len(reports) != len(jtis) {
		return false
	}
	for _, jti := range jtis {
		if reports[jti].Code != "invalid_request" && reports[jti].Code != "invalid_issuer" {
			return false
		}
	}
	return true
}

func columnPoller(t *testing.T, transmitter *ssftest.TestTransmitter, h *handled, adjust func(*receiver.PollerOptions)) *receiver.Poller {
	t.Helper()
	options := pollerOptions()
	options.AckStore = storeWithAColumnForTheJTI()
	if adjust != nil {
		adjust(&options)
	}
	return pollerWith(t, transmitter, processor(t, transmitter, h), options)
}

func TestSetWithAJTITheAckStoreCannotKeepIsReportedAndNotDeliveredAgain(t *testing.T) {
	transmitter := ssftest.New()
	h := &handled{}
	p := columnPoller(t, transmitter, h, nil)
	oversized := queueWithJTI(transmitter, strings.Repeat("j", 256))
	// a SET listed under a key that is not its jti is reported under that key, which is as long
	// as the transmitter likes
	oversizedKey := strings.Repeat("k", 300)
	transmitter.QueueSetWithJTI(oversizedKey, transmitter.Set("CaepSessionRevoked", alice(transmitter)))
	fine := queue(transmitter)

	if pollNow(t, p) != 3 || !h.only(fine) {
		t.Fatalf("three fetched, one handled: %v", h.jtis)
	}
	if acked := transmitter.AcknowledgedSets(); len(acked) != 1 || acked[0] != fine {
		t.Fatalf("%v", acked)
	}
	if !reportedOnly(transmitter, oversized, oversizedKey) || reported(transmitter)[oversized].Code != "invalid_request" {
		t.Fatalf("%v", transmitter.ReportedErrors())
	}
	if p.LastPollError() != "" || p.PendingAckCount(ctx) != 0 {
		t.Fatalf("%q, %d pending", p.LastPollError(), p.PendingAckCount(ctx))
	}
	// nothing is delivered again
	if pollNow(t, p) != 0 {
		t.Fatal("delivered again")
	}
}

func TestSetWithAJTIThatIsNotUnicodeIsReportedUnderThatJTIAndNotDeliveredAgain(t *testing.T) {
	transmitter := ssftest.New()
	h := &handled{}
	p := columnPoller(t, transmitter, h, nil)
	// an escaped surrogate without its pair (RFC 8259, section 8.2): read as U+FFFD, or encoded
	// as UTF-8, it would go back as another jti, and the SET would come again
	lone := queueWithJTIText(t, transmitter, "", `\uD800`)
	if utf8.ValidString(lone) {
		t.Fatal("the transmitter knows the jti as it was written")
	}
	fine := queue(transmitter)

	if pollNow(t, p) != 2 || !h.only(fine) {
		t.Fatalf("two fetched, one handled: %v", h.jtis)
	}
	if acked := transmitter.AcknowledgedSets(); len(acked) != 1 || acked[0] != fine {
		t.Fatalf("%v", acked)
	}
	if !reportedOnly(transmitter, lone) || reported(transmitter)[lone].Code != "invalid_request" {
		t.Fatalf("%q", transmitter.ReportedErrors())
	}
	if p.LastPollError() != "" || transmitter.QueuedSetCount() != 0 || pollNow(t, p) != 0 {
		t.Fatalf("%q, %d queued", p.LastPollError(), transmitter.QueuedSetCount())
	}
}

func TestReportOfASetListedUnderAnotherJTIDoesNotCarryWhatAStoreCannotKeep(t *testing.T) {
	transmitter := ssftest.New()
	h := &handled{}
	p := columnPoller(t, transmitter, h, nil)
	// the key is fine, so the report goes to the store, and its description names the jti of
	// the SET, which holds U+0000 or is not Unicode
	queueWithJTIText(t, transmitter, "listed-1", `order-\u0000-1`)
	queueWithJTIText(t, transmitter, "listed-2", `order-\uD800-2`)
	fine := queue(transmitter)

	if pollNow(t, p) != 3 || !h.only(fine) {
		t.Fatalf("three fetched, one handled: %v", h.jtis)
	}
	if acked := transmitter.AcknowledgedSets(); len(acked) != 1 || acked[0] != fine {
		t.Fatalf("%v", acked)
	}
	reports := reported(transmitter)
	if !reportedOnly(transmitter, "listed-1", "listed-2") {
		t.Fatalf("%q", transmitter.ReportedErrors())
	}
	first := reports["listed-1"]
	if first.Code != "invalid_request" || !strings.Contains(first.Description, "order-\uFFFD-1") || !strings.Contains(first.Description, "listed-1") ||
		strings.Contains(first.Description, "\x00") {
		t.Fatalf("%q", first)
	}
	if !strings.Contains(reports["listed-2"].Description, "order-\uFFFD-2") {
		t.Fatalf("%q", reports["listed-2"])
	}
	if p.LastPollError() != "" || p.PendingAckCount(ctx) != 0 || pollNow(t, p) != 0 {
		t.Fatalf("%q, %d pending", p.LastPollError(), p.PendingAckCount(ctx))
	}
}

func TestSetWithAJTIThatHoldsNULIsReportedAndNotDeliveredAgain(t *testing.T) {
	transmitter := ssftest.New()
	h := &handled{}
	p := columnPoller(t, transmitter, h, nil)
	// Unicode, and written as \u0000 in JSON, but PostgreSQL keeps it in no text column: the SET
	// could not be remembered as processed
	nul := queueWithJTI(transmitter, "order-\x00-1")
	fine := queue(transmitter)

	if pollNow(t, p) != 2 || !h.only(fine) {
		t.Fatalf("two fetched, one handled: %v", h.jtis)
	}
	if acked := transmitter.AcknowledgedSets(); len(acked) != 1 || acked[0] != fine {
		t.Fatalf("%v", acked)
	}
	if !reportedOnly(transmitter, nul) || reported(transmitter)[nul].Code != "invalid_request" {
		t.Fatalf("%q", transmitter.ReportedErrors())
	}
	if p.LastPollError() != "" || p.PendingAckCount(ctx) != 0 || pollNow(t, p) != 0 {
		t.Fatalf("%q, %d pending", p.LastPollError(), p.PendingAckCount(ctx))
	}
}

func TestSetListedUnderAnEmptyKeyIsReportedAndNotDeliveredAgain(t *testing.T) {
	transmitter := ssftest.New()
	h := &handled{}
	p := columnPoller(t, transmitter, h, nil)
	// Oracle Database takes an empty string for NULL, which the column of the jti does not
	// allow: the store is not asked, the poller keeps the report itself
	transmitter.QueueSetWithJTI("", "not-a-set")

	if pollNow(t, p) != 1 || len(h.jtis) != 0 {
		t.Fatalf("one fetched, none handled: %v", h.jtis)
	}
	if !reportedOnly(transmitter, "") {
		t.Fatalf("%q", transmitter.ReportedErrors())
	}
	if p.LastPollError() != "" || p.PendingAckCount(ctx) != 0 || pollNow(t, p) != 0 {
		t.Fatalf("%q, %d pending", p.LastPollError(), p.PendingAckCount(ctx))
	}
}

// movingPoller is a poller without a transmitter name, so that it keeps what it owes by
// endpoint, whose endpoint the test moves between two transmitters.
func movingPoller(t *testing.T, transmitter, other *ssftest.TestTransmitter, h *handled, adjust func(*receiver.PollerOptions)) (*receiver.Poller, *knownEndpoint) {
	t.Helper()
	endpoint := &knownEndpoint{}
	endpoint.set(pollURL(t, transmitter))
	options := pollerOptions()
	options.AckStore = storeWithAColumnForTheJTI()
	if adjust != nil {
		adjust(&options)
	}
	p := receiver.NewPoller(ssftest.ClientFor(transmitter, other), receiver.FixedToken(ssftest.AccessToken), endpoint.get,
		processor(t, transmitter, h), options)
	return p, endpoint
}

func TestReportThePollerKeepsItselfIsNotSentToAnotherEndpoint(t *testing.T) {
	transmitter, other := ssftest.New(), ssftest.WithMetadata(ssftest.MetadataSSF, "other.example")
	h := &handled{}
	p, endpoint := movingPoller(t, transmitter, other, h, nil)
	oversized := queueWithJTI(transmitter, strings.Repeat("j", 256))
	fine := queue(transmitter)
	// the SETs are handled, the request that acknowledges them fails
	h.afterHandling(func() { transmitter.SetAvailable(false) })
	if _, err := p.PollNow(ctx); err == nil {
		t.Fatal("the acknowledging request fails")
	}
	if p.PendingAckCount(ctx) != 2 {
		t.Fatalf("%d pending", p.PendingAckCount(ctx))
	}
	h.afterHandling(nil)

	// the endpoint changes: what waits for the first transmitter is not for the second one,
	// neither what is in the store nor what the poller keeps itself
	endpoint.set(pollURL(t, other))
	if p.PendingAckCount(ctx) != 0 || pollNow(t, p) != 0 || other.PollRequests() != 1 {
		t.Fatalf("%d pending, %d requests", p.PendingAckCount(ctx), other.PollRequests())
	}
	if request := other.LastPollRequest(); request["ack"] != nil || request["setErrs"] != nil || len(other.ReportedErrors()) != 0 {
		t.Fatalf("%v", request)
	}

	// and it still waits for the first one
	transmitter.SetAvailable(true)
	endpoint.set(pollURL(t, transmitter))
	if p.PendingAckCount(ctx) != 2 || pollNow(t, p) != 0 {
		t.Fatalf("%d pending", p.PendingAckCount(ctx))
	}
	if acked := transmitter.AcknowledgedSets(); !reportedOnly(transmitter, oversized) || len(acked) != 1 || acked[0] != fine || p.PendingAckCount(ctx) != 0 {
		t.Fatalf("%v %v", transmitter.ReportedErrors(), acked)
	}
}

func TestReportsThePollerKeepsItselfAreBoundedForAllEndpointsTogetherAndTheOnePolledNowGoesFirst(t *testing.T) {
	transmitter, other := ssftest.New(), ssftest.WithMetadata(ssftest.MetadataSSF, "other.example")
	h := &handled{}
	p, endpoint := movingPoller(t, transmitter, other, h, func(o *receiver.PollerOptions) { o.MaxEvents = 200 })
	var oversized []string
	for i := 0; i < 100; i++ {
		oversized = append(oversized, queueWithJTI(transmitter, strings.Repeat("j", 256)+strconv.Itoa(i)))
	}
	queue(transmitter)
	h.afterHandling(func() { transmitter.SetAvailable(false) })
	if _, err := p.PollNow(ctx); err == nil {
		t.Fatal("the acknowledging request fails")
	}
	// 100 reports the poller keeps itself and an acknowledgement in the store
	if p.PendingAckCount(ctx) != 101 {
		t.Fatalf("%d pending", p.PendingAckCount(ctx))
	}
	h.afterHandling(nil)

	// a SET of the other endpoint whose report the store cannot keep either: it is not issued
	// by the transmitter the poller verifies for, and it takes the place of the oldest report
	// that waits for the first endpoint
	endpoint.set(pollURL(t, other))
	strange := queueWithJTI(other, strings.Repeat("s", 256))
	if pollNow(t, p) != 1 || !reportedOnly(other, strange) {
		t.Fatalf("%v", other.ReportedErrors())
	}

	// the first endpoint gets the 99 that are left, and delivers the SET whose report made room
	// again, which is reported then
	transmitter.SetAvailable(true)
	endpoint.set(pollURL(t, transmitter))
	if p.PendingAckCount(ctx) != 100 {
		t.Fatalf("%d pending", p.PendingAckCount(ctx))
	}
	if pollNow(t, p) != 1 || !reportedOnly(transmitter, oversized...) || pollNow(t, p) != 0 {
		t.Fatalf("%d reported", len(reported(transmitter)))
	}
}

func TestSetWithAJTITooLongToReportIsNotSettledAndDoesNotMakeALongPollSpin(t *testing.T) {
	transmitter := ssftest.New()
	transmitter.SetLongPollHold(10 * time.Millisecond)
	h := &handled{}
	p := columnPoller(t, transmitter, h, func(o *receiver.PollerOptions) {
		o.LongPollingHold = 5 * time.Second
		o.Interval = time.Hour
	})
	endless := queueWithJTI(transmitter, strings.Repeat("j", 8193))
	p.Start(ctx)
	defer p.Stop(ctx)
	ssftest.Eventually(t, 5*time.Second, "the first poll", func() bool { return transmitter.PollRequests() >= 1 })
	// not reported, so the transmitter returns it at once with every request: the poller waits
	// its interval instead of asking again right away
	ssftest.During(t, 500*time.Millisecond, "no tight loop", func() bool { return transmitter.PollRequests() == 1 })
	if _, isReported := reported(transmitter)[endless]; isReported || p.PendingAckCount(ctx) != 0 {
		t.Fatal("neither reported nor pending")
	}
}

func TestReportsThePollerKeepsItselfAreBoundedAndTheRestIsReportedLater(t *testing.T) {
	transmitter := ssftest.New()
	h := &handled{}
	p := columnPoller(t, transmitter, h, func(o *receiver.PollerOptions) { o.MaxEvents = 200 })
	var oversized []string
	for i := 0; i < 101; i++ {
		oversized = append(oversized, queueWithJTI(transmitter, strings.Repeat("j", 256)+strconv.Itoa(i)))
	}
	// one response with all of them: 100 reports are kept and sent, the SET beyond is neither
	// reported nor settled
	if pollNow(t, p) != 101 || !reportedOnly(transmitter, oversized[:100]...) || p.PendingAckCount(ctx) != 0 {
		t.Fatalf("%d reported, %d pending", len(reported(transmitter)), p.PendingAckCount(ctx))
	}
	// it comes back with the next poll and is reported then
	if pollNow(t, p) != 1 || !reportedOnly(transmitter, oversized...) || pollNow(t, p) != 0 {
		t.Fatalf("%d reported", len(reported(transmitter)))
	}
}

func TestReportsThePollerKeepsItselfCountForTheAckBatchAndGoFirst(t *testing.T) {
	transmitter := ssftest.New()
	h := &handled{}
	p := columnPoller(t, transmitter, h, func(o *receiver.PollerOptions) { o.MaxAckBatch = 2 })
	first := queueWithJTI(transmitter, strings.Repeat("a", 256))
	second := queueWithJTI(transmitter, strings.Repeat("b", 256))
	fine1, fine2 := queue(transmitter), queue(transmitter)

	if pollNow(t, p) != 4 {
		t.Fatal("four fetched")
	}
	// the one request that acknowledges right away carries a batch: the two reports a restart
	// would lose
	request := transmitter.LastPollRequest()
	if errs := ssf.ObjectMember(request, "setErrs"); len(errs) != 2 || errs[first] == nil || errs[second] == nil || request["ack"] != nil {
		t.Fatalf("%v", request)
	}
	if len(transmitter.AcknowledgedSets()) != 0 || p.PendingAckCount(ctx) != 2 {
		t.Fatalf("%d pending", p.PendingAckCount(ctx))
	}
	if pollNow(t, p) != 0 {
		t.Fatal("nothing more")
	}
	acked := transmitter.AcknowledgedSets()
	sort.Strings(acked)
	expected := []string{fine1, fine2}
	sort.Strings(expected)
	if len(acked) != 2 || acked[0] != expected[0] || acked[1] != expected[1] || p.PendingAckCount(ctx) != 0 {
		t.Fatalf("%v", acked)
	}
}

func TestStopSendsTheReportsThePollerKeepsItself(t *testing.T) {
	transmitter := ssftest.New()
	h := &handled{}
	p := columnPoller(t, transmitter, h, func(o *receiver.PollerOptions) {
		o.MaxAckBatch = 1
		o.InitialDelay = time.Hour
	})
	first := queueWithJTI(transmitter, strings.Repeat("a", 256))
	second := queueWithJTI(transmitter, strings.Repeat("b", 256))
	// a poll acknowledges right away with one request, which carries one batch
	if pollNow(t, p) != 2 || !reportedOnly(transmitter, first) || p.PendingAckCount(ctx) != 1 {
		t.Fatalf("%d reported, %d pending", len(reported(transmitter)), p.PendingAckCount(ctx))
	}
	p.Start(ctx)
	p.Stop(ctx)
	if !reportedOnly(transmitter, first, second) || p.PendingAckCount(ctx) != 0 {
		t.Fatalf("%d reported, %d pending", len(reported(transmitter)), p.PendingAckCount(ctx))
	}
}

type tokenProviderOfAnApplication struct{}

func (tokenProviderOfAnApplication) AccessToken(context.Context) (string, error) {
	return "", receiver.Unavailable(nil, "POST https://auth.example/token?key=provider-secret")
}
