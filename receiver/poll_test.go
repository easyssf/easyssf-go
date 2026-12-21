package receiver_test

// SsfPollerTests and SsfPollerRateLimitTests of the Java library.

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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

func TestDoesNotFetchTheBacklogAgainAndAgainWhileNoSetCanBeHandled(t *testing.T) {
	transmitter := ssftest.New()
	var attempts atomic.Int32
	failing := receiver.HandlerFunc(func(context.Context, *receiver.Context) error {
		attempts.Add(1)
		return errors.New("the handler is down")
	})
	options := pollerOptions()
	options.MaxEvents = 1
	p := pollerWith(t, transmitter, processor(t, transmitter, failing), options)
	queue(transmitter)
	queue(transmitter)
	// the transmitter says there is more, and returns the SET that was not acknowledged again
	if pollNow(t, p) != 1 || attempts.Load() != 1 || transmitter.PollRequests() != 1 {
		t.Fatalf("one request and one attempt per poll: %d requests, %d attempts", transmitter.PollRequests(), attempts.Load())
	}
	if pollNow(t, p) != 1 || attempts.Load() != 2 || transmitter.PollRequests() != 2 || transmitter.QueuedSetCount() != 2 {
		t.Fatalf("tried again with the next poll: %d requests, %d attempts", transmitter.PollRequests(), attempts.Load())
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
