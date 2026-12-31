package transmitter_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/transmitter"
)

const (
	issuer       = "https://tx.example"
	receiverName = "receiver"
	token        = "s3cret"
	bearer       = "Bearer " + token
)

var ctx = context.Background()

var (
	signerOnce   sync.Once
	sharedSigner *transmitter.KeySigner
)

// signer is one key for all tests: generating one takes long enough that the tests would crawl
// otherwise.
func signer(t *testing.T) *transmitter.KeySigner {
	t.Helper()
	signerOnce.Do(func() {
		generated, err := transmitter.GenerateKeySigner()
		if err != nil {
			t.Fatal(err)
		}
		sharedSigner = generated
	})
	return sharedSigner
}

// testClock is a clock the tests move by hand.
type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func newTestClock() *testClock {
	return &testClock{now: time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)}
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// recordingPusher is a pusher that notes what it is asked to push and answers as it is told.
type recordingPusher struct {
	mu       sync.Mutex
	pushed   []transmitter.PushRequest
	answers  []transmitter.PushResult
	fallback transmitter.PushResult
}

func (p *recordingPusher) Push(_ context.Context, request transmitter.PushRequest) transmitter.PushResult {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.pushed = append(p.pushed, request)
	if len(p.answers) > 0 {
		answer := p.answers[0]
		p.answers = p.answers[1:]
		return answer
	}
	if p.fallback.Outcome != 0 {
		return p.fallback
	}
	return transmitter.PushResult{Outcome: transmitter.PushAccepted, Status: 202}
}

func (p *recordingPusher) requests() []transmitter.PushRequest {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]transmitter.PushRequest(nil), p.pushed...)
}

func (p *recordingPusher) answer(results ...transmitter.PushResult) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.answers = append(p.answers, results...)
}

// fixture is a transmitter with its endpoints, a receiver that is known by a token, a clock
// that is moved by hand and a pusher that records.
type fixture struct {
	t           *testing.T
	transmitter *transmitter.Transmitter
	endpoints   *transmitter.Endpoints
	clock       *testClock
	pusher      *recordingPusher
}

func newFixture(t *testing.T, customize ...func(settings *transmitter.Settings, options *transmitter.Options)) *fixture {
	t.Helper()
	f := &fixture{t: t, clock: newTestClock(), pusher: &recordingPusher{}}
	settings := transmitter.NewSettings(issuer)
	// nothing is pushed behind the back of a test: it pushes when it says so, see push
	options := transmitter.Options{Pusher: f.pusher, Clock: f.clock.Now, Execute: func(func()) {}}
	for _, change := range customize {
		change(&settings, &options)
	}
	built, err := transmitter.New(settings, signer(t), options)
	if err != nil {
		t.Fatal(err)
	}
	f.transmitter = built
	t.Cleanup(func() { built.Stop(ctx) })
	authenticator, err := transmitter.NewFixedTokenAuthenticator(receiverName, token, transmitter.AccessManage)
	if err != nil {
		t.Fatal(err)
	}
	if f.endpoints, err = transmitter.NewEndpointsOf(built, authenticator); err != nil {
		t.Fatal(err)
	}
	return f
}

// response is what the endpoints answered.
type response struct {
	status int
	header http.Header
	body   string
}

// json is the body as a JSON object.
func (r response) json(t *testing.T) ssf.Claims {
	t.Helper()
	claims, err := ssf.ParseClaims([]byte(r.body))
	if err != nil {
		t.Fatalf("no JSON object: %q", r.body)
	}
	return claims
}

func (r response) err(t *testing.T) string {
	t.Helper()
	code, _ := r.json(t)["err"].(string)
	return code
}

// call sends a request to the endpoints as a receiver would: over the http.Handler.
func (f *fixture) call(method, target, authorization string, body any) response {
	f.t.Helper()
	return callHandler(f.t, f.endpoints, method, issuer+target, authorization, body)
}

func callHandler(t *testing.T, handler http.Handler, method, target, authorization string, body any) response {
	t.Helper()
	var payload string
	switch value := body.(type) {
	case nil:
	case string:
		payload = value
	default:
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		payload = string(encoded)
	}
	request := httptest.NewRequest(method, target, strings.NewReader(payload))
	if authorization != "" {
		request.Header.Set("Authorization", authorization)
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	return response{status: recorder.Code, header: recorder.Header(), body: recorder.Body.String()}
}

// createStream creates a stream of the receiver and returns its identifier.
func (f *fixture) createStream(body ssf.Claims) string {
	f.t.Helper()
	if body == nil {
		body = ssf.Claims{}
	}
	created := f.call("POST", "/streams", bearer, body)
	if created.status != 201 {
		f.t.Fatalf("stream not created: %d %s", created.status, created.body)
	}
	streamID, _ := created.json(f.t)["stream_id"].(string)
	return streamID
}

func pushDelivery(endpoint, authorizationHeader string) ssf.Claims {
	delivery := map[string]any{"method": ssf.PushURI, "endpoint_url": endpoint}
	if authorizationHeader != "" {
		delivery["authorization_header"] = authorizationHeader
	}
	return ssf.Claims{"delivery": delivery}
}

// poll polls a stream and returns the SETs by jti and whether more are available.
func (f *fixture) poll(streamID string, request ssf.Claims) (map[string]string, bool) {
	f.t.Helper()
	if request == nil {
		request = ssf.Claims{}
	}
	polled := f.call("POST", "/poll/"+streamID, bearer, request)
	if polled.status != 200 {
		f.t.Fatalf("poll: %d %s", polled.status, polled.body)
	}
	answer := polled.json(f.t)
	sets := map[string]string{}
	for jti, set := range answer["sets"].(map[string]any) {
		sets[jti] = set.(string)
	}
	more, _ := answer["moreAvailable"].(bool)
	return sets, more
}

// publish publishes an event about a user and returns the jtis of its SETs.
func (f *fixture) publish(eventType, user string) []string {
	f.t.Helper()
	jtis, err := f.transmitter.Publish(ctx, ssf.NewGenericEvent(eventType, nil), ssf.IssSub(issuer, user))
	if err != nil {
		f.t.Fatal(err)
	}
	return jtis
}

// push runs a tick of the drainer that pushes and says what it did.
func (f *fixture) push() transmitter.OutboxTickSummary {
	f.t.Helper()
	return f.transmitter.OutboxDelivery().PushDrainer().Tick(ctx)
}

// claimsOf are the claims of a SET, without verifying it.
func claimsOf(t *testing.T, set string) ssf.Claims {
	t.Helper()
	parts := strings.Split(set, ".")
	if len(parts) != 3 {
		t.Fatalf("no JWS: %q", set)
	}
	payload, err := decodeSegment(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	claims, err := ssf.ParseClaims(payload)
	if err != nil {
		t.Fatal(err)
	}
	return claims
}

func mustURL(t *testing.T, text string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

func decodeSegment(segment string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(segment)
}

// routes is an http.RoundTripper that hands the requests for a host to its handler, in
// process: no network. Every other host is refused.
type routes map[string]http.Handler

func (r routes) RoundTrip(request *http.Request) (*http.Response, error) {
	handler, ok := r[request.URL.Host]
	if !ok {
		return nil, &url.Error{Op: request.Method, URL: request.URL.Host, Err: http.ErrServerClosed}
	}
	recorder := httptest.NewRecorder()
	served := request.Clone(request.Context())
	served.RequestURI = request.URL.RequestURI()
	served.Host = request.URL.Host
	handler.ServeHTTP(recorder, served)
	return recorder.Result(), nil
}

// thumbprintOf is the base64url of the SHA-256 of what a token is bound to.
func thumbprintOf(data []byte) string {
	digest := sha256.Sum256(data)
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// roundTripperFunc is a transport that is a function, one of an application for instance.
type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(request *http.Request) (*http.Response, error) { return f(request) }
