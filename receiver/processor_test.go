package receiver_test

// SsfSetProcessorTests and SsfTokenRevocationEventHandlerTests of the Java library, the first
// few; the rest (claim renewal under a long handler, eviction, the configured receiver) follow
// the same pattern.

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/easyssf/easyssf-go/receiver"
	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/ssf/caep"
	"github.com/easyssf/easyssf-go/ssf/eventtypes"
	"github.com/easyssf/easyssf-go/ssf/risc"
	"github.com/easyssf/easyssf-go/ssf/scim"
	"github.com/easyssf/easyssf-go/ssftest"
)

const idp = "https://idp.example"

func TestHandsVerifiedSETToAllHandlers(t *testing.T) {
	transmitter := ssftest.New()
	first, second := &recorder{}, &recorder{}
	p := processor(t, transmitter, first, second)
	outcome, err := p.Process(ctx, transmitter.Set("CaepSessionRevoked", alice(transmitter)), ssf.Push)
	if err != nil || outcome != receiver.Handled || first.count.Load() != 1 || second.count.Load() != 1 {
		t.Fatalf("%v %v", outcome, err)
	}
}

func TestSkipsSETThatWasProcessedBefore(t *testing.T) {
	transmitter := ssftest.New()
	r := &recorder{}
	p := processor(t, transmitter, r)
	set := transmitter.Set("CaepSessionRevoked", alice(transmitter))
	_, _ = p.Process(ctx, set, ssf.Push)
	outcome, err := p.Process(ctx, set, ssf.Poll)
	if err != nil || outcome != receiver.Duplicate || r.count.Load() != 1 {
		t.Fatalf("%v %v", outcome, err)
	}
}

// A handler that outlives the lease loses the SET to the instance that takes it over. The
// first instance still reports what its handlers did, as they ran and succeeded (the delivery
// is acknowledged, as the Java library does), but the outcome recorded in the store is the one
// of the instance that took the SET over: the first instance's claim no longer fences.
func TestSETTakenOverWhileItsHandlersRanIsRecordedByTheInstanceThatTookItOver(t *testing.T) {
	transmitter := ssftest.New()
	clock := newTestClock()
	store := receiver.NewInMemoryJTIDedupStore(10, 60*time.Second, clock.Now)
	slow := &recorder{}
	release, running := make(chan struct{}), make(chan struct{})
	slowHandler := receiver.HandlerFunc(func(ctx context.Context, event *receiver.Context) error {
		close(running)
		<-release
		return slow.Handle(ctx, event)
	})
	options := receiver.ProcessorOptions{ClaimRenewal: 10 * time.Millisecond}
	first := receiver.NewProcessor(verifier(t, transmitter), store, options).AddHandler(slowHandler)
	other := &recorder{}
	second := receiver.NewProcessor(verifier(t, transmitter), store, options).AddHandler(other)
	set := transmitter.Set("CaepSessionRevoked", alice(transmitter))

	type result struct {
		outcome receiver.ProcessingOutcome
		err     error
	}
	results := make(chan result, 1)
	go func() {
		outcome, err := first.Process(ctx, set, ssf.Push)
		results <- result{outcome, err}
	}()
	<-running
	// the first instance's handler outlives the lease: the second instance takes the SET over
	clock.Advance(61 * time.Second)
	if outcome, err := second.Process(ctx, set, ssf.Push); err != nil || outcome != receiver.Handled || other.count.Load() != 1 {
		t.Fatalf("taken over: %v %v", outcome, err)
	}
	close(release)
	got := <-results
	if got.err != nil || got.outcome != receiver.Handled || slow.count.Load() != 1 {
		t.Fatalf("the first instance's handler succeeded: %v %v", got.outcome, got.err)
	}
	if outcome, err := second.Process(ctx, set, ssf.Push); err != nil || outcome != receiver.Duplicate {
		t.Fatalf("recorded as processed: %v %v", outcome, err)
	}
	if other.count.Load() != 1 || slow.count.Load() != 1 {
		t.Fatal("handled once by each instance")
	}
}

func TestProcessesDuplicatesWithoutDedupStore(t *testing.T) {
	transmitter := ssftest.New()
	r := &recorder{}
	p := receiver.NewProcessor(verifier(t, transmitter), nil, receiver.ProcessorOptions{}).AddHandler(r)
	set := transmitter.Set("CaepSessionRevoked", alice(transmitter))
	_, _ = p.Process(ctx, set, ssf.Push)
	_, _ = p.Process(ctx, set, ssf.Push)
	if r.count.Load() != 2 {
		t.Fatal("both handled")
	}
}

func TestFailingHandlerDoesNotKeepOthersFromHandlingAndAllowsRedelivery(t *testing.T) {
	transmitter := ssftest.New()
	after := &recorder{}
	boom := receiver.HandlerFunc(func(context.Context, *receiver.Context) error { return errors.New("boom") })
	p := processor(t, transmitter, boom, after)
	set := transmitter.Set("CaepSessionRevoked", alice(transmitter))
	_, err := p.Process(ctx, set, ssf.Push)
	var handling *receiver.HandlingError
	if !errors.As(err, &handling) || handling.Failed != 1 || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("%v", err)
	}
	if after.count.Load() != 1 {
		t.Fatal("the handler after the failing one ran")
	}
	// the redelivery runs the handlers again
	if _, err := p.Process(ctx, set, ssf.Push); err == nil || after.count.Load() != 2 {
		t.Fatal("redelivered")
	}
}

func TestPanickingHandlerCountsAsFailed(t *testing.T) {
	transmitter := ssftest.New()
	panicking := receiver.HandlerFunc(func(context.Context, *receiver.Context) error { panic("kaboom") })
	_, err := processor(t, transmitter, panicking).Process(ctx, transmitter.Set("CaepSessionRevoked", alice(transmitter)), ssf.Push)
	var handling *receiver.HandlingError
	if !errors.As(err, &handling) || !strings.Contains(err.Error(), "kaboom") {
		t.Fatalf("%v", err)
	}
}

// inProgressStore says every SET is in progress elsewhere.
type inProgressStore struct{ receiver.JTIDedupStore }

func (inProgressStore) Claim(context.Context, *ssf.EventToken) (receiver.JTIClaim, error) {
	return receiver.JTIClaim{State: receiver.InProgress}, nil
}

func TestSETBeingHandledElsewhereIsLeftForARedelivery(t *testing.T) {
	transmitter := ssftest.New()
	r := &recorder{}
	p := receiver.NewProcessor(verifier(t, transmitter), inProgressStore{}, receiver.ProcessorOptions{}).AddHandler(r)
	_, err := p.Process(ctx, transmitter.Set("CaepSessionRevoked", alice(transmitter)), ssf.Push)
	if !errors.Is(err, receiver.ErrInProgress) || r.count.Load() != 0 {
		t.Fatalf("%v", err)
	}
}

func TestRejectsSETWithCriticalSubjectMemberTheReceiverDoesNotUnderstand(t *testing.T) {
	transmitter := ssftest.New()
	r := &recorder{}
	p := receiver.NewProcessor(verifier(t, transmitter), receiver.NewInMemoryJTIDedupStore(10, 0, nil), receiver.ProcessorOptions{
		UnderstoodSubjectMembers: []string{"user", "session"},
		CriticalSubjectMembers:   func(string) []string { return []string{"tenant", "device"} },
	}).AddHandler(r)
	withTenant := ssf.ComplexMembers(map[string]ssf.Claims{"user": alice(transmitter), "tenant": ssf.Opaque("t-1")})
	_, err := p.Process(ctx, transmitter.Set("CaepSessionRevoked", withTenant), ssf.Push)
	if code(t, err) != receiver.InvalidRequest || !strings.Contains(err.Error(), "tenant") || r.count.Load() != 0 {
		t.Fatalf("%v", err)
	}
	// a critical member that is absent, or one that is understood, is fine
	withSession := transmitter.Set("CaepSessionRevoked", ssf.Complex(alice(transmitter), ssf.Opaque("s1")))
	if _, err := p.Process(ctx, withSession, ssf.Push); err != nil || r.count.Load() != 1 {
		t.Fatal(err)
	}
}

func revoke(t *testing.T, transmitter *ssftest.TestTransmitter, store receiver.TokenRevocationStore, eventType string, subject ssf.Claims) {
	t.Helper()
	p := processor(t, transmitter, receiver.NewTokenRevocationHandler(store, nil, nil, nil))
	if _, err := p.Process(ctx, transmitter.Set(eventType, subject), ssf.Push); err != nil {
		t.Fatal(err)
	}
}

func revoked(t *testing.T, store receiver.TokenRevocationStore, claims receiver.TokenClaims) bool {
	t.Helper()
	r, err := receiver.IsRevoked(ctx, store, claims)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestSessionEventRevokesTokensOfThatSessionOnly(t *testing.T) {
	transmitter := ssftest.New()
	store := receiver.NewInMemoryTokenRevocationStore(0, nil)
	revoke(t, transmitter, store, "CaepSessionRevoked", ssf.Complex(ssf.IssSub(idp, "alice"), ssf.Opaque("s1")))
	if !revoked(t, store, receiver.TokenClaims{Issuer: idp, Subject: "alice", SessionID: "s1"}) {
		t.Fatal("s1 revoked")
	}
	if revoked(t, store, receiver.TokenClaims{Issuer: idp, Subject: "alice", SessionID: "s2"}) || revoked(t, store, receiver.TokenClaims{Issuer: idp, Subject: "alice"}) {
		t.Fatal("other sessions and the user are not")
	}
}

func TestUserEventRevokesTokensIssuedUpToTheEvent(t *testing.T) {
	transmitter := ssftest.New()
	store := receiver.NewInMemoryTokenRevocationStore(0, nil)
	revoke(t, transmitter, store, "CaepSessionRevoked", ssf.IssSub(idp, "alice"))
	if !revoked(t, store, receiver.TokenClaims{Issuer: idp, Subject: "alice", IssuedAt: time.Now().Add(-time.Minute)}) {
		t.Fatal("issued before the event")
	}
	if revoked(t, store, receiver.TokenClaims{Issuer: idp, Subject: "alice", IssuedAt: time.Now().Add(time.Minute)}) {
		t.Fatal("issued after the event")
	}
	if revoked(t, store, receiver.TokenClaims{Issuer: "https://other.example", Subject: "alice"}) {
		t.Fatal("scoped to the issuer")
	}
}

func TestRevocationMiddlewareRejectsRevokedTokens(t *testing.T) {
	store := receiver.NewInMemoryTokenRevocationStore(0, nil)
	_ = store.RevokeSession(ctx, idp, "s1")
	extract := func(r *http.Request) (receiver.TokenClaims, bool) {
		return receiver.TokenClaims{Issuer: idp, Subject: "alice", SessionID: r.Header.Get("X-Session")}, true
	}
	handler := receiver.RevocationMiddleware(store, extract)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	for session, status := range map[string]int{"s1": 401, "s2": 200} {
		request := httptest.NewRequest(http.MethodGet, "/api/orders", nil)
		request.Header.Set("X-Session", session)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != status {
			t.Errorf("%s: %d", session, response.Code)
		}
	}
}

func TestReceiverAssemblesFromConfiguration(t *testing.T) {
	transmitter := ssftest.New()
	config := receiver.DefaultConfig()
	config.TransmitterIssuer = transmitter.Issuer()
	config.ExpectedAudience = ssftest.Audience
	config.Push.ExpectedAuthHeader = secret
	config.SubjectIssuers = []string{idp}
	r := &recorder{}
	rcv, err := receiver.New(config, receiver.WithHTTPClient(transmitter.Client), receiver.WithHandler(receiver.ForEvent("CaepSessionRevoked", r)))
	if err != nil {
		t.Fatal(err)
	}
	rcv.Start(ctx)
	defer rcv.Stop(ctx)
	set := []byte(transmitter.Set("CaepSessionRevoked", ssf.Complex(ssf.IssSub(idp, "alice"), ssf.Opaque("s1"))))
	if response := rcv.PushHandler().Handle(ctx, secret, set); response.Status != 202 || r.count.Load() != 1 {
		t.Fatalf("%+v", response)
	}
	if !revoked(t, rcv.TokenRevocationStore(), receiver.TokenClaims{Issuer: idp, Subject: "alice", SessionID: "s1"}) {
		t.Fatal("the built-in revocation handler ran")
	}
	if rcv.PushEndpointPath() != "/ssf/push" || rcv.Health(ctx).Status != receiver.HealthHealthy {
		t.Fatal("defaults")
	}
}

func TestConfigValidationReportsEveryFailure(t *testing.T) {
	config := receiver.DefaultConfig()
	err := config.Validate()
	var configError *receiver.ConfigError
	if !errors.As(err, &configError) || !strings.Contains(err.Error(), "transmitter-issuer") {
		t.Fatalf("%v", err)
	}
	config.TransmitterIssuer = "http://idp.example/realm"
	config.DeliveryMethod = "carrier-pigeon"
	config.SetValidation.AcceptedAlgorithms = []string{"HS256"}
	err = config.Validate()
	for _, expected := range []string{"must use https", "delivery-method", "HS256", "expected-audience"} {
		if !strings.Contains(err.Error(), expected) {
			t.Errorf("missing %q in %v", expected, err)
		}
	}
	if _, err := receiver.New(config); err == nil {
		t.Fatal("New validates")
	}
	config.Enabled = false
	if _, err := receiver.New(config); !errors.Is(err, receiver.ErrDisabled) {
		t.Fatal("disabled")
	}
}

// SsfEventContextTests

func TestTransmitterIsResponsibleForItsOwnIssuerAndThoseItWasGiven(t *testing.T) {
	token := ssf.EventTokenFromClaims(ssf.Claims{"jti": "1", "iss": "https://t.example", "iat": float64(1), "events": ssf.Claims{"e": ssf.Claims{}}})
	own := receiver.NewContext(token, ssf.Push)
	if issuers := own.SubjectIssuers(); len(issuers) != 1 || issuers[0] != "https://t.example" {
		t.Fatalf("%v", issuers)
	}
	given := receiver.NewContextWithSubjectIssuers(token, ssf.Push, []string{idp, " ", "", "https://t.example", idp})
	if issuers := given.SubjectIssuers(); len(issuers) != 2 || issuers[0] != "https://t.example" || issuers[1] != idp {
		t.Fatalf("%v", issuers)
	}
	if !given.IsSubjectIssuer(idp) || own.IsSubjectIssuer(idp) || own.IsSubjectIssuer("") {
		t.Fatal("the issuers of the transmitter only")
	}
}

func contextOf(events ssf.Claims) *receiver.Context {
	return receiver.NewContext(ssf.EventTokenFromClaims(ssf.Claims{"jti": "jti-1", "iss": idp, "iat": float64(1), "events": events}), ssf.Push)
}

func TestEventsAreOfTheTypeOfTheirFamily(t *testing.T) {
	vendorType := "https://schemas.example.org/event-type/widget-replaced"
	set := contextOf(ssf.Claims{
		eventtypes.CaepSessionRevoked:    ssf.Claims{"initiating_entity": "admin"},
		eventtypes.RiscAccountDisabled:   ssf.Claims{"reason": "hijacking"},
		eventtypes.SSFStreamVerification: ssf.Claims{"state": "abc"},
		vendorType:                       ssf.Claims{"widget": "w-1"},
	})
	// in the order of their event type URIs
	types := map[string]ssf.Event{}
	previous := ""
	for _, event := range set.Events() {
		if event.EventType() < previous {
			t.Fatalf("%s after %s", event.EventType(), previous)
		}
		previous = event.EventType()
		types[event.EventType()] = event
	}
	if len(types) != 4 {
		t.Fatalf("%v", types)
	}
	if _, ok := types[eventtypes.CaepSessionRevoked].(*caep.Event); !ok {
		t.Fatal("a CAEP event")
	}
	if _, ok := types[eventtypes.RiscAccountDisabled].(*risc.Event); !ok {
		t.Fatal("a RISC event")
	}
	if _, ok := types[eventtypes.SSFStreamVerification].(*ssf.StreamEvent); !ok {
		t.Fatal("a stream event")
	}
	// an event type without a model is still an event
	if generic, ok := types[vendorType].(*ssf.GenericEvent); !ok || generic.Payload()["widget"] != "w-1" {
		t.Fatal("a generic event")
	}
	if events := receiver.EventsOf[*caep.Event](set); len(events) != 1 || events[0].Initiator() != ssf.InitiatingEntityAdmin {
		t.Fatalf("%v", events)
	}
	if events := receiver.EventsOf[*ssf.StreamEvent](set); len(events) != 1 || events[0].State() != "abc" {
		t.Fatalf("%v", events)
	}
	if len(receiver.EventsOf[*ssf.GenericEvent](set)) != 1 || len(receiver.EventsOf[ssf.Event](set)) != 4 {
		t.Fatal("generic, and all")
	}
	if len(receiver.EventsOf[*caep.Event](contextOf(ssf.Claims{vendorType: ssf.Claims{}}))) != 0 {
		t.Fatal("no CAEP event")
	}
	// an event whose payload is no object is still an event
	if events := contextOf(ssf.Claims{vendorType: "text"}).Events(); len(events) != 1 || events[0].EventType() != vendorType {
		t.Fatalf("%v", events)
	}
}

func TestTypedHandlerIsCalledForEveryEventOfItsTypeAndForNoOther(t *testing.T) {
	var handled []string
	caepEvents := receiver.ForEvents(func(_ context.Context, event *caep.Event, set *receiver.Context) error {
		handled = append(handled, event.Alias()+" of "+set.IdempotencyKey())
		return nil
	})
	set := contextOf(ssf.Claims{eventtypes.CaepSessionRevoked: ssf.Claims{}, eventtypes.CaepCredentialChange: ssf.Claims{}, eventtypes.RiscAccountDisabled: ssf.Claims{}})
	if err := caepEvents.Handle(ctx, set); err != nil {
		t.Fatal(err)
	}
	sort.Strings(handled)
	if len(handled) != 2 || handled[0] != "CaepCredentialChange of "+idp+"::jti-1" || handled[1] != "CaepSessionRevoked of "+idp+"::jti-1" {
		t.Fatalf("%v", handled)
	}
	handled = nil
	if err := caepEvents.Handle(ctx, contextOf(ssf.Claims{eventtypes.RiscAccountDisabled: ssf.Claims{}})); err != nil || len(handled) != 0 {
		t.Fatalf("%v %v", handled, err)
	}
	// an error ends the SET: it is delivered again with all its events
	failing := receiver.ForEvents(func(context.Context, *caep.Event, *receiver.Context) error { return errors.New("down") })
	if err := failing.Handle(ctx, set); err == nil {
		t.Fatal("failed")
	}
}

// ownEvent is an event of the application: the receiver makes the events and makes none of
// this type.
type ownEvent struct{ *ssf.GenericEvent }

// A handler for a type of the application is never called: said when the receiver is put
// together, and by CheckHandler.
func TestHandlerForATypeTheReceiverMakesNoEventsOfIsRefused(t *testing.T) {
	own := receiver.ForEvents(func(context.Context, ownEvent, *receiver.Context) error { return nil })
	err := receiver.CheckHandler(own)
	if err == nil || !strings.Contains(err.Error(), "ownEvent") || !strings.Contains(err.Error(), "*ssf.GenericEvent") {
		t.Fatalf("%v", err)
	}
	transmitter := ssftest.New()
	if _, err := receiver.New(pushConfig(transmitter), receiver.WithHTTPClient(transmitter.Client), receiver.WithHandler(own)); err == nil ||
		!strings.Contains(err.Error(), "ownEvent") {
		t.Fatalf("a receiver with a handler that is never called: %v", err)
	}
	var none func(context.Context, *caep.Event, *receiver.Context) error
	if receiver.CheckHandler(receiver.ForEvents(none)) == nil {
		t.Fatal("no handler")
	}
	// every type the receiver makes, what all of them are, and an interface some of them have
	handle := func(context.Context, ssf.Event, *receiver.Context) error { return nil }
	for name, handler := range map[string]receiver.Handler{
		"caep": receiver.ForEvents(func(ctx context.Context, event *caep.Event, set *receiver.Context) error {
			return handle(ctx, event, set)
		}),
		"risc": receiver.ForEvents(func(ctx context.Context, event *risc.Event, set *receiver.Context) error {
			return handle(ctx, event, set)
		}),
		"scim": receiver.ForEvents(func(ctx context.Context, event *scim.Event, set *receiver.Context) error {
			return handle(ctx, event, set)
		}),
		"stream": receiver.ForEvents(func(ctx context.Context, event *ssf.StreamEvent, set *receiver.Context) error {
			return handle(ctx, event, set)
		}),
		"generic": receiver.ForEvents(func(ctx context.Context, event *ssf.GenericEvent, set *receiver.Context) error {
			return handle(ctx, event, set)
		}),
		"all":   receiver.ForEvents(handle),
		"other": receiver.HandlerFunc(func(context.Context, *receiver.Context) error { return nil }),
	} {
		if err := receiver.CheckHandler(handler); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if _, err := receiver.New(pushConfig(transmitter), receiver.WithHTTPClient(transmitter.Client), receiver.WithHandler(receiver.ForEvents(handle))); err != nil {
		t.Fatal(err)
	}
}

func TestEventActionIsAppliedToTheEventsOfTheTypesItIsMappedTo(t *testing.T) {
	var applied []string
	note := receiver.EventActionFunc("note", func(_ context.Context, event ssf.Event, set *receiver.Context) error {
		applied = append(applied, ssf.EventAlias(event)+" of "+set.EventToken().JTI())
		return nil
	})
	// by alias or URI; a type without an action is left to the other handlers
	handler := receiver.NewEventActionHandler(map[string]receiver.EventAction{"CaepSessionRevoked": note, eventtypes.RiscAccountDisabled: note, "CaepCredentialChange": nil})
	set := contextOf(ssf.Claims{eventtypes.CaepSessionRevoked: ssf.Claims{}, eventtypes.CaepCredentialChange: ssf.Claims{}, eventtypes.RiscAccountDisabled: ssf.Claims{}})
	if err := handler.Handle(ctx, set); err != nil {
		t.Fatal(err)
	}
	sort.Strings(applied)
	if note.Name() != "note" || len(applied) != 2 || applied[0] != "CaepSessionRevoked of jti-1" || applied[1] != "RiscAccountDisabled of jti-1" {
		t.Fatalf("%v", applied)
	}
	failing := receiver.NewEventActionHandler(map[string]receiver.EventAction{"CaepSessionRevoked": receiver.EventActionFunc("fail",
		func(context.Context, ssf.Event, *receiver.Context) error { return errors.New("down") })})
	if err := failing.Handle(ctx, set); err == nil {
		t.Fatal("an action that fails has the SET delivered again")
	}
}

// received records the transmitter tag of every SET the metrics counted.
type received struct {
	receiver.NoopMetrics
	mu           sync.Mutex
	transmitters []string
}

func (r *received) SetReceived(transmitter string, _ ssf.DeliveryMethod, _ receiver.SetOutcome) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.transmitters = append(r.transmitters, transmitter)
}

func TestIssuerOfARejectedSETIsOnlyReportedIfItIsATransmitterOfTheReceiver(t *testing.T) {
	transmitter := ssftest.New()
	metrics := &received{}
	p := receiver.NewProcessor(verifier(t, transmitter), nil, receiver.ProcessorOptions{Metrics: metrics})
	// rejected, of the transmitter: its issuer
	claims := transmitter.SetClaims("CaepSessionRevoked", alice(transmitter))
	claims["aud"] = "https://another-receiver.example"
	if _, err := p.Process(ctx, transmitter.SignSET(claims), ssf.Push); code(t, err) != receiver.InvalidAudience {
		t.Fatal(err)
	}
	// rejected, with an issuer anyone can make up: no transmitter
	claims["iss"] = "https://made-up.example/" + ssf.NewJTI()
	if _, err := p.Process(ctx, transmitter.SignSET(claims), ssf.Push); code(t, err) != receiver.InvalidIssuer {
		t.Fatal(err)
	}
	if _, err := p.Process(ctx, "garbage", ssf.Push); err == nil {
		t.Fatal("garbage")
	}
	if len(metrics.transmitters) != 3 || metrics.transmitters[0] != transmitter.Issuer() || metrics.transmitters[1] != "" || metrics.transmitters[2] != "" {
		t.Fatalf("%q", metrics.transmitters)
	}
}

// SsfTokenRevocationTests

func revokeWith(t *testing.T, transmitter *ssftest.TestTransmitter, handler *receiver.TokenRevocationHandler, eventType string, subject ssf.Claims) {
	t.Helper()
	if _, err := processor(t, transmitter, handler).Process(ctx, transmitter.Set(eventType, subject), ssf.Push); err != nil {
		t.Fatal(err)
	}
}

func TestUserEventRevokesAllTokensOfTheUserEvenIfItsSubjectNamesASession(t *testing.T) {
	transmitter := ssftest.New()
	store := receiver.NewInMemoryTokenRevocationStore(0, nil)
	handler := receiver.NewTokenRevocationHandler(store, nil, []string{"CaepCredentialChange"}, nil)
	revokeWith(t, transmitter, handler, "CaepCredentialChange", ssf.Complex(ssf.IssSub(idp, "alice"), ssf.Opaque("s1")))
	before := time.Now().Add(-time.Minute)
	if !revoked(t, store, receiver.TokenClaims{Issuer: idp, Subject: "alice", SessionID: "s2", IssuedAt: before}) {
		t.Fatal("the tokens of the other sessions of the user are revoked as well")
	}
	if revoked(t, store, receiver.TokenClaims{Issuer: idp, Subject: "bob", SessionID: "s3", IssuedAt: before}) {
		t.Fatal("bob")
	}
}

func TestUserEventThatOnlyNamesASessionRevokesThatSession(t *testing.T) {
	transmitter := ssftest.New()
	store := receiver.NewInMemoryTokenRevocationStore(0, nil)
	handler := receiver.NewTokenRevocationHandler(store, nil, []string{"CaepCredentialChange"}, nil)
	revokeWith(t, transmitter, handler, "CaepCredentialChange", ssf.Complex(nil, ssf.IssSub(idp, "s1")))
	if !revoked(t, store, receiver.TokenClaims{Issuer: idp, Subject: "alice", SessionID: "s1"}) ||
		revoked(t, store, receiver.TokenClaims{Issuer: idp, Subject: "alice", SessionID: "s2"}) {
		t.Fatal("the session the subject names, and only that")
	}
}

func TestSubjectOfAnIssuerTheTransmitterIsNotResponsibleForRevokesNothing(t *testing.T) {
	transmitter := ssftest.New()
	store := receiver.NewInMemoryTokenRevocationStore(0, nil)
	const other = "https://other-tenant.example"
	revoke(t, transmitter, store, "CaepSessionRevoked", ssf.IssSub(other, "alice"))
	revoke(t, transmitter, store, "CaepSessionRevoked", ssf.Complex(ssf.IssSub(other, "alice"), ssf.Opaque("s1")))
	revoke(t, transmitter, store, "CaepSessionRevoked", ssf.Complex(nil, ssf.IssSub(other, "s1")))
	if store.Size() != 0 {
		t.Fatal("the transmitter revoked tokens of an issuer it is not responsible for")
	}
}

func TestIdentifierOfAFurtherIssuerOfTheTransmitterIsRevokedAtThatIssuer(t *testing.T) {
	transmitter := ssftest.New()
	store := receiver.NewInMemoryTokenRevocationStore(0, nil)
	revoke(t, transmitter, store, "CaepSessionRevoked", ssf.IssSub(idp, "alice"))
	// an identifier without issuer is one of the transmitter itself
	revoke(t, transmitter, store, "CaepSessionRevoked", ssf.Opaque("bob"))
	if !revoked(t, store, receiver.TokenClaims{Issuer: idp, Subject: "alice"}) || revoked(t, store, receiver.TokenClaims{Issuer: transmitter.Issuer(), Subject: "alice"}) {
		t.Fatal("alice at the further issuer")
	}
	if !revoked(t, store, receiver.TokenClaims{Issuer: transmitter.Issuer(), Subject: "bob"}) || revoked(t, store, receiver.TokenClaims{Issuer: idp, Subject: "bob"}) {
		t.Fatal("bob at the transmitter")
	}
}

func TestExpiredRevocationsAreRemovedNowAndThenNotWithEveryRevocation(t *testing.T) {
	clock := newTestClock()
	store := receiver.NewInMemoryTokenRevocationStore(10*time.Minute, clock.Now)
	_ = store.RevokeSession(ctx, idp, "s1")
	_ = store.RevokeSubject(ctx, idp, "alice", clock.Now())
	clock.Advance(10*time.Minute + time.Second)
	// expired: no longer answered, although still in memory
	if revoked(t, store, receiver.TokenClaims{Issuer: idp, Subject: "alice", SessionID: "s1"}) {
		t.Fatal("expired")
	}
	_ = store.RevokeSession(ctx, idp, "s2")
	if store.Size() != 1 {
		t.Fatalf("the expired ones are removed with the revocation that follows: %d", store.Size())
	}
	// not again within a minute
	clock.Advance(10*time.Minute + time.Second - time.Minute)
	_ = store.RevokeSession(ctx, idp, "s3")
	clock.Advance(30 * time.Second)
	_ = store.RevokeSession(ctx, idp, "s4")
	clock.Advance(20 * time.Second)
	_ = store.RevokeSession(ctx, idp, "s5")
	if store.Size() != 4 {
		t.Fatalf("s2 expired and stays until the next cleanup: %d", store.Size())
	}
	clock.Advance(15 * time.Second)
	_ = store.RevokeSession(ctx, idp, "s6")
	if store.Size() != 4 {
		t.Fatalf("s2 removed a minute after the last cleanup: %d", store.Size())
	}
}

func TestExpiredRevocationThatWasNotRemovedYetDoesNotCountForARevocationThatFollows(t *testing.T) {
	clock := newTestClock()
	store := receiver.NewInMemoryTokenRevocationStore(10*time.Minute, clock.Now)
	late := clock.Now().Add(time.Hour)
	_ = store.RevokeSubject(ctx, idp, "alice", late)
	// a revocation that is still valid is not shortened by an event delivered late
	early := clock.Now().Add(-time.Hour)
	_ = store.RevokeSubject(ctx, idp, "alice", early)
	if at, _ := store.SubjectRevokedAt(ctx, idp, "alice"); !at.Equal(late) {
		t.Fatalf("%v", at)
	}
	// keep the cleanup away: it ran a moment ago when the revocation expires
	clock.Advance(9*time.Minute + 30*time.Second)
	_ = store.RevokeSession(ctx, idp, "s1")
	clock.Advance(40 * time.Second)
	_ = store.RevokeSubject(ctx, idp, "alice", early)
	if at, _ := store.SubjectRevokedAt(ctx, idp, "alice"); !at.Equal(early) {
		t.Fatalf("the expired revocation counted: %v", at)
	}
}

func TestManyRevocationsAtOnceDoNotGoThroughAllRevocationsEachTime(t *testing.T) {
	store := receiver.NewInMemoryTokenRevocationStore(time.Hour, nil)
	started := time.Now()
	for i := 0; i < 50_000; i++ {
		_ = store.RevokeSubject(ctx, idp, "user-"+strconv.Itoa(i), started)
	}
	if elapsed := time.Since(started); elapsed > 5*time.Second || store.Size() != 50_000 {
		t.Fatalf("%v for %d revocations", elapsed, store.Size())
	}
}

// What a handler returns may quote what it called. The log names it by its type; the error
// itself is the one of the HandlingError, for whoever handles that.
func TestHandlerThatFailedIsLoggedByTheTypeOfItsError(t *testing.T) {
	transmitter := ssftest.New()
	var logged strings.Builder
	failing := receiver.HandlerFunc(func(context.Context, *receiver.Context) error {
		return errors.New("POST https://sessions.example/revoke?token=s3cr3t failed")
	})
	p := receiver.NewProcessor(verifier(t, transmitter), receiver.NewInMemoryJTIDedupStore(10, 0, nil), receiver.ProcessorOptions{
		Log: slog.New(slog.NewTextHandler(&logged, nil))}).AddHandler(failing)
	_, err := p.Process(ctx, transmitter.Set("CaepSessionRevoked", alice(transmitter)), ssf.Push)
	var handling *receiver.HandlingError
	if !errors.As(err, &handling) || !strings.Contains(handling.First.Error(), "s3cr3t") {
		t.Fatalf("%v", err)
	}
	if strings.Contains(logged.String(), "s3cr3t") || !strings.Contains(logged.String(), "error=*errors.errorString") {
		t.Fatal(logged.String())
	}
}
