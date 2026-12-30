package transmitter_test

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/ssf/eventtypes"
	"github.com/easyssf/easyssf-go/ssftest"
	"github.com/easyssf/easyssf-go/transmitter"
)

// SsfReceiverRegistrationStoreTests

const (
	tenantOne = "https://idp.example/tenants/one"
	tenantTwo = "https://idp.example/tenants/two"
)

// registered is a registration with what a test changes.
func registered(name string, change func(registration *transmitter.ReceiverRegistration)) *transmitter.ReceiverRegistration {
	registration := transmitter.NewReceiverRegistration(name)
	if change != nil {
		change(registration)
	}
	return registration
}

// registrations is a store with the given registrations of the transmitter of the tests.
func registrations(t *testing.T, of ...*transmitter.ReceiverRegistration) *transmitter.InMemoryReceiverRegistrationStore {
	t.Helper()
	store := transmitter.NewInMemoryReceiverRegistrationStore()
	for _, registration := range of {
		if err := store.Save(ctx, issuer, registration); err != nil {
			t.Fatal(err)
		}
	}
	return store
}

func withClient(clientID string) func(registration *transmitter.ReceiverRegistration) {
	return func(registration *transmitter.ReceiverRegistration) { registration.ClientID = clientID }
}

func TestClientIsOneReceiverOfATransmitter(t *testing.T) {
	store := transmitter.NewInMemoryReceiverRegistrationStore()
	if err := store.Save(ctx, tenantOne, registered("acme", withClient("client-1"))); err != nil {
		t.Fatal(err)
	}
	err := store.Save(ctx, tenantOne, registered("other", withClient("client-1")))
	if !errors.Is(err, transmitter.ErrReceiverClientTaken) || !strings.Contains(err.Error(), "acme") {
		t.Fatalf("err = %v", err)
	}
	if other, _ := store.FindByName(ctx, tenantOne, "other"); other != nil {
		t.Fatal("a registration that was refused is kept")
	}
	// the receiver itself may be saved again, and another transmitter has clients of its own
	again := registered("acme", withClient("client-1"))
	again.Description = "again"
	if err := store.Save(ctx, tenantOne, again); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(ctx, tenantTwo, registered("other", withClient("client-1"))); err != nil {
		t.Fatal(err)
	}
}

func TestPushEndpointThatFitsNoPatternIsNotAllowed(t *testing.T) {
	registration := registered("acme", func(registration *transmitter.ReceiverRegistration) {
		registration.PushEndpointPatterns = []string{"https://receiver.example/ssf/*", "https://other.example:8443/push?tenant=1"}
	})
	for _, endpoint := range []string{
		// another host, also one that begins like the one that is allowed
		"https://evil.example/ssf/push", "https://receiver.example.evil.example/ssf/push", "https://receiver.example@evil.example/ssf/push",
		// another scheme, another port
		"http://receiver.example/ssf/push", "https://receiver.example:8443/ssf/push",
		// another path, also one that only looks like it is below
		"https://receiver.example/other", "https://receiver.example/ssf", "https://receiver.example/ssfx/push",
		"https://receiver.example/ssf/../admin", "https://receiver.example/ssf/%2e%2e/admin", "https://receiver.example/ssf/%2E%2E/admin",
		"https://receiver.example/ssf/./push",
		// a dot at the end, and a backslash that some take for a slash
		"https://receiver.example/ssf/.", "https://receiver.example/ssf/push/.", "https://receiver.example/ssf/..%5cadmin",
		"https://receiver.example/ssf/%5C..%5Cadmin",
		// the exact one, changed
		"https://other.example:8443/push", "https://other.example:8443/push?tenant=2", "https://other.example:8443/push/more?tenant=1",
		"https://other.example/push?tenant=1"} {
		if registration.AllowsPushEndpoint(mustURL(t, endpoint)) {
			t.Errorf("%s is allowed", endpoint)
		}
	}
}

func TestPatternIsAURLWithAtMostOneStarAtItsEnd(t *testing.T) {
	for _, pattern := range []string{"*", "https://*.example/push", "https://receiver.example*", "https://receiver.example/*/push",
		"receiver.example/push", "/push", "https://receiver.example", "https://user@receiver.example/push", "https://receiver.example/push#here",
		// a prefix is the path an endpoint begins with, which has no query
		"https://receiver.example/push?tenant=*", "https://receiver.example/push?*", ""} {
		registration := registered("acme", func(registration *transmitter.ReceiverRegistration) {
			registration.PushEndpointPatterns = []string{pattern}
		})
		if registration.Validate() == nil {
			t.Errorf("%q is a pattern", pattern)
		}
		if transmitter.NewInMemoryReceiverRegistrationStore().Save(ctx, tenantOne, registration) == nil {
			t.Errorf("a registration with the pattern %q is kept", pattern)
		}
	}
}

func TestRefusesPatternsThatCannotMatchAnEndpoint(t *testing.T) {
	for _, pattern := range []string{"https://receiver.example/ssf/.", "https://receiver.example/ssf/a%5Cb", "https://receiver.example/ssf/a%5cb*"} {
		registration := registered("acme", func(registration *transmitter.ReceiverRegistration) {
			registration.PushEndpointPatterns = []string{pattern}
		})
		if registration.Validate() == nil {
			t.Errorf("%q is a pattern", pattern)
		}
	}
	// a prefix that ends with a dot stands for names such as .well-known
	registration := registered("acme", func(registration *transmitter.ReceiverRegistration) {
		registration.PushEndpointPatterns = []string{"https://receiver.example/.*"}
	})
	if err := registration.Validate(); err != nil || !registration.AllowsPushEndpoint(mustURL(t, "https://receiver.example/.well-known/push")) {
		t.Fatalf("a pattern that ends with a dot before its star: %v", err)
	}
}

func TestPushEndpointThatFitsAPatternIsAllowed(t *testing.T) {
	registration := registered("acme", func(registration *transmitter.ReceiverRegistration) {
		registration.PushEndpointPatterns = []string{"https://receiver.example/ssf/*", "https://other.example:8443/push?tenant=1"}
	})
	for _, endpoint := range []string{"https://receiver.example/ssf/push", "https://RECEIVER.example/ssf/push", "https://receiver.example:443/ssf/a/b?c=d",
		"https://receiver.example/ssf/", "https://other.example:8443/push?tenant=1"} {
		if !registration.AllowsPushEndpoint(mustURL(t, endpoint)) {
			t.Errorf("%s is not allowed", endpoint)
		}
	}
	// and without patterns, wherever the receiver says
	if !registered("acme", nil).AllowsPushEndpoint(mustURL(t, "https://anywhere.example/push")) || registration.Profile != ssf.ProfileSSF1_0 {
		t.Fatal("a registration without patterns")
	}
}

func TestRegistrationOfOneTransmitterIsNotFoundAtAnother(t *testing.T) {
	store := transmitter.NewInMemoryReceiverRegistrationStore()
	if err := store.Save(ctx, tenantOne, registered("acme", withClient("client-1"))); err != nil {
		t.Fatal(err)
	}
	byName, _ := store.FindByName(ctx, tenantTwo, "acme")
	byClient, _ := store.FindByClientID(ctx, tenantTwo, "client-1")
	all, _ := store.FindAll(ctx, tenantTwo)
	deleted, _ := store.Delete(ctx, tenantTwo, "acme")
	if byName != nil || byClient != nil || len(all) != 0 || deleted {
		t.Fatal("the registration of one transmitter is found at another")
	}
	if own, _ := store.FindByName(ctx, tenantOne, "acme"); own == nil {
		t.Fatal("the registration is gone")
	}
}

func TestRegistrationIsFoundByNameAndByClient(t *testing.T) {
	store := transmitter.NewInMemoryReceiverRegistrationStore()
	for _, registration := range []*transmitter.ReceiverRegistration{registered("fixed", nil), registered("acme", withClient("client-1"))} {
		if err := store.Save(ctx, tenantOne, registration); err != nil {
			t.Fatal(err)
		}
	}
	if found, _ := store.FindByClientID(ctx, tenantOne, "client-1"); found == nil || found.Name != "acme" {
		t.Fatalf("found = %+v", found)
	}
	for _, clientID := range []string{"fixed", ""} {
		if found, _ := store.FindByClientID(ctx, tenantOne, clientID); found != nil {
			t.Fatalf("%q is the client of %s", clientID, found.Name)
		}
	}
	if all, _ := store.FindAll(ctx, tenantOne); len(all) != 2 || all[0].Name != "acme" || all[1].Name != "fixed" {
		t.Fatalf("all = %v", all)
	}
	// what is handed out is not what is kept
	found, _ := store.FindByName(ctx, tenantOne, "acme")
	found.Access = transmitter.AccessNone
	if kept, _ := store.FindByName(ctx, tenantOne, "acme"); kept.Access != transmitter.AccessManage {
		t.Fatal("a registration that was handed out changes the one that is kept")
	}
	if deleted, _ := store.Delete(ctx, tenantOne, "acme"); !deleted {
		t.Fatal("not deleted")
	}
	if found, _ := store.FindByClientID(ctx, tenantOne, "client-1"); found != nil {
		t.Fatal("a registration that was deleted is found")
	}
}

func TestRegistrationSaysWhatOfTheTransmitterTheReceiverMayHave(t *testing.T) {
	supported := []string{eventtypes.CaepSessionRevoked, eventtypes.CaepCredentialChange}
	offered := []ssf.DeliveryMethod{ssf.Push, ssf.Poll}
	everything := registered("acme", nil)
	if len(everything.EventsOutOf(supported)) != 2 || len(everything.DeliveryMethodsOutOf(offered)) != 2 ||
		everything.Access != transmitter.AccessManage || len(everything.Audience) != 0 {
		t.Fatalf("everything = %+v", everything)
	}
	limited := registered("acme", func(registration *transmitter.ReceiverRegistration) {
		// an alias, and an event the transmitter does not have
		registration.Events = []string{"CaepCredentialChange", "RiscAccountDisabled"}
		registration.DeliveryMethods = []ssf.DeliveryMethod{ssf.Poll}
		registration.Access = transmitter.AccessRead
	})
	if events := limited.EventsOutOf(supported); len(events) != 1 || events[0] != eventtypes.CaepCredentialChange {
		t.Fatalf("events = %v", events)
	}
	if methods := limited.DeliveryMethodsOutOf(offered); len(methods) != 1 || methods[0] != ssf.Poll {
		t.Fatalf("methods = %v", methods)
	}
	if len(limited.DeliveryMethodsOutOf([]ssf.DeliveryMethod{ssf.Push})) != 0 {
		t.Fatal("a method the receiver may not ask for")
	}
	// no events at all is something else than no limit
	none := registered("acme", func(registration *transmitter.ReceiverRegistration) { registration.Events = []string{} })
	if len(none.EventsOutOf(supported)) != 0 {
		t.Fatal("no events is no limit")
	}
	// and what cannot be: a timeout below a second, an interval before now, a status that is none
	for name, change := range map[string]func(registration *transmitter.ReceiverRegistration){
		"timeout": func(registration *transmitter.ReceiverRegistration) {
			registration.InactivityTimeout = new(500 * time.Millisecond)
		},
		"interval": func(registration *transmitter.ReceiverRegistration) {
			registration.MinVerificationInterval = new(-time.Second)
		},
		"status": func(registration *transmitter.ReceiverRegistration) { registration.DefaultStreamStatus = "asleep" },
		"name":   func(registration *transmitter.ReceiverRegistration) { registration.Name = " " },
	} {
		if registered("x", change).Validate() == nil {
			t.Errorf("%s: valid", name)
		}
	}
}

// ---- SsfReceiverAccessTests, with registrations

// registeredFixture is a transmitter that knows the given registrations, with a receiver for
// each name: its token is its name.
func registeredFixture(t *testing.T, store transmitter.ReceiverRegistrationStore, receivers []string,
	customize ...func(settings *transmitter.Settings, options *transmitter.Options)) (*fixture, func(method, target, receiver string, body any) response) {
	t.Helper()
	f := newFixture(t, append([]func(settings *transmitter.Settings, options *transmitter.Options){
		func(_ *transmitter.Settings, options *transmitter.Options) { options.ReceiverRegistrations = store }}, customize...)...)
	authenticators := make([]transmitter.ReceiverAuthenticator, 0, len(receivers))
	for _, receiver := range receivers {
		authenticator, err := transmitter.NewFixedTokenAuthenticator(receiver, receiver, transmitter.AccessManage)
		if err != nil {
			t.Fatal(err)
		}
		authenticators = append(authenticators, authenticator)
	}
	endpoints, err := transmitter.NewEndpointsOf(f.transmitter, transmitter.AnyOf(authenticators...))
	if err != nil {
		t.Fatal(err)
	}
	return f, func(method, target, receiver string, body any) response {
		return callHandler(t, endpoints, method, issuer+target, "Bearer "+receiver, body)
	}
}

func TestTransmitterPushesOnlyWhereTheReceiverIsRegisteredFor(t *testing.T) {
	store := registrations(t, registered("receiver", func(registration *transmitter.ReceiverRegistration) {
		registration.PushEndpointPatterns = []string{"https://receiver.example/ssf/*"}
	}))
	_, call := registeredFixture(t, store, []string{"receiver"})
	if elsewhere := call("POST", "/streams", "receiver", pushDelivery("https://evil.example/push", "")); elsewhere.status != 400 ||
		!strings.Contains(elsewhere.body, "endpoint_url") {
		t.Fatalf("%d %s", elsewhere.status, elsewhere.body)
	}
	created := call("POST", "/streams", "receiver", pushDelivery("https://receiver.example/ssf/push", ""))
	if created.status != 201 {
		t.Fatalf("%d %s", created.status, created.body)
	}
	// and a stream that is there cannot be moved elsewhere either
	moved := pushDelivery("https://evil.example/push", "")
	moved["stream_id"] = created.json(t)["stream_id"]
	if answer := call("PATCH", "/streams", "receiver", moved); answer.status != 400 {
		t.Fatalf("%d %s", answer.status, answer.body)
	}
}

func TestPolicyOfTheApplicationSaysWhereTheTransmitterPushesForARegisteredReceiver(t *testing.T) {
	store := registrations(t, registered("receiver", func(registration *transmitter.ReceiverRegistration) {
		registration.PushEndpointPatterns = []string{"https://*"}
		registration.Attributes = map[string]any{"domain": "receiver.example"}
	}))
	var asked []transmitter.PushEndpointContext
	// the rules of the library, and the host the application knows the receiver by
	policy := transmitter.StandardPushEndpointPolicy().And(func(_ context.Context, endpoint *url.URL, of transmitter.PushEndpointContext) string {
		asked = append(asked, of)
		if endpoint.Hostname() != of.Registration.Attributes["domain"] {
			return "delivery.endpoint_url is not a host of this receiver"
		}
		return ""
	})
	_, call := registeredFixture(t, store, []string{"receiver"}, func(_ *transmitter.Settings, options *transmitter.Options) {
		options.PushEndpointPolicy = policy
	})
	if elsewhere := call("POST", "/streams", "receiver", pushDelivery("https://evil.example/push", "")); elsewhere.status != 400 ||
		!strings.Contains(elsewhere.body, "not a host of this receiver") {
		t.Fatalf("%d %s", elsewhere.status, elsewhere.body)
	}
	if len(asked) != 1 || asked[0].Receiver != "receiver" || asked[0].Settings.Issuer != issuer {
		t.Fatalf("asked = %+v", asked)
	}
	// what the library refuses is not asked of the application at all
	if plain := call("POST", "/streams", "receiver", pushDelivery("http://receiver.example/push", "")); plain.status != 400 || len(asked) != 1 {
		t.Fatalf("%d, asked %d times", plain.status, len(asked))
	}
	if created := call("POST", "/streams", "receiver", pushDelivery("https://receiver.example/push", "")); created.status != 201 || len(asked) != 2 {
		t.Fatalf("%d, asked %d times", created.status, len(asked))
	}
}

func TestReceiverGetsNoMoreEventsAndDeliveryMethodsThanItIsAllowed(t *testing.T) {
	store := registrations(t, registered("auditor", func(registration *transmitter.ReceiverRegistration) {
		registration.Events = []string{"CaepCredentialChange"}
		registration.DeliveryMethods = []ssf.DeliveryMethod{ssf.Poll}
		registration.Audience = []string{"https://audit.example"}
		registration.Attributes = map[string]any{"contact": "audit@example.com"}
	}))
	// a receiver of that name at another transmitter is another receiver
	if err := store.Save(ctx, "https://other.example", registered("other", func(registration *transmitter.ReceiverRegistration) {
		registration.Events = []string{}
	})); err != nil {
		t.Fatal(err)
	}
	f, call := registeredFixture(t, store, []string{"auditor", "other"}, func(settings *transmitter.Settings, _ *transmitter.Options) {
		settings.EventsSupported = []string{"CaepSessionRevoked", "CaepCredentialChange"}
	})
	push := pushDelivery("https://receiver.example/push", "")
	// the method the transmitter offers, but not to this receiver
	if refused := call("POST", "/streams", "auditor", push); refused.status != 400 || !strings.Contains(refused.body, ssf.PollURI) ||
		strings.Contains(refused.body, ssf.PushURI) {
		t.Fatalf("%d %s", refused.status, refused.body)
	}
	// asks for both events, gets the one it is allowed
	created := call("POST", "/streams", "auditor", ssf.Claims{"delivery": ssf.Claims{"method": ssf.PollURI},
		"events_requested": []string{eventtypes.CaepSessionRevoked, eventtypes.CaepCredentialChange}})
	if created.status != 201 {
		t.Fatalf("%d %s", created.status, created.body)
	}
	stream := ssf.NewStreamConfiguration(created.json(t))
	if delivered := stream.EventsDelivered(); len(delivered) != 1 || delivered[0] != eventtypes.CaepCredentialChange {
		t.Fatalf("delivered = %v", delivered)
	}
	if supported := stream.EventsSupported(); len(supported) != 1 || supported[0] != eventtypes.CaepCredentialChange {
		t.Fatalf("supported = %v", supported)
	}
	if audience := stream.Audience(); len(audience) != 1 || audience[0] != "https://audit.example" {
		t.Fatalf("audience = %v", audience)
	}
	if known, err := f.transmitter.ReceiverRegistration(ctx, "auditor"); err != nil || known.Attributes["contact"] != "audit@example.com" {
		t.Fatalf("known = %+v, err = %v", known, err)
	}
	// a receiver nothing is said about gets what the transmitter has
	if answer := call("POST", "/streams", "other", push); answer.status != 201 {
		t.Fatalf("%d %s", answer.status, answer.body)
	}
	if known, _ := f.transmitter.ReceiverRegistration(ctx, "other"); known != nil {
		t.Fatal("a receiver of another transmitter is known")
	}
}

// ---- SsfStreamRulesTests, with registrations

func pushTo(t *testing.T, receiver string) *ssf.StreamRequest {
	t.Helper()
	return ssf.PushRequest(mustURL(t, "https://"+receiver+".example/push"), "", []string{"CaepSessionRevoked"}, "")
}

func polling() *ssf.StreamRequest { return ssf.PollRequest([]string{"CaepSessionRevoked"}, "") }

func (f *fixture) create(receiver string, request *ssf.StreamRequest) *ssf.StreamConfiguration {
	f.t.Helper()
	stream, err := f.transmitter.Streams().CreateStream(ctx, receiver, request)
	if err != nil {
		f.t.Fatal(err)
	}
	return stream
}

// pushed pushes what waits and says how many SETs were pushed since the transmitter was made.
func (f *fixture) pushed() int {
	f.t.Helper()
	f.push()
	return len(f.pusher.requests())
}

// polled are the SETs a receiver gets when it polls its stream.
func (f *fixture) polled(receiver string, stream *ssf.StreamConfiguration) int {
	f.t.Helper()
	answer, err := f.transmitter.PollService().Poll(ctx, receiver, stream.StreamID(), ssf.Claims{})
	if err != nil {
		f.t.Fatal(err)
	}
	sets, _ := answer["sets"].(map[string]any)
	return len(sets)
}

func (f *fixture) setStatus(receiver string, stream *ssf.StreamConfiguration, status string) {
	f.t.Helper()
	if _, err := f.transmitter.Streams().UpdateStatus(ctx, receiver, stream.StreamID(), status, ""); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) verify(receiver string, stream *ssf.StreamConfiguration, state string) error {
	return f.transmitter.Streams().RequestVerification(ctx, receiver, stream.StreamID(), state)
}

func (f *fixture) statusOf(receiver string, stream *ssf.StreamConfiguration) string {
	f.t.Helper()
	status, err := f.transmitter.Streams().Status(ctx, receiver, stream.StreamID())
	if err != nil {
		f.t.Fatal(err)
	}
	return status.Status
}

func receiversOf(streams []*transmitter.EventStream) string {
	names := make([]string, 0, len(streams))
	for _, stream := range streams {
		names = append(names, stream.Receiver)
	}
	return strings.Join(names, ",")
}

func TestReceiverWithAnIntervalOfItsOwnIsHeldToThatOne(t *testing.T) {
	store := registrations(t,
		registered("patient", func(registration *transmitter.ReceiverRegistration) {
			registration.MinVerificationInterval = new(10 * time.Minute)
		}),
		registered("trusted", func(registration *transmitter.ReceiverRegistration) {
			registration.MinVerificationInterval = new(time.Duration(0))
		}))
	f := newFixture(t, func(_ *transmitter.Settings, options *transmitter.Options) { options.ReceiverRegistrations = store })
	streams := map[string]*ssf.StreamConfiguration{}
	for _, receiver := range []string{"patient", "trusted", "other"} {
		streams[receiver] = f.create(receiver, pushTo(t, receiver))
	}
	// each is told its own
	if interval, _ := streams["patient"].MinVerificationInterval(); interval != 10*time.Minute {
		t.Fatalf("patient: %v", interval)
	}
	if _, told := streams["trusted"].MinVerificationInterval(); told {
		t.Fatal("trusted is told an interval")
	}
	if interval, _ := streams["other"].MinVerificationInterval(); interval != time.Minute {
		t.Fatalf("other: %v", interval)
	}
	for receiver, stream := range streams {
		if err := f.verify(receiver, stream, "one"); err != nil {
			t.Fatal(err)
		}
	}
	f.clock.Advance(2 * time.Minute)
	if refusal := transmitter.RefusalOf(f.verify("patient", streams["patient"], "two")); refusal == nil || refusal.Reason != transmitter.TooManyRequests {
		t.Fatalf("refusal = %v", refusal)
	}
	for _, receiver := range []string{"trusted", "other"} {
		if err := f.verify(receiver, streams[receiver], "two"); err != nil {
			t.Fatalf("%s: %v", receiver, err)
		}
	}
}

func regardless(registration *transmitter.ReceiverRegistration) {
	registration.VerificationRegardlessOfStatus = true
}

func withoutInterval(settings *transmitter.Settings, _ *transmitter.Options) {
	settings.MinVerificationInterval = 0
}

func TestReceiverThatAgreedGetsVerificationEventsWhateverTheStatusOfItsStream(t *testing.T) {
	store := registrations(t, registered("acme", regardless), registered("globex", regardless))
	f := newFixture(t, withoutInterval, func(_ *transmitter.Settings, options *transmitter.Options) { options.ReceiverRegistrations = store })
	pushed, polled := f.create("acme", pushTo(t, "acme")), f.create("globex", polling())
	// SSF 1.0, section 8.1.4: a verification event may be sent at any time. Nothing else goes
	// to a paused stream
	f.setStatus("acme", pushed, "paused")
	f.setStatus("globex", polled, "paused")
	if _, err := f.transmitter.Publish(ctx, ssf.NewGenericEvent("CaepSessionRevoked", nil), ssf.Email("user@example.com")); err != nil {
		t.Fatal(err)
	}
	for receiver, stream := range map[string]*ssf.StreamConfiguration{"acme": pushed, "globex": polled} {
		if err := f.verify(receiver, stream, "paused"); err != nil {
			t.Fatal(err)
		}
	}
	if f.pushed() != 1 || f.polled("globex", polled) != 1 {
		t.Fatalf("pushed %d", f.pushed())
	}
	// and a later change of the stream does not hold it after all
	if _, err := f.transmitter.Streams().UpdateStream(ctx, "globex", polled.StreamID(), ssf.PollRequest([]string{"CaepSessionRevoked"}, "changed")); err != nil {
		t.Fatal(err)
	}
	if f.polled("globex", polled) != 1 {
		t.Fatal("a verification event is held after all")
	}
	// nor to a disabled one, which drops what was held
	f.setStatus("acme", pushed, "disabled")
	if err := f.verify("acme", pushed, "disabled"); err != nil {
		t.Fatal(err)
	}
	if err := f.transmitter.Streams().SendVerification(ctx, pushed.StreamID()); err != nil {
		t.Fatal(err)
	}
	if count := f.pushed(); count != 3 {
		t.Fatalf("pushed %d", count)
	}
}

func TestOnlyTheReceiverThatAgreedGetsVerificationEventsWhateverTheStatus(t *testing.T) {
	store := registrations(t, registered("agreed", regardless), registered("strict", nil))
	f := newFixture(t, withoutInterval, func(_ *transmitter.Settings, options *transmitter.Options) { options.ReceiverRegistrations = store })
	// SSF 1.0, section 8.1.2 against 8.1.4: what the two sides agreed on holds for the
	// receiver; the others, with a registration or without, get the letter
	expected := 0
	for _, receiver := range []string{"agreed", "strict", "other"} {
		stream := f.create(receiver, pushTo(t, receiver))
		check := func(when string) {
			t.Helper()
			if count := f.pushed(); count != expected {
				t.Fatalf("%s %s: pushed %d, expected %d", receiver, when, count, expected)
			}
		}
		f.setStatus(receiver, stream, "paused")
		if err := f.verify(receiver, stream, "paused"); err != nil {
			t.Fatal(err)
		}
		if receiver == "agreed" {
			expected++
		}
		check("paused")
		// a later change of the paused stream does not send what was held
		if _, err := f.transmitter.Streams().UpdateStream(ctx, receiver, stream.StreamID(), pushTo(t, receiver)); err != nil {
			t.Fatal(err)
		}
		check("changed")
		f.setStatus(receiver, stream, "disabled")
		if err := f.verify(receiver, stream, "disabled"); err != nil {
			t.Fatal(err)
		}
		if receiver == "agreed" {
			expected++
		}
		check("disabled")
	}
}

func TestPolledStreamOfAReceiverThatAgreedHandsOutItsVerificationEventWhilePaused(t *testing.T) {
	store := registrations(t, registered("agreed", regardless))
	f := newFixture(t, func(_ *transmitter.Settings, options *transmitter.Options) { options.ReceiverRegistrations = store })
	for receiver, expected := range map[string]int{"agreed": 1, "other": 0} {
		stream := f.create(receiver, polling())
		f.setStatus(receiver, stream, "paused")
		if err := f.verify(receiver, stream, "paused"); err != nil {
			t.Fatal(err)
		}
		if sets := f.polled(receiver, stream); sets != expected {
			t.Fatalf("%s: %d SETs", receiver, sets)
		}
	}
}

func TestRegistrationOfAReceiverNamesAnInactivityTimeoutOfItsOwn(t *testing.T) {
	store := registrations(t,
		registered("impatient", func(registration *transmitter.ReceiverRegistration) {
			registration.InactivityTimeout = new(10 * time.Minute)
		}),
		registered("patient", func(registration *transmitter.ReceiverRegistration) {
			registration.InactivityTimeout = new(time.Duration(0))
		}))
	// a transmitter with an hour for all receivers
	f := newFixture(t, func(settings *transmitter.Settings, options *transmitter.Options) {
		settings.InactivityTimeout, options.ReceiverRegistrations = time.Hour, store
	})
	impatient, patient, other := f.create("impatient", pushTo(t, "impatient")), f.create("patient", pushTo(t, "patient")), f.create("other", pushTo(t, "other"))
	// SSF 1.0, section 8.1.1: each is told what holds for it
	if timeout, _ := impatient.InactivityTimeout(); timeout != 10*time.Minute {
		t.Fatalf("impatient: %v", timeout)
	}
	if _, told := patient.InactivityTimeout(); told {
		t.Fatal("patient is told a timeout")
	}
	if timeout, _ := other.InactivityTimeout(); timeout != time.Hour {
		t.Fatalf("other: %v", timeout)
	}
	expire := func() string {
		t.Helper()
		expired, err := f.transmitter.Streams().ExpireInactiveStreams(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return receiversOf(expired)
	}
	f.clock.Advance(9 * time.Minute)
	if expired := expire(); expired != "" {
		t.Fatalf("expired %s", expired)
	}
	f.clock.Advance(time.Minute)
	if expired := expire(); expired != "impatient" {
		t.Fatalf("expired %s", expired)
	}
	f.clock.Advance(2 * time.Hour)
	if expired := expire(); expired != "other" {
		t.Fatalf("expired %s", expired)
	}
	if status := f.statusOf("patient", patient); status != "enabled" {
		t.Fatalf("patient is %s", status)
	}
}

func TestReceiverWithATimeoutOfItsOwnExpiresAtATransmitterThatHasNone(t *testing.T) {
	store := registrations(t, registered("impatient", func(registration *transmitter.ReceiverRegistration) {
		registration.InactivityTimeout = new(10 * time.Minute)
	}))
	f := newFixture(t, func(_ *transmitter.Settings, options *transmitter.Options) { options.ReceiverRegistrations = store })
	impatient, other := f.create("impatient", polling()), f.create("other", polling())
	if _, told := other.InactivityTimeout(); told {
		t.Fatal("a receiver without a timeout is told one")
	}
	// a poll is activity: it is noted for the receiver that has a timeout
	f.clock.Advance(8 * time.Minute)
	f.polled("impatient", impatient)
	f.clock.Advance(8 * time.Minute)
	if expired, err := f.transmitter.Streams().ExpireInactiveStreams(ctx); err != nil || len(expired) != 0 {
		t.Fatalf("expired %s, err = %v", receiversOf(expired), err)
	}
	f.clock.Advance(3 * time.Minute)
	if expired, err := f.transmitter.Streams().ExpireInactiveStreams(ctx); err != nil || receiversOf(expired) != "impatient" {
		t.Fatalf("expired %s, err = %v", receiversOf(expired), err)
	}
	if status := f.statusOf("impatient", impatient); status != "paused" {
		t.Fatalf("impatient is %s", status)
	}
}

func TestNewStreamIsEnabledUnlessTheRegistrationOfItsReceiverSaysOtherwise(t *testing.T) {
	store := registrations(t,
		registered("reviewed", func(registration *transmitter.ReceiverRegistration) {
			registration.DefaultStreamStatus = ssf.StatePaused
		}),
		registered("closed", func(registration *transmitter.ReceiverRegistration) {
			registration.DefaultStreamStatus = ssf.StateDisabled
		}))
	f := newFixture(t, func(_ *transmitter.Settings, options *transmitter.Options) { options.ReceiverRegistrations = store })
	// a stream delivers from the start, also for a receiver without a registration
	other, reviewed, closed := f.create("other", pushTo(t, "other")), f.create("reviewed", pushTo(t, "reviewed")), f.create("closed", pushTo(t, "closed"))
	for receiver, expected := range map[string]struct {
		stream *ssf.StreamConfiguration
		status string
	}{"other": {other, "enabled"}, "reviewed": {reviewed, "paused"}, "closed": {closed, "disabled"}} {
		if status := f.statusOf(receiver, expected.stream); status != expected.status {
			t.Fatalf("%s is %s", receiver, status)
		}
	}
	publish := func() {
		t.Helper()
		if _, err := f.transmitter.Publish(ctx, ssf.NewGenericEvent("CaepSessionRevoked", nil), ssf.Email("user@example.com")); err != nil {
			t.Fatal(err)
		}
	}
	// SSF 1.0, section 8.1.2: a paused stream keeps what is published, a disabled one does not
	publish()
	if count := f.pushed(); count != 1 {
		t.Fatalf("pushed %d", count)
	}
	if _, err := f.transmitter.Streams().SetStatus(ctx, reviewed.StreamID(), "enabled", "reviewed"); err != nil {
		t.Fatal(err)
	}
	// what was held, and the event that tells of the status
	if count := f.pushed(); count != 3 {
		t.Fatalf("pushed %d", count)
	}
	// the status is the receiver's to change, as for any stream
	f.setStatus("closed", closed, "enabled")
	if count := f.pushed(); count != 3 {
		t.Fatalf("pushed %d", count)
	}
	publish()
	if count := f.pushed(); count != 6 {
		t.Fatalf("pushed %d", count)
	}
}

func TestRegistrationOfAReceiverSaysWhetherItsNewStreamIsVerified(t *testing.T) {
	store := registrations(t,
		registered("apple", func(registration *transmitter.ReceiverRegistration) {
			registration.VerifyStreamAfterCreation = new(true)
		}),
		registered("quiet", func(registration *transmitter.ReceiverRegistration) {
			registration.VerifyStreamAfterCreation = new(false)
		}))
	for _, ofTransmitter := range []bool{false, true} {
		f := newFixture(t, func(settings *transmitter.Settings, options *transmitter.Options) {
			settings.VerifyStreamAfterCreation, settings.VerifyStreamAfterCreationDelay, options.ReceiverRegistrations = ofTransmitter, 0, store
		})
		f.create("apple", pushTo(t, "apple"))
		if count := f.pushed(); count != 1 {
			t.Fatalf("apple: pushed %d", count)
		}
		f.create("quiet", pushTo(t, "quiet"))
		if count := f.pushed(); count != 1 {
			t.Fatalf("quiet: pushed %d", count)
		}
		// a receiver without a say gets what the transmitter does for all
		f.create("other", pushTo(t, "other"))
		expected := 1
		if ofTransmitter {
			expected = 2
		}
		if count := f.pushed(); count != expected {
			t.Fatalf("other: pushed %d", count)
		}
	}
}

// ---- the registration of a receiver that calls with an access token

func TestScopesAndRegistrationDecideWhatTheReceiverMayDo(t *testing.T) {
	authenticator := issuerAuthenticator(t, nil)
	store := transmitter.NewInMemoryReceiverRegistrationStore()
	authenticator.Registrations = store
	manage := accessToken(t, acmeKey, acmeAS, nil)
	if access := authenticateBearer(t, authenticator, manage).Access; access != transmitter.AccessManage {
		t.Fatalf("access = %v", access)
	}
	if err := store.Save(ctx, oauthTransmitter, registered("acme", func(registration *transmitter.ReceiverRegistration) {
		registration.Access = transmitter.AccessRead
	})); err != nil {
		t.Fatal(err)
	}
	// the less of what the token and the registration allow
	if result := authenticateBearer(t, authenticator, manage); result.Receiver != "acme" || result.Access != transmitter.AccessRead {
		t.Fatalf("result = %+v", result)
	}
	profile := accessToken(t, acmeKey, acmeAS, func(claims map[string]any) { claims["scope"] = "profile" })
	if result := authenticateBearer(t, authenticator, profile); result.Receiver != "acme" || result.Access != transmitter.AccessNone {
		t.Fatalf("result = %+v", result)
	}
	// a store that does not answer lets nobody in
	authenticator.Registrations = failingRegistrations{store}
	assertRefusedToken(t, authenticator, manage)
}

type failingRegistrations struct {
	transmitter.ReceiverRegistrationStore
}

func (failingRegistrations) FindByName(context.Context, string, string) (*transmitter.ReceiverRegistration, error) {
	return nil, errors.New("the database is away")
}

func TestRegistrationOfTheReceiverLimitsWhatItsIntrospectedTokenAllows(t *testing.T) {
	i := newIntrospected(t)
	i.issue("opaque", nil)
	authenticator := i.authenticator()
	authenticator.Registrations = registrations(t)
	if err := authenticator.Registrations.Save(ctx, oauthTransmitter, registered("acme", func(registration *transmitter.ReceiverRegistration) {
		registration.Access = transmitter.AccessRead
	})); err != nil {
		t.Fatal(err)
	}
	if access := authenticateBearer(t, authenticator, "opaque").Access; access != transmitter.AccessRead {
		t.Fatalf("access = %v", access)
	}
}

// A source of tokens that says the client and no receiver: the receiver is the one that is
// registered with that client, and a client that is not registered is a receiver of its own
// name unless only the registered ones are let in.
func TestClientOfATokenIsTheReceiverThatIsRegisteredWithIt(t *testing.T) {
	source := tokenSourceFunc(func(_ context.Context, token string, _ transmitter.AuthenticationRequest) (*transmitter.AccessToken, error) {
		return &transmitter.AccessToken{Value: token, ClientID: token, Scopes: []string{"ssf.manage"}, OfTheClient: true}, nil
	})
	authenticator, err := transmitter.NewAccessTokenAuthenticator(source, transmitter.DefaultOAuth2Settings())
	if err != nil {
		t.Fatal(err)
	}
	store := transmitter.NewInMemoryReceiverRegistrationStore()
	if err := store.Save(ctx, oauthTransmitter, registered("acme", func(registration *transmitter.ReceiverRegistration) {
		registration.ClientID, registration.Access = "client-1", transmitter.AccessRead
	})); err != nil {
		t.Fatal(err)
	}
	// the client of another transmitter is none of this one
	if err := store.Save(ctx, "https://other.example", registered("elsewhere", withClient("client-2"))); err != nil {
		t.Fatal(err)
	}
	authenticator.Registrations = store
	if result := authenticateBearer(t, authenticator, "client-1"); result.Receiver != "acme" || result.Access != transmitter.AccessRead {
		t.Fatalf("result = %+v", result)
	}
	if result := authenticateBearer(t, authenticator, "client-2"); result.Receiver != "client-2" || result.Access != transmitter.AccessManage {
		t.Fatalf("result = %+v", result)
	}
	authenticator.ConfiguredClientsOnly = true
	if result := authenticateBearer(t, authenticator, "client-2"); result.Receiver != "client-2" || result.Access != transmitter.AccessNone {
		t.Fatalf("result = %+v", result)
	}
	if result := authenticateBearer(t, authenticator, "client-1"); result.Access != transmitter.AccessRead {
		t.Fatalf("result = %+v", result)
	}
}

// A transmitter without a timeout for all receivers does not look for inactive streams, until
// a receiver that is registered with one of its own uses its stream.
func TestStreamOfAReceiverThatIsRegisteredLaterExpiresByItself(t *testing.T) {
	store := transmitter.NewInMemoryReceiverRegistrationStore()
	f := newFixture(t, func(_ *transmitter.Settings, options *transmitter.Options) { options.ReceiverRegistrations = store })
	f.transmitter.Start(ctx)
	if err := store.Save(ctx, issuer, registered("impatient", func(registration *transmitter.ReceiverRegistration) {
		registration.InactivityTimeout = new(time.Second)
	})); err != nil {
		t.Fatal(err)
	}
	stream := f.create("impatient", polling())
	f.clock.Advance(time.Minute)
	// as whoever operates the transmitter reads it: a receiver that asks is active
	ssftest.Eventually(t, 5*time.Second, "the stream is paused", func() bool {
		streams, err := f.transmitter.Streams().EventStreams(ctx)
		return err == nil && len(streams) == 1 && streams[0].StreamID() == stream.StreamID() && streams[0].Status.Status == "paused"
	})
}

// Where the transmitter pushes for a receiver is in its registration: a push for which that
// cannot be read is tried again, and its SET is not given up for a store that is away.
func TestSETIsNotGivenUpWhenTheRegistrationOfItsReceiverCannotBeRead(t *testing.T) {
	store := &awayStore{ReceiverRegistrationStore: transmitter.NewInMemoryReceiverRegistrationStore()}
	f := newFixture(t, func(_ *transmitter.Settings, options *transmitter.Options) { options.ReceiverRegistrations = store })
	f.create("acme", pushTo(t, "acme"))
	f.publish("CaepSessionRevoked", "alice")
	store.away = true
	if summary := f.push(); summary.Retried != 1 || summary.DeadLettered != 0 || len(f.pusher.requests()) != 0 {
		t.Fatalf("%+v", summary)
	}
	store.away = false
	f.clock.Advance(time.Minute)
	if summary := f.push(); summary.Delivered != 1 || len(f.pusher.requests()) != 1 {
		t.Fatalf("%+v", summary)
	}
}
