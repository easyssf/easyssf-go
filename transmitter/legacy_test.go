package transmitter_test

import (
	"reflect"
	"strings"
	"testing"

	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/ssf/eventtypes"
	"github.com/easyssf/easyssf-go/transmitter"
)

// SsfLegacyProfileTests: a transmitter with a receiver of SSF 1.0 and one of the legacy profile
// (ssf.ProfileSSECAEP): what the legacy receiver gets that looks different, and that the other
// one notices nothing of it.

const (
	tenantIssuer       = "https://transmitter.example/tenants/one"
	legacyMetadataURL  = "https://transmitter.example/.well-known/sse-configuration/tenants/one"
	currentMetadataURL = "https://transmitter.example/.well-known/ssf-configuration/tenants/one"
)

// profiled is a transmitter that speaks the given profiles, with the receivers legacy, which
// is registered with the legacy profile, registered, which is registered with SSF 1.0, and
// current, which is not registered; each is known by its name as its token.
type profiled struct {
	t           *testing.T
	transmitter *transmitter.Transmitter
	endpoints   *transmitter.Endpoints
	pusher      *recordingPusher
}

func speaking(t *testing.T, profiles ...ssf.Profile) *profiled {
	t.Helper()
	store := transmitter.NewInMemoryReceiverRegistrationStore()
	legacy := transmitter.NewReceiverRegistration("legacy")
	legacy.Profile = ssf.ProfileSSECAEP
	// and one that is registered as a receiver of SSF 1.0
	for _, registration := range []*transmitter.ReceiverRegistration{legacy, transmitter.NewReceiverRegistration("registered")} {
		if err := store.Save(ctx, tenantIssuer, registration); err != nil {
			t.Fatal(err)
		}
	}
	settings := transmitter.NewSettings(tenantIssuer)
	settings.Profiles = profiles
	p := &profiled{t: t, pusher: &recordingPusher{}}
	var err error
	// the pushes run on the goroutine that publishes
	if p.transmitter, err = transmitter.New(settings, signer(t), transmitter.Options{ReceiverRegistrations: store, Pusher: p.pusher,
		Execute: func(tick func()) { tick() }}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.transmitter.Stop(ctx) })
	names := []string{"legacy", "current", "registered"}
	receivers := make([]transmitter.ReceiverAuthenticator, 0, len(names))
	for _, name := range names {
		receiver, err := transmitter.NewFixedTokenAuthenticator(name, name, transmitter.AccessManage)
		if err != nil {
			t.Fatal(err)
		}
		receivers = append(receivers, receiver)
	}
	if p.endpoints, err = transmitter.NewEndpointsOf(p.transmitter, transmitter.AnyOf(receivers...)); err != nil {
		t.Fatal(err)
	}
	return p
}

func (p *profiled) call(method, path, receiver string, body any) response {
	p.t.Helper()
	return callHandler(p.t, p.endpoints, method, tenantIssuer+path, "Bearer "+receiver, body)
}

// poll are the claims of the SETs a receiver gets when it polls, in no order.
func (p *profiled) poll(receiver string, stream ssf.Claims) []ssf.Claims {
	p.t.Helper()
	polled := p.call("POST", "/poll/"+stream["stream_id"].(string), receiver, ssf.Claims{})
	if polled.status != 200 {
		p.t.Fatalf("%d %s", polled.status, polled.body)
	}
	fetched := polled.json(p.t)["sets"].(map[string]any)
	sets := make([]ssf.Claims, 0, len(fetched))
	for _, set := range fetched {
		sets = append(sets, claimsOf(p.t, set.(string)))
	}
	return sets
}

// eventOf is the event of a type among SETs, with the SET it is in.
func eventOf(t *testing.T, sets []ssf.Claims, eventType string) (set, event ssf.Claims) {
	t.Helper()
	for _, candidate := range sets {
		if found, ok := ssf.ObjectMember(candidate, "events")[eventtypes.Resolve(eventType)].(map[string]any); ok {
			return candidate, found
		}
	}
	t.Fatalf("no %s among %v", eventType, sets)
	return nil, nil
}

func legacyDelivery(method ssf.DeliveryMethod) ssf.Claims {
	return ssf.Claims{"delivery": map[string]any{"method": method.LegacyURI()}}
}

func TestTransmitterThatDoesNotSpeakTheLegacyProfileHasNothingOfIt(t *testing.T) {
	current := speaking(t, ssf.ProfileSSF1_0)
	if answer := callHandler(t, current.endpoints, "GET", legacyMetadataURL, "", nil); answer.status != 404 {
		t.Fatalf("%d %s", answer.status, answer.body)
	}
	if current.transmitter.SSEMetadata() != nil {
		t.Fatal("legacy metadata of a transmitter that does not speak the profile")
	}
	// the metadata of SSF 1.0 is there
	if answer := callHandler(t, current.endpoints, "GET", currentMetadataURL, "", nil); answer.status != 200 {
		t.Fatalf("%d %s", answer.status, answer.body)
	}
	// also not for a receiver that is registered with it
	if refused := current.call("POST", "/streams", "legacy", legacyDelivery(ssf.Poll)); refused.status != 400 {
		t.Fatalf("%d %s", refused.status, refused.body)
	}
	// and settings that name no profile are settings of SSF 1.0
	unnamed := speaking(t)
	if unnamed.transmitter.SSEMetadata() != nil || !unnamed.transmitter.Settings().Speaks(ssf.ProfileSSF1_0) ||
		unnamed.transmitter.Settings().Speaks(ssf.ProfileSSECAEP) {
		t.Fatalf("%v", unnamed.transmitter.Settings().Profiles)
	}
	settings := transmitter.NewSettings(tenantIssuer)
	settings.Profiles = []ssf.Profile{ssf.Profile(7)}
	if err := settings.Validate(); err == nil {
		t.Fatal("a profile that is none is taken")
	}
}

func TestReceiverOfSSFDoesNotGetTheNamesOfTheDrafts(t *testing.T) {
	both := speaking(t, ssf.ProfileSSF1_0, ssf.ProfileSSECAEP)
	// neither one that is not registered nor one that is registered with SSF 1.0
	for _, receiver := range []string{"current", "registered"} {
		refused := both.call("POST", "/streams", receiver, legacyDelivery(ssf.Poll))
		if refused.status != 400 || !strings.Contains(refused.body, "urn:ietf:rfc:8936") {
			t.Fatalf("%s: %d %s", receiver, refused.status, refused.body)
		}
	}
}

func TestLegacyMetadataIsTheMetadataWithoutWhatTheDraftsDidNotHave(t *testing.T) {
	both := speaking(t, ssf.ProfileSSF1_0, ssf.ProfileSSECAEP)
	answer := callHandler(t, both.endpoints, "GET", legacyMetadataURL, "", nil)
	if answer.status != 200 {
		t.Fatalf("%d %s", answer.status, answer.body)
	}
	legacy := answer.json(t)
	for _, member := range []string{"spec_version", "status_endpoint", "authorization_schemes", "default_subjects"} {
		if _, there := legacy[member]; there {
			t.Fatalf("%s in %v", member, legacy)
		}
	}
	for member, expected := range map[string]any{"issuer": tenantIssuer, "jwks_uri": tenantIssuer + "/jwks",
		"configuration_endpoint": tenantIssuer + "/streams", "verification_endpoint": tenantIssuer + "/verify",
		"delivery_methods_supported": []any{"https://schemas.openid.net/secevent/risc/delivery-method/push",
			"https://schemas.openid.net/secevent/risc/delivery-method/poll"}} {
		if !reflect.DeepEqual(legacy[member], expected) {
			t.Fatalf("%s is %v", member, legacy[member])
		}
	}
	// it is asked for with GET, as the other
	if answer := callHandler(t, both.endpoints, "POST", legacyMetadataURL, "", nil); answer.status != 405 {
		t.Fatalf("%d", answer.status)
	}
	// and the metadata of SSF 1.0 is what it was
	current := callHandler(t, both.endpoints, "GET", currentMetadataURL, "", nil).json(t)
	for _, member := range []string{"spec_version", "status_endpoint", "authorization_schemes", "default_subjects"} {
		if _, there := current[member]; !there {
			t.Fatalf("no %s in %v", member, current)
		}
	}
	if !reflect.DeepEqual(current["delivery_methods_supported"], []any{"urn:ietf:rfc:8935", "urn:ietf:rfc:8936"}) {
		t.Fatalf("%v", current["delivery_methods_supported"])
	}
}

func TestLegacyReceiverGetsItsStreamAndItsSETsInTheShapeOfTheDrafts(t *testing.T) {
	both := speaking(t, ssf.ProfileSSF1_0, ssf.ProfileSSECAEP)
	// a receiver of the drafts sends what it thinks is its to say; iss and aud are the
	// transmitter's all the same
	created := both.call("POST", "/streams", "legacy", ssf.Claims{"iss": "https://somebody.example", "aud": "somebody", "format": "iss_sub",
		"delivery": map[string]any{"method": ssf.Poll.LegacyURI()}})
	if created.status != 201 {
		t.Fatalf("%d %s", created.status, created.body)
	}
	legacyStream := created.json(t)
	if legacyStream["iss"] != tenantIssuer || !reflect.DeepEqual(ssf.Audiences(legacyStream["aud"]), []string{"legacy"}) {
		t.Fatalf("%v", legacyStream)
	}
	// the name it used is the name it gets back
	if method := ssf.ObjectMember(legacyStream, "delivery")["method"]; method != ssf.Poll.LegacyURI() {
		t.Fatalf("the method is %v", method)
	}
	currentStream := both.call("POST", "/streams", "current", ssf.Claims{"delivery": map[string]any{"method": ssf.PollURI}}).json(t)

	userAndSession := ssf.Complex(ssf.IssSub("https://idp.example", "alice"), ssf.Opaque("sid-1"))
	if _, err := both.transmitter.Publish(ctx, ssf.NewGenericEvent("CaepSessionRevoked", ssf.Claims{"event_timestamp": 1798000000}), userAndSession); err != nil {
		t.Fatal(err)
	}
	if _, err := both.transmitter.Publish(ctx, ssf.NewGenericEvent("CaepCredentialChange",
		ssf.Claims{"credential_type": "password", "change_type": "update"}), ssf.Email("alice@example.com")); err != nil {
		t.Fatal(err)
	}

	legacy := both.poll("legacy", legacyStream)
	if len(legacy) != 2 {
		t.Fatalf("%d SETs", len(legacy))
	}
	for _, set := range legacy {
		_, subID := set["sub_id"]
		_, txn := set["txn"]
		if subID || txn || set["iss"] != tenantIssuer || set["jti"] == nil || set["aud"] != "legacy" {
			t.Fatalf("%v", set)
		}
	}
	_, revoked := eventOf(t, legacy, "CaepSessionRevoked")
	if timestamp, _ := ssf.Int64(revoked["event_timestamp"]); timestamp != 1798000000 {
		t.Fatalf("%v", revoked)
	}
	// the members of a complex subject, side by side
	subject := ssf.ObjectMember(revoked, "subject")
	if len(subject) != 2 || !reflect.DeepEqual(subject["session"], map[string]any{"format": "opaque", "id": "sid-1"}) || subject["user"] == nil {
		t.Fatalf("%v", subject)
	}
	_, changed := eventOf(t, legacy, "CaepCredentialChange")
	// a simple subject is the user
	if subject := ssf.ObjectMember(changed, "subject"); changed["credential_type"] != "password" || len(subject) != 1 ||
		!reflect.DeepEqual(subject["user"], map[string]any{"format": "email", "email": "alice@example.com"}) {
		t.Fatalf("%v", changed)
	}

	// the receiver of SSF 1.0 got the same events as SSF 1.0 has them
	current := both.poll("current", currentStream)
	if len(current) != 2 {
		t.Fatalf("%d SETs", len(current))
	}
	set, event := eventOf(t, current, "CaepSessionRevoked")
	if set["sub_id"] == nil || set["txn"] == nil || event["subject"] != nil {
		t.Fatalf("%v", set)
	}
}

func TestLegacyReceiverThatAsksToBePushedToIsPushedTo(t *testing.T) {
	both := speaking(t, ssf.ProfileSSF1_0, ssf.ProfileSSECAEP)
	created := both.call("POST", "/streams", "legacy", ssf.Claims{"delivery": map[string]any{"method": ssf.Push.LegacyURI(),
		"endpoint_url": "https://receiver.example/push"}})
	if created.status != 201 {
		t.Fatalf("%d %s", created.status, created.body)
	}
	stream := created.json(t)
	if method := ssf.ObjectMember(stream, "delivery")["method"]; method != ssf.Push.LegacyURI() {
		t.Fatalf("the method is %v", method)
	}
	kept, err := both.transmitter.Streams().FindEventStream(ctx, stream["stream_id"].(string))
	if err != nil || kept == nil || !kept.IsPush() {
		t.Fatalf("%v %v", kept, err)
	}
	if _, err := both.transmitter.Publish(ctx, ssf.NewGenericEvent("CaepSessionRevoked", ssf.Claims{"event_timestamp": 1798000000}),
		ssf.Email("alice@example.com")); err != nil {
		t.Fatal(err)
	}
	// pushed, not left for a poll nobody makes, and in the shape of the drafts
	pushes := both.pusher.requests()
	if len(pushes) != 1 || pushes[0].Endpoint.String() != "https://receiver.example/push" {
		t.Fatalf("%v", pushes)
	}
	if pushed := claimsOf(t, pushes[0].EncodedSET); pushed["sub_id"] != nil || pushed["txn"] != nil {
		t.Fatalf("%v", pushed)
	}
	if polled := both.call("POST", "/poll/"+stream["stream_id"].(string), "legacy", ssf.Claims{}); polled.status != 404 {
		t.Fatalf("%d %s", polled.status, polled.body)
	}
}

// The configuration names the profiles of the transmitter, and a receiver of the drafts is one
// of a transmitter that speaks them.
func TestProfilesOfATransmitterAreNamedInItsConfiguration(t *testing.T) {
	document := `{"receivers": {"legacy": {"access-token": "t", "profile": "SSE_CAEP"}}`
	assertConfigRefused(t, configured(t, document+`}`).Validate(), "easyssf.transmitter.receivers.legacy.profile: ")
	assertConfigRefused(t, configured(t, document+`, "profiles": []}`).Validate(), "easyssf.transmitter.profiles: The transmitter needs a profile")
	assertConfigRefused(t, configured(t, document+`, "profiles": ["ssf-2-0"]}`).Validate(), "easyssf.transmitter.profiles: must be ssf-1-0 or sse-caep")
	config := configured(t, document+`, "profiles": ["ssf-1-0", "sse-caep"]}`)
	built, err := transmitter.NewFromConfig(ctx, config, withSigner(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { built.Transmitter.Stop(ctx) })
	if built.Transmitter.SSEMetadata() == nil {
		t.Fatal("no legacy metadata")
	}
	if created := callHandler(t, built.Endpoints, "POST", issuer+"/streams", "Bearer t", legacyDelivery(ssf.Poll)); created.status != 201 {
		t.Fatalf("%d %s", created.status, created.body)
	}
}

// The registration of a receiver may say the drafts where the transmitter does not speak them,
// one that is kept in a store and outlives a change of the settings for instance. Its SETs are
// the ones of SSF 1.0: a SET without sub_id is one of the drafts and nothing a transmitter of
// SSF 1.0 sends.
func TestTransmitterThatDoesNotSpeakTheLegacyProfileSendsNoSETInItsShape(t *testing.T) {
	current := speaking(t, ssf.ProfileSSF1_0)
	created := current.call("POST", "/streams", "legacy", ssf.Claims{"delivery": map[string]any{"method": ssf.PollURI}})
	if created.status != 201 {
		t.Fatalf("%d %s", created.status, created.body)
	}
	if _, err := current.transmitter.Publish(ctx, ssf.NewGenericEvent("CaepSessionRevoked", ssf.Claims{"event_timestamp": 1798000000}),
		ssf.Email("alice@example.com")); err != nil {
		t.Fatal(err)
	}
	sets := current.poll("legacy", created.json(t))
	if len(sets) != 1 {
		t.Fatalf("%d SETs", len(sets))
	}
	set, event := eventOf(t, sets, "CaepSessionRevoked")
	if set["sub_id"] == nil || set["txn"] == nil || event["subject"] != nil {
		t.Fatalf("%v", set)
	}
}
