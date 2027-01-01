package ssf_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/ssf/eventtypes"
)

// SsfStreamRequestTests, SsfStreamStatusTests

var pushEndpoint = mustURL("https://receiver.example/push")

func mustURL(value string) *url.URL {
	u, err := url.Parse(value)
	if err != nil {
		panic(err)
	}
	return u
}

func push() ssf.Claims {
	return ssf.Claims{"method": ssf.PushURI, "endpoint_url": pushEndpoint.String()}
}

func keys(claims ssf.Claims) []string {
	names := make([]string, 0, len(claims))
	for name := range claims {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func sameKeys(claims ssf.Claims, names ...string) bool {
	sort.Strings(names)
	return reflect.DeepEqual(keys(claims), names)
}

func assertRefused(t *testing.T, claims ssf.Claims, member string) {
	t.Helper()
	_, err := ssf.ParseStreamRequest(claims)
	var refused *ssf.StreamRequestError
	if !errors.As(err, &refused) || refused.Member != member || !strings.HasPrefix(err.Error(), member+" ") {
		t.Fatalf("%v should be refused for %s: %v", claims, member, err)
	}
}

func TestParseRefusesMembersOfTheWrongType(t *testing.T) {
	assertRefused(t, ssf.Claims{"delivery": "poll"}, "delivery")
	assertRefused(t, ssf.Claims{"delivery": ssf.Claims{}}, "delivery.method")
	assertRefused(t, ssf.Claims{"delivery": ssf.Claims{"method": 8936}}, "delivery.method")
	assertRefused(t, ssf.Claims{"events_requested": "CaepSessionRevoked"}, "events_requested")
	assertRefused(t, ssf.Claims{"events_requested": []any{"CaepSessionRevoked", 1}}, "events_requested")
	assertRefused(t, ssf.Claims{"description": 1}, "description")
}

func TestParseRefusesAPushDeliveryWithoutAnAbsoluteEndpoint(t *testing.T) {
	assertRefused(t, ssf.Claims{"delivery": ssf.Claims{"method": ssf.PushURI}}, "delivery.endpoint_url")
	for _, endpoint := range []any{"", "receiver.example/push", "/push", "https://", "not a url", 1} {
		assertRefused(t, ssf.Claims{"delivery": ssf.Claims{"method": ssf.PushURI, "endpoint_url": endpoint}}, "delivery.endpoint_url")
	}
	assertRefused(t, ssf.Claims{"delivery": ssf.Claims{"method": ssf.PushURI, "endpoint_url": pushEndpoint.String(),
		"authorization_header": []any{"Bearer secret"}}}, "delivery.authorization_header")
}

func TestPropertyTheSpecificationDefinesIsNoAdditionalOne(t *testing.T) {
	var refused *ssf.StreamRequestError
	for _, name := range []string{"stream_id", "iss", "aud", "events_supported", "events_requested", "events_delivered",
		"delivery", "min_verification_interval", "inactivity_timeout", "description", " "} {
		if _, err := ssf.NewStreamRequestBuilder().Property(name, "value").Build(); !errors.As(err, &refused) || refused.Member != name {
			t.Fatalf("%q: %v", name, err)
		}
		if _, err := ssf.PollRequest(nil, "").WithProperty(name, "value"); !errors.As(err, &refused) {
			t.Fatalf("%q: %v", name, err)
		}
	}
	for _, name := range []string{"method", "endpoint_url", "authorization_header", ""} {
		if _, err := ssf.PollDelivery().WithProperty(name, "value"); !errors.As(err, &refused) {
			t.Fatalf("%q: %v", name, err)
		}
	}
}

func TestConfigurationNeedsItsStreamAndIssuer(t *testing.T) {
	request := ssf.PollRequest(nil, "")
	if _, err := ssf.NewStreamConfigurationBuilder(request).Issuer("https://transmitter.example").Build(); err == nil {
		t.Fatal("no stream id")
	}
	if _, err := ssf.NewStreamConfigurationBuilder(request).StreamID("stream-1").Build(); err == nil {
		t.Fatal("no issuer")
	}
}

func TestStreamDoesNotSatisfyARequestThatDiffers(t *testing.T) {
	stream := ssf.NewStreamConfiguration(ssf.Claims{"delivery": push(),
		"events_requested": []any{eventtypes.CaepSessionRevoked}, "description": "first"})
	other := mustURL("https://other.example/push")
	for name, request := range map[string]*ssf.StreamRequest{
		"polled":         ssf.PollRequest([]string{"CaepSessionRevoked"}, ""),
		"other endpoint": ssf.PushRequest(other, "", []string{"CaepSessionRevoked"}, ""),
		"other events":   ssf.PushRequest(pushEndpoint, "", []string{"CaepCredentialChange"}, ""),
		// the transmitter does not say which header it sends
		"header": ssf.PushRequest(pushEndpoint, "Bearer secret", []string{"CaepSessionRevoked"}, ""),
	} {
		if stream.Satisfies(request) {
			t.Fatalf("%s: %v", name, request)
		}
	}
	if ssf.NewStreamConfiguration(nil).Satisfies(ssf.PollRequest(nil, "")) {
		t.Fatal("a configuration without delivery is not polled")
	}
	// or sends another one than the receiver asks for, of the same length or not
	withHeader := push()
	withHeader["authorization_header"] = "Bearer secret"
	authorized := ssf.NewStreamConfiguration(ssf.Claims{"delivery": withHeader, "events_requested": []any{eventtypes.CaepSessionRevoked}})
	for _, other := range []string{"Bearer secreT", "Bearer secret2", "Bearer", "Bearer s\u00e9cret"} {
		if authorized.Satisfies(ssf.PushRequest(pushEndpoint, other, []string{"CaepSessionRevoked"}, "")) {
			t.Fatalf("satisfied with %q", other)
		}
	}
	if !authorized.Satisfies(ssf.PushRequest(pushEndpoint, "Bearer secret", []string{"CaepSessionRevoked"}, "")) {
		t.Fatal("not satisfied with the header it has")
	}
}

func TestStreamDoesNotSatisfyARequestWithOtherAdditionalProperties(t *testing.T) {
	delivery := push()
	delivery["https://vendor.example/batch"] = json.Number("10")
	stream := ssf.NewStreamConfiguration(ssf.Claims{"delivery": delivery, "events_requested": []any{},
		"https://vendor.example/priority": "high",
		"https://vendor.example/options":  ssf.Claims{"retries": float64(3), "regions": []any{"eu", "us"}}})
	request := ssf.PushRequest(pushEndpoint, "", nil, "")
	with := func(request *ssf.StreamRequest, name string, value any) *ssf.StreamRequest {
		t.Helper()
		changed, err := request.WithProperty(name, value)
		if err != nil {
			t.Fatal(err)
		}
		return changed
	}
	delivered := func(name string, value any) *ssf.StreamRequest {
		t.Helper()
		delivery, err := ssf.PushDelivery(pushEndpoint).WithProperty(name, value)
		if err != nil {
			t.Fatal(err)
		}
		return ssf.NewStreamRequestBuilder().Delivery(delivery).MustBuild()
	}
	for name, differs := range map[string]*ssf.StreamRequest{
		"another value": with(request, "https://vendor.example/priority", "low"),
		// one the transmitter does not return may be another than the one it has
		"not returned":     with(request, "https://vendor.example/unknown", "x"),
		"nested number":    with(request, "https://vendor.example/options", ssf.Claims{"retries": 4, "regions": []string{"eu", "us"}}),
		"order of a list":  with(request, "https://vendor.example/options", ssf.Claims{"retries": 3, "regions": []string{"us", "eu"}}),
		"delivery value":   delivered("https://vendor.example/batch", 20),
		"delivery unknown": delivered("https://vendor.example/unknown", true),
	} {
		if stream.Satisfies(differs) {
			t.Fatalf("%s: %v", name, differs.Claims())
		}
	}
	// as they are, whatever type a number was read as
	same := with(with(request, "https://vendor.example/priority", "high"),
		"https://vendor.example/options", ssf.Claims{"retries": 3, "regions": []string{"eu", "us"}})
	if !stream.Satisfies(same) || !stream.Satisfies(delivered("https://vendor.example/batch", 10.0)) {
		t.Fatal("the same properties")
	}
}

func TestTransmitterSuppliedMembersOfAnUpdateHaveToMatch(t *testing.T) {
	stream := ssf.NewStreamConfigurationBuilder(ssf.PollRequest(nil, "")).StreamID("stream-1").
		Issuer("https://transmitter.example").Audience("https://receiver.example").EventsSupported("CaepSessionRevoked").MustBuild()
	for member, claims := range map[string]ssf.Claims{
		"iss":              {"iss": "https://other.example"},
		"aud":              {"aud": "https://other.example"},
		"events_supported": {"events_supported": []any{}},
		"events_delivered": {"events_delivered": []any{"x"}},
	} {
		if mismatch := stream.MismatchOfTransmitterSupplied(claims); mismatch != member {
			t.Fatalf("%s: %q", member, mismatch)
		}
	}
	for name, claims := range map[string]ssf.Claims{
		"its own":         stream.Claims(),
		"aud as a string": {"aud": "https://receiver.example"},
		"description":     {"description": "other"},
	} {
		if mismatch := stream.MismatchOfTransmitterSupplied(claims); mismatch != "" {
			t.Fatalf("%s: %q", name, mismatch)
		}
	}
}

func TestParseDoesNotLookAtWhatTheTransmitterSupplies(t *testing.T) {
	request, err := ssf.ParseStreamRequest(ssf.Claims{"stream_id": 1, "iss": []any{}, "events_delivered": "all", "delivery": push()})
	if err != nil || !sameKeys(request.Claims(), "delivery") {
		t.Fatalf("%v %v", request, err)
	}
}

func TestParseKeepsADeliveryMethodItDoesNotKnow(t *testing.T) {
	request, err := ssf.ParseStreamRequest(ssf.Claims{"delivery": ssf.Claims{"method": "urn:example:other"}})
	if err != nil {
		t.Fatal(err)
	}
	delivery := request.Delivery()
	if _, known := delivery.DeliveryMethod(); delivery.Method() != "urn:example:other" || known || delivery.IsPush() || delivery.IsPoll() {
		t.Fatalf("%v", delivery)
	}
}

func TestWhatIsNotNamedIsNotTheSameAsEmpty(t *testing.T) {
	empty, err := ssf.ParseStreamRequest(ssf.Claims{})
	if err != nil {
		t.Fatal(err)
	}
	_, eventsNamed := empty.EventsRequested()
	_, descriptionNamed := empty.Description()
	if empty.Delivery() != nil || eventsNamed || descriptionNamed || len(empty.Claims()) != 0 {
		t.Fatalf("%v", empty.Claims())
	}
	none, err := ssf.ParseStreamRequest(ssf.Claims{"events_requested": []any{}})
	if err != nil {
		t.Fatal(err)
	}
	if events, named := none.EventsRequested(); !named || len(events) != 0 || !sameKeys(none.Claims(), "events_requested") {
		t.Fatalf("%v", none.Claims())
	}
	if empty.Equal(none) {
		t.Fatal("asking for no events is not the same as not saying")
	}
}

func TestFactoriesBuildWhatAReceiverSends(t *testing.T) {
	request := ssf.PushRequest(pushEndpoint, "Bearer secret", []string{"CaepSessionRevoked", eventtypes.CaepSessionRevoked}, "test")
	delivery := push()
	delivery["authorization_header"] = "Bearer secret"
	want := ssf.Claims{"delivery": delivery, "events_requested": []any{eventtypes.CaepSessionRevoked}, "description": "test"}
	if !reflect.DeepEqual(request.Claims(), want) {
		t.Fatalf("%v", request.Claims())
	}
	if parsed, err := ssf.ParseStreamRequest(request.Claims()); err != nil || !parsed.Equal(request) {
		t.Fatalf("%v %v", parsed, err)
	}
	poll := ssf.PollRequest([]string{"RiscAccountDisabled"}, "")
	want = ssf.Claims{"delivery": ssf.Claims{"method": ssf.PollURI}, "events_requested": []any{eventtypes.RiscAccountDisabled}}
	if !reflect.DeepEqual(poll.Claims(), want) {
		t.Fatalf("%v", poll.Claims())
	}
	// what 0.9.0 called a stream configuration is the same request
	if !reflect.DeepEqual(ssf.PushStream(pushEndpoint, "Bearer secret", []string{"CaepSessionRevoked"}, "test").Claims(), request.Claims()) || //nolint:staticcheck // SA1019: the deprecated factory is what is tested
		!reflect.DeepEqual(ssf.PollStream([]string{"RiscAccountDisabled"}, "").Claims(), poll.Claims()) { //nolint:staticcheck // SA1019: as above
		t.Fatal("the deprecated factories")
	}
}

func TestMergeReplacesOnlyWhatTheChangesName(t *testing.T) {
	current := ssf.PushRequest(pushEndpoint, "Bearer secret", []string{"CaepSessionRevoked"}, "first")
	described := current.Merge(ssf.NewStreamRequestBuilder().Description("second").MustBuild())
	events, _ := described.EventsRequested()
	if description, _ := described.Description(); description != "second" || !described.Delivery().Equal(current.Delivery()) ||
		!reflect.DeepEqual(events, []string{eventtypes.CaepSessionRevoked}) {
		t.Fatalf("%v", described)
	}
	// the delivery is replaced as a whole: the header does not survive a new one
	polled := current.Merge(ssf.NewStreamRequestBuilder().Delivery(ssf.PollDelivery()).MustBuild())
	if description, _ := polled.Description(); polled.Delivery().AuthorizationHeader() != "" || description != "first" {
		t.Fatalf("%v", polled)
	}
	if !current.Merge(nil).Equal(current) {
		t.Fatal("no changes")
	}
}

// What a transmitter defines for itself: sent as it is, with the request and with its delivery,
// and not read from what a peer sent.
func TestAdditionalPropertiesAreSentAsTheyAre(t *testing.T) {
	delivery, err := ssf.PushDelivery(pushEndpoint).WithProperty("https://vendor.example/batch", 10)
	if err != nil {
		t.Fatal(err)
	}
	request, err := ssf.NewStreamRequestBuilder().Delivery(delivery).EventsRequested("CaepSessionRevoked").
		Property("https://vendor.example/priority", "high").
		Property("https://vendor.example/labels", []string{"a", "b"}).Build()
	if err != nil {
		t.Fatal(err)
	}
	if !sameKeys(request.AdditionalProperties(), "https://vendor.example/priority", "https://vendor.example/labels") {
		t.Fatalf("%v", request.AdditionalProperties())
	}
	claims := request.Claims()
	if claims["https://vendor.example/priority"] != "high" || !reflect.DeepEqual(claims["https://vendor.example/labels"], []string{"a", "b"}) ||
		!sameKeys(claims, "delivery", "events_requested", "https://vendor.example/priority", "https://vendor.example/labels") {
		t.Fatalf("%v", claims)
	}
	if !reflect.DeepEqual(claims["delivery"], ssf.Claims{"method": ssf.PushURI, "endpoint_url": pushEndpoint.String(), "https://vendor.example/batch": 10}) {
		t.Fatalf("%v", claims["delivery"])
	}
	// taken out again, and added to a request a factory made
	without, _ := request.WithProperty("https://vendor.example/priority", nil)
	if !sameKeys(without.AdditionalProperties(), "https://vendor.example/labels") || len(request.AdditionalProperties()) != 2 {
		t.Fatalf("%v", without.AdditionalProperties())
	}
	low, _ := ssf.PollRequest([]string{"CaepSessionRevoked"}, "").WithProperty("https://vendor.example/priority", "low")
	if low.Claims()["https://vendor.example/priority"] != "low" || low.Claims()["events_requested"] == nil {
		t.Fatalf("%v", low.Claims())
	}
	once, _ := ssf.PollDelivery().WithProperty("x", 1)
	if gone, _ := once.WithProperty("x", nil); !gone.Equal(ssf.PollDelivery()) || once.Equal(ssf.PollDelivery()) {
		t.Fatal("a property of the delivery taken out again")
	}
	// an update changes the ones it names
	merged := request.Merge(ssf.NewStreamRequestBuilder().Property("https://vendor.example/priority", "low").MustBuild())
	if properties := merged.AdditionalProperties(); properties["https://vendor.example/priority"] != "low" || properties["https://vendor.example/labels"] == nil {
		t.Fatalf("%v", merged.AdditionalProperties())
	}
	// what a peer sent is read without them
	parsed, err := ssf.ParseStreamRequest(claims)
	if err != nil || len(parsed.AdditionalProperties()) != 0 || len(ssf.StreamRequestFrom(claims).AdditionalProperties()) != 0 ||
		len(ssf.StreamDeliveryFrom(claims["delivery"]).AdditionalProperties()) != 0 {
		t.Fatalf("%v %v", parsed, err)
	}
	// their values may be secrets
	if text := request.String(); !strings.Contains(text, "https://vendor.example/priority") || strings.Contains(text, "high") {
		t.Fatal(text)
	}
}

func TestAuthorizationHeaderIsNotPrinted(t *testing.T) {
	request := ssf.PushRequest(pushEndpoint, "Bearer secret", nil, "")
	if text := request.String(); strings.Contains(text, "secret") || !strings.Contains(text, "(set)") {
		t.Fatal(text)
	}
	if text := request.Delivery().String(); strings.Contains(text, "secret") {
		t.Fatal(text)
	}
	if text := ssf.NewStreamConfiguration(request.Claims()).String(); strings.Contains(text, "secret") {
		t.Fatal(text)
	}
}

func TestConfigurationIsBuiltFromTheRequestAndLeavesTheHeaderOut(t *testing.T) {
	request := ssf.PushRequest(pushEndpoint, "Bearer secret", []string{"CaepSessionRevoked", "https://example.com/unknown"}, "test")
	configuration, err := ssf.NewStreamConfigurationBuilder(request).StreamID("stream-1").Issuer("https://transmitter.example").
		Audience("https://receiver.example").EventsSupported("CaepSessionRevoked", "CaepCredentialChange").
		MinVerificationInterval(30 * time.Second).Build()
	if err != nil {
		t.Fatal(err)
	}
	if !sameKeys(configuration.Claims(), "stream_id", "iss", "aud", "delivery", "events_supported", "events_requested",
		"events_delivered", "description", "min_verification_interval") {
		t.Fatalf("%v", keys(configuration.Claims()))
	}
	if configuration.StreamID() != "stream-1" || !configuration.Delivery().Equal(ssf.PushDelivery(pushEndpoint)) ||
		!reflect.DeepEqual(configuration.Audience(), []string{"https://receiver.example"}) {
		t.Fatalf("%v", configuration)
	}
	if !reflect.DeepEqual(configuration.EventsRequested(), []string{eventtypes.CaepSessionRevoked, "https://example.com/unknown"}) ||
		!reflect.DeepEqual(configuration.EventsDelivered(), []string{eventtypes.CaepSessionRevoked}) {
		t.Fatalf("%v", configuration.Claims())
	}
	interval, hasInterval := configuration.MinVerificationInterval()
	if _, hasTimeout := configuration.InactivityTimeout(); interval != 30*time.Second || !hasInterval || hasTimeout {
		t.Fatalf("%v", configuration.Claims())
	}
	// the request read back is the one of the receiver, but for the header
	events, _ := request.EventsRequested()
	if !configuration.Request().Equal(ssf.PushRequest(pushEndpoint, "", events, "test")) {
		t.Fatalf("%v", configuration.Request())
	}
	// and what a transmitter writes is what a receiver reads, through JSON
	encoded, _ := json.Marshal(configuration.Claims())
	decoded, _ := ssf.ParseClaims(encoded)
	read := ssf.NewStreamConfiguration(decoded)
	interval, _ = read.MinVerificationInterval()
	if !read.Satisfies(configuration.Request()) || interval != 30*time.Second {
		t.Fatalf("%s", encoded)
	}
}

func TestStreamWithoutRequestedEventsDeliversWhatIsSupportedAndIsPolled(t *testing.T) {
	configuration := ssf.NewStreamConfigurationBuilder(ssf.NewStreamRequestBuilder().MustBuild()).StreamID("stream-1").
		Issuer("https://transmitter.example").EventsSupported("CaepSessionRevoked").MustBuild()
	claims := configuration.Claims()
	if claims["events_requested"] != nil || claims["description"] != nil ||
		!reflect.DeepEqual(configuration.EventsDelivered(), []string{eventtypes.CaepSessionRevoked}) ||
		!configuration.Delivery().Equal(ssf.PollDelivery()) {
		t.Fatalf("%v", claims)
	}
	if nothing := ssf.NewStreamConfigurationBuilder(nil).StreamID("s").Issuer("i").MustBuild(); !nothing.Delivery().IsPoll() {
		t.Fatal("a request that names nothing")
	}
}

func TestStreamSatisfiesARequestForWhatItIs(t *testing.T) {
	delivery := push()
	delivery["authorization_header"] = "Bearer secret"
	stream := ssf.NewStreamConfiguration(ssf.Claims{"delivery": delivery,
		"events_requested": []any{eventtypes.CaepSessionRevoked}, "description": "first"})
	if !stream.Satisfies(ssf.PushRequest(pushEndpoint, "Bearer secret", []string{"CaepSessionRevoked"}, "other")) ||
		!stream.Satisfies(ssf.PushRequest(pushEndpoint, "", []string{"CaepSessionRevoked"}, "")) {
		t.Fatal("the same stream")
	}
	// what the request does not name is not compared
	if !stream.Satisfies(ssf.NewStreamRequestBuilder().MustBuild()) || !stream.Satisfies(nil) {
		t.Fatal("a request that names nothing")
	}
	// the poll endpoint is the transmitter's
	polled := ssf.NewStreamConfiguration(ssf.Claims{"events_requested": []any{},
		"delivery": ssf.Claims{"method": ssf.PollURI, "endpoint_url": "https://transmitter.example/poll/1"}})
	if !polled.Satisfies(ssf.PollRequest(nil, "")) {
		t.Fatal("polled")
	}
}

func TestLenientReadingLeavesOutWhatItCannotRead(t *testing.T) {
	stream := ssf.NewStreamConfiguration(ssf.Claims{"delivery": ssf.Claims{"method": ssf.PushURI, "endpoint_url": "://not a url"},
		"events_requested": "CaepSessionRevoked", "min_verification_interval": "soon"})
	_, hasInterval := stream.MinVerificationInterval()
	if stream.DeliveryMethodURI() != ssf.PushURI || stream.DeliveryEndpointURL() != nil || stream.Delivery().EndpointURL() != nil ||
		len(stream.EventsRequested()) != 0 || hasInterval {
		t.Fatalf("%v", stream)
	}
	if _, named := stream.Request().EventsRequested(); named {
		t.Fatal("events that cannot be read are not named")
	}
	if ssf.NewStreamConfiguration(ssf.Claims{"delivery": "poll"}).Delivery() != nil || len(ssf.NewStreamConfiguration(nil).Request().Claims()) != 0 {
		t.Fatal("no delivery")
	}
	if ssf.NewStreamDelivery(" ", nil, "") != nil || ssf.StreamDeliveryFrom(nil) != nil {
		t.Fatal("a delivery has a method")
	}
}

func TestDeliveryMethodsOfTheDraftsAreRecognised(t *testing.T) {
	for uri, want := range map[string]ssf.DeliveryMethod{ssf.PushURI: ssf.Push, ssf.PollURI: ssf.Poll,
		ssf.Push.LegacyURI(): ssf.Push, ssf.Poll.LegacyURI(): ssf.Poll} {
		if method, ok := ssf.DeliveryMethodFromURI(uri); !ok || method != want {
			t.Fatalf("%s: %v", uri, method)
		}
	}
	if _, ok := ssf.DeliveryMethodFromURI("urn:example:other"); ok {
		t.Fatal("neither")
	}
	legacy := ssf.NewStreamConfiguration(ssf.Claims{"delivery": ssf.Claims{"method": ssf.LegacyPollURI}}).Delivery()
	if !legacy.IsPoll() || legacy.IsPush() || !legacy.HasLegacyMethod() || ssf.PollDelivery().HasLegacyMethod() {
		t.Fatalf("%v", legacy)
	}
	// the same way is the same name of it
	if legacy.HasSameTargetAs(ssf.PollDelivery()) || !legacy.HasSameTargetAs(legacy) || legacy.HasSameTargetAs(nil) {
		t.Fatal("target")
	}
	if ssf.ProfileSSF1_0.String() != "SSF_1_0" || ssf.ProfileSSECAEP.String() != "SSE_CAEP" {
		t.Fatal("profiles")
	}
}

func TestStatusThatIsNoneOfTheSpecificationHasNoState(t *testing.T) {
	for _, status := range []string{"suspended", "ENABLED", ""} {
		unknown := &ssf.StreamStatus{StreamID: "stream-1", Status: status}
		if unknown.State() != "" || unknown.IsEnabled() || unknown.IsPaused() || unknown.IsDisabled() || unknown.Status != status {
			t.Fatalf("%q", status)
		}
	}
}

func TestStatusOfTheSpecificationIsItsState(t *testing.T) {
	enabled := &ssf.StreamStatus{StreamID: "stream-1", Status: ssf.StreamEnabled}
	paused := &ssf.StreamStatus{StreamID: "stream-1", Status: "paused", Reason: "maintenance"}
	disabled := &ssf.StreamStatus{StreamID: "stream-1", Status: ssf.StreamDisabled}
	if enabled.State() != ssf.StateEnabled || !enabled.IsEnabled() || enabled.IsPaused() ||
		paused.State() != ssf.StatePaused || !paused.IsPaused() || !disabled.IsDisabled() || disabled.IsEnabled() {
		t.Fatal("states")
	}
	if !reflect.DeepEqual(ssf.StreamStates, []ssf.StreamState{"enabled", "paused", "disabled"}) || ssf.StatePaused.String() != ssf.StreamPaused {
		t.Fatalf("%v", ssf.StreamStates)
	}
}

func TestStatusIsReadFromTheMembersOfAResponseAndWrittenBack(t *testing.T) {
	claims := ssf.Claims{"stream_id": "stream-1", "status": "paused", "reason": "maintenance"}
	status := ssf.StreamStatusFrom(claims)
	if status.StreamID != "stream-1" || !status.IsPaused() || status.Reason != "maintenance" || !reflect.DeepEqual(status.Claims(), claims) {
		t.Fatalf("%v", status)
	}
	// a member of another type reads as absent, and no reason is not written
	lenient := ssf.StreamStatusFrom(ssf.Claims{"stream_id": 7, "status": "enabled", "reason": false})
	if lenient.StreamID != "" || !lenient.IsEnabled() || !sameKeys(lenient.Claims(), "stream_id", "status") {
		t.Fatalf("%v", lenient)
	}
	if ssf.StreamStatusFrom(nil) != nil {
		t.Fatal("no members, no status")
	}
}

func TestPropertyThatIsNullIsOneThatIsNotAskedFor(t *testing.T) {
	// of a delivery
	delivery, err := ssf.PollDelivery().WithProperty("other", "value")
	if err != nil {
		t.Fatal(err)
	}
	without, err := delivery.WithProperty("other", nil)
	if err != nil || len(without.AdditionalProperties()) != 0 {
		t.Fatalf("%v %v", without.AdditionalProperties(), err)
	}
	if never, _ := ssf.PollDelivery().WithProperty("option", nil); len(never.AdditionalProperties()) != 0 {
		t.Fatalf("%v", never.AdditionalProperties())
	}
	// and of a stream
	request, err := ssf.NewStreamRequestBuilder().Property("https://vendor.example/option", nil).Build()
	if err != nil || len(request.AdditionalProperties()) != 0 {
		t.Fatalf("%v %v", request.AdditionalProperties(), err)
	}
	// so a transmitter that leaves it out has what was asked for
	asked := ssf.NewStreamRequestBuilder().Delivery(without).MustBuild()
	if !ssf.NewStreamConfiguration(ssf.Claims{"delivery": map[string]any{"method": ssf.PollURI}}).Satisfies(asked) {
		t.Fatal("a stream without the property satisfies a request that took it out")
	}
	// and one that returns null for a value that was asked for has not
	asked = ssf.NewStreamRequestBuilder().Delivery(delivery).MustBuild()
	returned := ssf.Claims{"delivery": map[string]any{"method": ssf.PollURI, "other": nil}}
	if ssf.NewStreamConfiguration(returned).Satisfies(asked) {
		t.Fatal("null is another value than the one that was asked for")
	}
}

func TestPushDeliveryNeedsAnEndpointAlsoUnderTheNameTheDraftsHadForIt(t *testing.T) {
	for _, method := range []string{ssf.PushURI, ssf.LegacyPushURI} {
		var refused *ssf.StreamRequestError
		if _, err := ssf.ParseStreamDelivery(map[string]any{"method": method}); !errors.As(err, &refused) || refused.Member != "delivery.endpoint_url" {
			t.Fatalf("%s: %v", method, err)
		}
	}
	// which a receiver that polls does not name
	if polled, err := ssf.ParseStreamDelivery(map[string]any{"method": ssf.LegacyPollURI}); err != nil || polled.IsPush() {
		t.Fatalf("%v %v", polled, err)
	}
}

func TestNameOfAnEventFamilyAsksForAllItsEventTypesAndIsNoEventTypeFromAPeer(t *testing.T) {
	// what an application asks for
	request, err := ssf.NewStreamRequestBuilder().EventsRequested("risc", "CaepSessionRevoked").Build()
	if err != nil {
		t.Fatal(err)
	}
	requested, _ := request.EventsRequested()
	risc := eventtypes.OfFamily(eventtypes.RISC)
	if len(requested) != len(risc)+1 || !reflect.DeepEqual(requested[:len(risc)], risc) || requested[len(risc)] != eventtypes.CaepSessionRevoked {
		t.Fatalf("%v", requested)
	}
	if polled, _ := ssf.PollRequest([]string{"risc", "CaepSessionRevoked"}, "").EventsRequested(); !reflect.DeepEqual(polled, requested) {
		t.Fatalf("%v", polled)
	}
	// what a peer sent is event types: the name of a family is not expanded
	claims := ssf.Claims{"delivery": ssf.Claims{"method": ssf.PollURI}, "events_requested": []any{"risc", "CaepSessionRevoked"}}
	sent := []string{"risc", eventtypes.CaepSessionRevoked}
	parsed, err := ssf.ParseStreamRequest(claims)
	if err != nil {
		t.Fatal(err)
	}
	if events, _ := parsed.EventsRequested(); !reflect.DeepEqual(events, sent) {
		t.Fatalf("%v", events)
	}
	if events, _ := ssf.StreamRequestFrom(claims).EventsRequested(); !reflect.DeepEqual(events, sent) {
		t.Fatalf("%v", events)
	}
}

func TestFamilyWithoutEventTypesIsAnErrorOfTheBuilderAndAsksForNoneOtherwise(t *testing.T) {
	if _, err := eventtypes.RegisterFamily("stream-empty", "urn:example:stream-empty:"); err != nil {
		t.Fatal(err)
	}
	if _, err := ssf.NewStreamRequestBuilder().EventsRequested("stream-empty", "CaepSessionRevoked").Build(); err == nil || !strings.Contains(err.Error(), "stream-empty") {
		t.Fatalf("%v", err)
	}
	if events, named := ssf.PollRequest([]string{"stream-empty", "CaepSessionRevoked"}, "").EventsRequested(); !named ||
		!reflect.DeepEqual(events, []string{eventtypes.CaepSessionRevoked}) {
		t.Fatalf("%v", events)
	}
}

// A push is authorized with the authorization_header of the stream (SSF 1.0, section 6.1.1). A
// password in the URL of the push endpoint is refused from a receiver, and is no endpoint where
// an application builds the request.
func TestPushEndpointWithUserInformationIsRefused(t *testing.T) {
	var refused *ssf.StreamRequestError
	_, err := ssf.ParseStreamDelivery(map[string]any{"method": ssf.PushURI, "endpoint_url": "https://user:pw0rd@receiver.example/push"})
	if !errors.As(err, &refused) || refused.Member != "delivery.endpoint_url" || !strings.Contains(err.Error(), "user information") || strings.Contains(err.Error(), "pw0rd") {
		t.Fatalf("%v", err)
	}
	withPassword, _ := url.Parse("https://user:pw0rd@receiver.example/push")
	if delivery := ssf.PushDelivery(withPassword); delivery.EndpointURL() != nil || !delivery.IsPush() {
		t.Fatalf("%v", delivery)
	}
	plain, _ := url.Parse("https://receiver.example/push")
	if delivery := ssf.PushDelivery(plain).WithEndpointURL(withPassword); delivery.EndpointURL() != nil {
		t.Fatalf("%v", delivery)
	}
	if request := ssf.PushRequest(withPassword, "Bearer kept", nil, ""); strings.Contains(fmt.Sprint(request.Claims()), "pw0rd") {
		t.Fatalf("%v", request.Claims())
	}
}

func TestConstructedPushDeliveryCannotSendUserInformationInARequest(t *testing.T) {
	endpoint, _ := url.Parse("https://user:push-secret@receiver.example/push")
	_, err := ssf.NewStreamRequestBuilder().Delivery(ssf.NewStreamDelivery(ssf.PushURI, endpoint, "")).Build()
	if err == nil || !strings.Contains(err.Error(), "user information") || strings.Contains(err.Error(), "push-secret") {
		t.Fatalf("%v", err)
	}
	// and what a log has of a delivery is without it
	if shown := ssf.NewStreamDelivery(ssf.PushURI, endpoint, "").String(); strings.Contains(shown, "push-secret") {
		t.Fatal(shown)
	}
}

// A transmitter reads the streams it keeps leniently. One of before user information was
// refused must not keep it from reading the others: its endpoint counts as not named, and the
// rest of the request is read.
func TestEndpointWithUserInformationCountsAsNotNamedWhenReadLeniently(t *testing.T) {
	read := ssf.StreamRequestFrom(ssf.Claims{"delivery": map[string]any{"method": ssf.PushURI,
		"endpoint_url": "https://user:pw0rd@receiver.example/push", "authorization_header": "Bearer kept"}, "description": "from before"})
	delivery := read.Delivery()
	if delivery == nil || !delivery.IsPush() || delivery.EndpointURL() != nil || delivery.AuthorizationHeader() != "Bearer kept" {
		t.Fatalf("%v", delivery)
	}
	if description, named := read.Description(); !named || description != "from before" {
		t.Fatal(description)
	}
	if strings.Contains(fmt.Sprint(read.Claims()), "pw0rd") {
		t.Fatalf("%v", read.Claims())
	}
}
