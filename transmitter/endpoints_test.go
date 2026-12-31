package transmitter_test

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/ssf/eventtypes"
	"github.com/easyssf/easyssf-go/transmitter"
)

// SsfTransmitterEndpointsTests

func TestPathThatHasTheShapeOfAnEndpointMayBeHandled(t *testing.T) {
	for _, path := range []string{"/.well-known/ssf-configuration", "/.well-known/ssf-configuration/tenants/acme", "/jwks", "/tenants/acme/streams",
		"/status", "/subjects/add", "/tenants/acme/subjects/remove", "/verify", "/poll/abc", "/tenants/acme/poll/abc"} {
		if !transmitter.MayHandle(path) {
			t.Fatal(path)
		}
	}
	for _, path := range []string{"", "/", "/.well-known/ssf-configurations", "/streams/more", "/poll", "/polls/abc", "/api/users", "/subjects:add",
		"/subjects%3Aadd"} {
		if transmitter.MayHandle(path) {
			t.Fatal(path)
		}
	}
	if transmitter.MetadataPath("https://idp.example/tenants/acme") != "/.well-known/ssf-configuration/tenants/acme" ||
		transmitter.MetadataPath(issuer) != "/.well-known/ssf-configuration" {
		t.Fatal(transmitter.MetadataPath(issuer))
	}
}

func TestRequestBodyThatIsTooLargeIsRefused(t *testing.T) {
	f := newFixture(t)
	f.endpoints.MaxRequestSize = 64
	if answer := f.call("POST", "/streams", bearer, `{"description": "`+strings.Repeat("x", 64)+`"}`); answer.status != 413 {
		t.Fatalf("%d %s", answer.status, answer.body)
	}
	if answer := f.call("POST", "/streams", bearer, `{"description": "short"}`); answer.status != 201 {
		t.Fatalf("%d %s", answer.status, answer.body)
	}
}

func TestHandlesNothingButTheEndpointsOfAKnownTransmitter(t *testing.T) {
	f := newFixture(t)
	for _, target := range []string{"https://other.example/streams", issuer + "/tenants/acme/streams", issuer + "/api/users", issuer + "/"} {
		if answer := callHandler(t, f.endpoints, "GET", target, bearer, nil); answer.status != 404 {
			t.Fatalf("%s: %d", target, answer.status)
		}
	}
}

// preflight is the request a browser sends before a page of another origin reads a URL.
func (f *fixture) preflight(target string) transmitter.EndpointResponse {
	f.t.Helper()
	return f.endpoints.Handle(ctx, transmitter.EndpointRequest{Method: "OPTIONS", URL: mustURL(f.t, target), Header: http.Header{
		"Origin": {"https://console.example"}, "Access-Control-Request-Method": {"GET"}, "Access-Control-Request-Headers": {"x-requested-with"}}})
}

func corsHeaders(header http.Header) []string {
	var names []string
	for name := range header {
		if strings.HasPrefix(name, "Access-Control-") {
			names = append(names, name)
		}
	}
	return names
}

func TestEndpointsThatNeedCredentialsPermitNoOtherOrigin(t *testing.T) {
	f := newFixture(t)
	streamID := f.createStream(nil)
	for _, path := range []string{"/streams", "/status", "/verify", "/subjects/add", "/subjects/remove", "/poll/" + url.PathEscape(streamID)} {
		preflight := f.preflight(issuer + path)
		if (preflight.Status != 401 && preflight.Status != 405) || len(corsHeaders(preflight.Header)) != 0 {
			t.Fatalf("%s: %d %v", path, preflight.Status, preflight.Header)
		}
		if f.endpoints.PermitsCrossOrigin(ctx, mustURL(t, issuer+path)) {
			t.Fatalf("%s is read from another origin", path)
		}
	}
	if read := f.call("GET", "/streams", bearer, nil); read.status != 200 || len(corsHeaders(read.header)) != 0 {
		t.Fatalf("%d %v", read.status, read.header)
	}
	// a transmitter that is not known, and no URL
	if f.endpoints.PermitsCrossOrigin(ctx, mustURL(t, "https://other.example/jwks")) || f.endpoints.PermitsCrossOrigin(ctx, nil) {
		t.Fatal("the keys of a transmitter that is not known")
	}
}

func TestMetadataAndKeysAreNotReadFromAnotherOriginWhenThatIsTurnedOff(t *testing.T) {
	f := newFixture(t)
	f.endpoints.CORSDisabled = true
	for _, target := range []string{issuer + "/.well-known/ssf-configuration", issuer + "/jwks"} {
		if f.endpoints.PermitsCrossOrigin(ctx, mustURL(t, target)) {
			t.Fatal(target)
		}
		if preflight := f.preflight(target); preflight.Status != 405 || len(corsHeaders(preflight.Header)) != 0 {
			t.Fatalf("%s: %d %v", target, preflight.Status, preflight.Header)
		}
		if read := callHandler(t, f.endpoints, "GET", target, "", nil); read.status != 200 || len(corsHeaders(read.header)) != 0 {
			t.Fatalf("%s: %d %v", target, read.status, read.header)
		}
	}
}

func TestMetadataAndKeysAreReadFromAnyOrigin(t *testing.T) {
	f := newFixture(t)
	for _, target := range []string{issuer + "/.well-known/ssf-configuration", issuer + "/jwks"} {
		if !f.endpoints.PermitsCrossOrigin(ctx, mustURL(t, target)) {
			t.Fatal(target)
		}
		read := callHandler(t, f.endpoints, "GET", target, "", nil)
		if read.status != 200 || read.header.Get("Access-Control-Allow-Origin") != "*" || read.header.Get("Access-Control-Allow-Credentials") != "" {
			t.Fatalf("%s: %d %v", target, read.status, read.header)
		}
		preflight := f.preflight(target)
		if preflight.Status != 204 || preflight.Body != nil || preflight.Header.Get("Access-Control-Allow-Origin") != "*" ||
			preflight.Header.Get("Access-Control-Allow-Methods") != "GET" || preflight.Header.Get("Access-Control-Allow-Headers") != "x-requested-with" ||
			preflight.Header.Get("Vary") != "Access-Control-Request-Headers" || preflight.Header.Get("Access-Control-Allow-Credentials") != "" {
			t.Fatalf("%s: %d %v", target, preflight.Status, preflight.Header)
		}
		// over the http.Handler as well, as a browser sends it
		request := httptest.NewRequest(http.MethodOptions, target, nil)
		request.Header.Set("Origin", "https://console.example")
		request.Header.Set("Access-Control-Request-Method", "GET")
		recorder := httptest.NewRecorder()
		f.endpoints.ServeHTTP(recorder, request)
		if recorder.Code != 204 || recorder.Header().Get("Access-Control-Allow-Origin") != "*" || recorder.Header().Get("Access-Control-Allow-Headers") != "" {
			t.Fatalf("%s: %d %v", target, recorder.Code, recorder.Header())
		}
		// OPTIONS that is no preflight request is a method the document does not have
		if plain := callHandler(t, f.endpoints, "OPTIONS", target, "", nil); plain.status != 405 {
			t.Fatalf("%s: %d", target, plain.status)
		}
	}
}

func TestMetadataAndKeysNeedNoCredentials(t *testing.T) {
	f := newFixture(t)
	metadata := f.call("GET", "/.well-known/ssf-configuration", "", nil)
	if metadata.status != 200 || !strings.HasPrefix(metadata.header.Get("Content-Type"), "application/json") {
		t.Fatalf("%d %s", metadata.status, metadata.body)
	}
	parsed, err := ssf.ParseTransmitterMetadata(metadata.json(t))
	if err != nil || parsed.Issuer() != issuer || parsed.JWKSURI().String() != issuer+"/jwks" || parsed.ConfigurationEndpoint().String() != issuer+"/streams" ||
		parsed.StatusEndpoint().String() != issuer+"/status" || parsed.AddSubjectEndpoint().String() != issuer+"/subjects/add" ||
		parsed.VerificationEndpoint().String() != issuer+"/verify" || parsed.Version() != ssf.Version1_0 || parsed.DefaultSubjects() != "ALL" ||
		!parsed.SupportsDeliveryMethod(ssf.Push) || !parsed.SupportsDeliveryMethod(ssf.Poll) {
		t.Fatalf("%v %v", parsed, err)
	}
	keys := f.call("GET", "/jwks", "", nil)
	if keys.status != 200 || len(keys.json(t)["keys"].([]any)) != 1 || strings.Contains(keys.body, `"d"`) {
		t.Fatalf("%d %s", keys.status, keys.body)
	}
	if f.call("POST", "/jwks", "", nil).status != 405 || f.call("DELETE", "/.well-known/ssf-configuration", "", nil).header.Get("Allow") != "GET" {
		t.Fatal("the metadata and the keys are read only")
	}
}

func TestRequestWithoutCredentialsIsChallenged(t *testing.T) {
	f := newFixture(t)
	answer := f.call("GET", "/streams", "", nil)
	if answer.status != 401 || answer.header.Get("WWW-Authenticate") != "Bearer" {
		t.Fatalf("%d %v", answer.status, answer.header)
	}
}

func TestRequestWithAnotherTokenIsRefusedAsInvalidToken(t *testing.T) {
	f := newFixture(t)
	for _, authorization := range []string{"Bearer other", "Basic cmVjZWl2ZXI6czNjcmV0"} {
		answer := f.call("GET", "/streams", authorization, nil)
		if answer.status != 401 || answer.header.Get("WWW-Authenticate") != `Bearer error="invalid_token"` {
			t.Fatalf("%s: %d %v", authorization, answer.status, answer.header)
		}
	}
}

func TestTokenInTheQueryIsNotAccepted(t *testing.T) {
	f := newFixture(t)
	if answer := f.call("GET", "/streams?access_token="+token, "", nil); answer.status != 401 {
		t.Fatal(answer.status)
	}
}

func TestPollEndpointNeedsTheToken(t *testing.T) {
	f := newFixture(t)
	streamID := f.createStream(nil)
	if answer := f.call("POST", "/poll/"+streamID, "", ssf.Claims{}); answer.status != 401 {
		t.Fatal(answer.status)
	}
	if answer := f.call("GET", "/poll/"+streamID, bearer, nil); answer.status != 405 || answer.header.Get("Allow") != "POST" {
		t.Fatal(answer.status)
	}
}

func TestCredentialsAreCheckedBeforeTheBody(t *testing.T) {
	f := newFixture(t)
	if answer := f.call("POST", "/streams", "Bearer other", "{not json"); answer.status != 401 {
		t.Fatal(answer.status)
	}
}

func TestBodyThatIsNotJSONIsRefused(t *testing.T) {
	f := newFixture(t)
	for _, body := range []string{"{not json", "[1, 2]", "", "  "} {
		answer := f.call("POST", "/streams", bearer, body)
		if answer.status != 400 || answer.err(t) != "invalid_request" {
			t.Fatalf("%q: %d %s", body, answer.status, answer.body)
		}
	}
}

func TestUnknownStreamIsNotFound(t *testing.T) {
	f := newFixture(t)
	for _, call := range []func() response{
		func() response { return f.call("GET", "/streams?stream_id=nothing", bearer, nil) },
		func() response { return f.call("DELETE", "/streams?stream_id=nothing", bearer, nil) },
		func() response { return f.call("GET", "/status?stream_id=nothing", bearer, nil) },
		func() response { return f.call("PATCH", "/streams", bearer, ssf.Claims{"stream_id": "nothing"}) },
		func() response { return f.call("POST", "/verify", bearer, ssf.Claims{"stream_id": "nothing"}) },
		func() response { return f.call("POST", "/poll/nothing", bearer, ssf.Claims{}) },
	} {
		if answer := call(); answer.status != 404 || answer.err(t) != "not_found" {
			t.Fatalf("%d %s", answer.status, answer.body)
		}
	}
	// and one that is not named at all is no request
	if answer := f.call("DELETE", "/streams", bearer, nil); answer.status != 400 {
		t.Fatalf("%d %s", answer.status, answer.body)
	}
}

func TestStreamOfAnotherReceiverIsNotFound(t *testing.T) {
	f := newFixture(t)
	other, err := f.transmitter.Streams().CreateStream(ctx, "other", ssf.NewStreamRequestBuilder().MustBuild())
	if err != nil {
		t.Fatal(err)
	}
	if answer := f.call("GET", "/streams?stream_id="+other.StreamID(), bearer, nil); answer.status != 404 {
		t.Fatal(answer.status)
	}
	if answer := f.call("POST", "/poll/"+other.StreamID(), bearer, ssf.Claims{}); answer.status != 404 {
		t.Fatal(answer.status)
	}
	if listed := f.call("GET", "/streams", bearer, nil); listed.status != 200 || strings.TrimSpace(listed.body) != "[]" {
		t.Fatalf("%d %s", listed.status, listed.body)
	}
}

func TestSecondStreamOfAReceiverIsRefused(t *testing.T) {
	f := newFixture(t)
	f.createStream(nil)
	if answer := f.call("POST", "/streams", bearer, ssf.Claims{}); answer.status != 409 || answer.err(t) != "conflict" {
		t.Fatalf("%d %s", answer.status, answer.body)
	}
}

func TestPushEndpointHasToBeHTTPS(t *testing.T) {
	f := newFixture(t)
	for _, endpoint := range []string{"http://rx.example/push", "http://localhost:9001/push", "ftp://rx.example/push"} {
		answer := f.call("POST", "/streams", bearer, pushDelivery(endpoint, ""))
		if answer.status != 400 || !strings.Contains(answer.body, "https") {
			t.Fatalf("%s: %d %s", endpoint, answer.status, answer.body)
		}
	}
	for _, endpoint := range []string{"/push", ""} {
		if answer := f.call("POST", "/streams", bearer, pushDelivery(endpoint, "")); answer.status != 400 {
			t.Fatalf("%q: %d %s", endpoint, answer.status, answer.body)
		}
	}
	f.createStream(pushDelivery("https://rx.example/push", ""))
}

func TestDeliveryMethodHasToBeSupported(t *testing.T) {
	f := newFixture(t, func(settings *transmitter.Settings, _ *transmitter.Options) {
		settings.DeliveryMethods = []ssf.DeliveryMethod{ssf.Push}
	})
	for _, body := range []ssf.Claims{{}, {"delivery": map[string]any{"method": ssf.PollURI}}, {"delivery": map[string]any{"method": "urn:example:carrier-pigeon"}},
		// the names of the drafts are for receivers of the drafts
		{"delivery": map[string]any{"method": ssf.Push.LegacyURI(), "endpoint_url": "https://rx.example/push"}}} {
		answer := f.call("POST", "/streams", bearer, body)
		if answer.status != 400 || !strings.Contains(answer.body, ssf.PushURI) {
			t.Fatalf("%v: %d %s", body, answer.status, answer.body)
		}
	}
}

func TestMembersOfTheWrongTypeAreRefused(t *testing.T) {
	f := newFixture(t)
	streamID := f.createStream(nil)
	for target, body := range map[string]ssf.Claims{
		"/streams":         {"stream_id": 7},
		"/status":          {"stream_id": streamID, "status": true},
		"/verify":          {"stream_id": streamID, "state": 1},
		"/subjects/add":    {"stream_id": streamID, "subject": "alice"},
		"/subjects/remove": {"stream_id": streamID, "subject": map[string]any{}},
	} {
		method := "POST"
		if target == "/streams" {
			method = "PATCH"
		}
		if answer := f.call(method, target, bearer, body); answer.status != 400 || answer.err(t) != "invalid_request" {
			t.Fatalf("%s: %d %s", target, answer.status, answer.body)
		}
	}
	for _, body := range []ssf.Claims{{"stream_id": streamID, "events_requested": "CaepSessionRevoked"}, {"stream_id": streamID, "delivery": "push"},
		{"stream_id": streamID, "description": 1}} {
		if answer := f.call("PATCH", "/streams", bearer, body); answer.status != 400 {
			t.Fatalf("%v: %d %s", body, answer.status, answer.body)
		}
	}
	if answer := f.call("POST", "/poll/"+streamID, bearer, ssf.Claims{"ack": "jti"}); answer.status != 400 {
		t.Fatal(answer.status)
	}
}

func TestStreamIsPolledWhenItNamesNoDelivery(t *testing.T) {
	f := newFixture(t)
	created := f.call("POST", "/streams", bearer, ssf.Claims{"events_requested": []string{eventtypes.CaepSessionRevoked}})
	stream := ssf.NewStreamConfiguration(created.json(t))
	if created.status != 201 || stream.Issuer() != issuer || !stream.Delivery().IsPoll() ||
		stream.DeliveryEndpointURL().String() != issuer+"/poll/"+stream.StreamID() || len(stream.Audience()) != 1 || stream.Audience()[0] != receiverName {
		t.Fatalf("%d %v", created.status, stream)
	}
	if interval, ok := stream.MinVerificationInterval(); !ok || interval != time.Minute {
		t.Fatal(interval)
	}
	if _, ok := stream.InactivityTimeout(); ok {
		t.Fatal("no inactivity timeout unless the settings have one")
	}
}

func TestEventTypesTheTransmitterDoesNotKnowAreLeftOut(t *testing.T) {
	f := newFixture(t, func(settings *transmitter.Settings, _ *transmitter.Options) {
		settings.EventsSupported = []string{"CaepSessionRevoked", "CaepCredentialChange"}
	})
	created := f.call("POST", "/streams", bearer, ssf.Claims{"events_requested": []string{eventtypes.CaepSessionRevoked, "https://vendor.example/events/other"}})
	stream := ssf.NewStreamConfiguration(created.json(t))
	if len(stream.EventsSupported()) != 2 || len(stream.EventsRequested()) != 2 || len(stream.EventsDelivered()) != 1 ||
		stream.EventsDelivered()[0] != eventtypes.CaepSessionRevoked {
		t.Fatalf("%v", stream.Claims())
	}
}

func TestPushStreamKeepsItsAuthorizationHeaderToItself(t *testing.T) {
	f := newFixture(t)
	created := f.call("POST", "/streams", bearer, pushDelivery("https://rx.example/push", "Bearer of-the-receiver"))
	if created.status != 201 || strings.Contains(created.body, "of-the-receiver") {
		t.Fatalf("%d %s", created.status, created.body)
	}
	streamID := created.json(t)["stream_id"].(string)
	if read := f.call("GET", "/streams?stream_id="+streamID, bearer, nil); strings.Contains(read.body, "of-the-receiver") {
		t.Fatal(read.body)
	}
	f.publish("CaepSessionRevoked", "alice")
	f.push()
	if pushed := f.pusher.requests(); len(pushed) != 1 || pushed[0].AuthorizationHeader != "Bearer of-the-receiver" ||
		pushed[0].Endpoint.String() != "https://rx.example/push" || pushed[0].Receiver != receiverName || pushed[0].StreamID != streamID {
		t.Fatalf("%+v", pushed)
	}
}

func TestStreamsAreListedReadAndDeleted(t *testing.T) {
	f := newFixture(t)
	streamID := f.createStream(ssf.Claims{"description": "first"})
	listed := f.call("GET", "/streams", bearer, nil)
	if listed.status != 200 || !strings.HasPrefix(strings.TrimSpace(listed.body), "[") || !strings.Contains(listed.body, streamID) {
		t.Fatalf("%d %s", listed.status, listed.body)
	}
	if read := f.call("GET", "/streams?stream_id="+streamID, bearer, nil); read.status != 200 || read.json(t)["description"] != "first" {
		t.Fatalf("%d %s", read.status, read.body)
	}
	if deleted := f.call("DELETE", "/streams?stream_id="+streamID, bearer, nil); deleted.status != 204 || deleted.body != "" {
		t.Fatalf("%d %s", deleted.status, deleted.body)
	}
	if f.call("GET", "/streams?stream_id="+streamID, bearer, nil).status != 404 || f.call("TRACE", "/streams", bearer, nil).status != 405 {
		t.Fatal("deleted")
	}
	// and the receiver may have another
	f.createStream(nil)
}

func TestUpdateChangesOnlyWhatItNames(t *testing.T) {
	f := newFixture(t)
	streamID := f.createStream(ssf.Claims{"description": "first", "events_requested": []string{eventtypes.CaepSessionRevoked}})
	updated := f.call("PATCH", "/streams", bearer, ssf.Claims{"stream_id": streamID, "description": "second"})
	stream := ssf.NewStreamConfiguration(updated.json(t))
	if updated.status != 200 || stream.Description() != "second" || len(stream.EventsRequested()) != 1 || !stream.Delivery().IsPoll() {
		t.Fatalf("%d %s", updated.status, updated.body)
	}
}

func TestReplaceRemovesWhatItLeavesOut(t *testing.T) {
	f := newFixture(t)
	streamID := f.createStream(ssf.Claims{"description": "first", "events_requested": []string{eventtypes.CaepSessionRevoked}})
	replaced := f.call("PUT", "/streams", bearer, ssf.Claims{"stream_id": streamID, "delivery": map[string]any{"method": ssf.PollURI}})
	stream := ssf.NewStreamConfiguration(replaced.json(t))
	if replaced.status != 200 || stream.Description() != "" || len(stream.EventsRequested()) != 0 ||
		len(stream.EventsDelivered()) != len(eventtypes.Deliverable()) {
		t.Fatalf("%d %s", replaced.status, replaced.body)
	}
}

func TestUpdateWithAnotherIssuerIsRefused(t *testing.T) {
	f := newFixture(t)
	streamID := f.createStream(nil)
	for member, value := range map[string]any{"iss": "https://other.example", "aud": "somebody", "events_supported": []string{"x"}, "events_delivered": []string{}} {
		answer := f.call("PATCH", "/streams", bearer, ssf.Claims{"stream_id": streamID, member: value})
		if answer.status != 400 || !strings.Contains(answer.body, member+" does not match") {
			t.Fatalf("%s: %d %s", member, answer.status, answer.body)
		}
	}
	// what the transmitter supplied may come back as it is
	read := f.call("GET", "/streams?stream_id="+streamID, bearer, nil).json(t)
	read["description"] = "as it was read"
	if answer := f.call("PUT", "/streams", bearer, read); answer.status != 200 || answer.json(t)["description"] != "as it was read" {
		t.Fatalf("%d %s", answer.status, answer.body)
	}
}

func TestStatusIsReadAndSet(t *testing.T) {
	f := newFixture(t)
	streamID := f.createStream(nil)
	if read := f.call("GET", "/status?stream_id="+streamID, bearer, nil); read.status != 200 || read.json(t)["status"] != "enabled" || read.json(t)["stream_id"] != streamID {
		t.Fatalf("%d %s", read.status, read.body)
	}
	set := f.call("POST", "/status", bearer, ssf.Claims{"stream_id": streamID, "status": "paused", "reason": "maintenance"})
	if set.status != 200 || set.json(t)["status"] != "paused" || set.json(t)["reason"] != "maintenance" {
		t.Fatalf("%d %s", set.status, set.body)
	}
	if answer := f.call("POST", "/status", bearer, ssf.Claims{"stream_id": streamID, "status": "asleep"}); answer.status != 400 {
		t.Fatal(answer.status)
	}
	if f.call("DELETE", "/status", bearer, nil).status != 405 {
		t.Fatal("method")
	}
}

func TestVerificationEventIsAboutTheStreamAndEchoesTheState(t *testing.T) {
	f := newFixture(t)
	streamID := f.createStream(nil)
	if answer := f.call("POST", "/verify", bearer, ssf.Claims{"stream_id": streamID, "state": "state-1"}); answer.status != 204 {
		t.Fatalf("%d %s", answer.status, answer.body)
	}
	sets, _ := f.poll(streamID, nil)
	if len(sets) != 1 {
		t.Fatalf("%v", sets)
	}
	for jti, set := range sets {
		token, err := ssf.ParseEventToken(claimsOf(t, set))
		if err != nil || token.JTI() != jti || token.Issuer() != issuer || token.Audience()[0] != receiverName || token.Txn() == "" ||
			token.SubjectID()["format"] != "opaque" || token.SubjectID()["id"] != streamID {
			t.Fatalf("%v %v", token, err)
		}
		verification := ssf.StreamEventsIn(token)
		if len(verification) != 1 || !verification[0].IsVerification() || verification[0].State() != "state-1" {
			t.Fatalf("%v", token.Events())
		}
	}
}

func TestPollRequestThatIsRefusedAcknowledgesNothing(t *testing.T) {
	f := newFixture(t)
	streamID := f.createStream(nil)
	jtis := f.publish("CaepSessionRevoked", "alice")
	for _, request := range []ssf.Claims{{"ack": jtis, "setErrs": "none"}, {"ack": jtis, "maxEvents": -1}, {"ack": jtis, "maxEvents": 1.5},
		{"ack": jtis, "maxEvents": "many"}, {"ack": []any{jtis[0], 7}}} {
		if answer := f.call("POST", "/poll/"+streamID, bearer, request); answer.status != 400 {
			t.Fatalf("%v: %d %s", request, answer.status, answer.body)
		}
	}
	if sets, _ := f.poll(streamID, nil); len(sets) != 1 {
		t.Fatalf("%v", sets)
	}
}

func TestSetsStayUntilTheyAreAcknowledged(t *testing.T) {
	f := newFixture(t)
	streamID := f.createStream(nil)
	first := f.publish("CaepSessionRevoked", "alice")[0]
	second := f.publish("CaepCredentialChange", "bob")[0]
	third := f.publish("CaepSessionRevoked", "carol")[0]
	sets, more := f.poll(streamID, ssf.Claims{"maxEvents": 2})
	if len(sets) != 2 || sets[first] == "" || sets[second] == "" || !more {
		t.Fatalf("%v %v", sets, more)
	}
	// not acknowledged: handed out again
	if again, _ := f.poll(streamID, ssf.Claims{"maxEvents": 2}); len(again) != 2 || again[first] != sets[first] {
		t.Fatalf("%v", again)
	}
	// acknowledged in any order, with one the stream does not have, and one that is refused
	sets, more = f.poll(streamID, ssf.Claims{"ack": []string{second, "of-nobody"}, "setErrs": map[string]any{first: map[string]any{"err": "invalid_key", "description": "no such key"}}})
	if len(sets) != 1 || sets[third] == "" || more {
		t.Fatalf("%v %v", sets, more)
	}
	if nothing, _ := f.poll(streamID, ssf.Claims{"ack": []string{third}, "maxEvents": 0}); len(nothing) != 0 {
		t.Fatalf("%v", nothing)
	}
	counts, _ := f.transmitter.Outbox().Counts(ctx, transmitter.OutboxPoll)
	dead, _ := f.transmitter.Outbox().DeadLetters(ctx, transmitter.OutboxPoll, 10)
	if counts[transmitter.OutboxDelivered] != 2 || counts[transmitter.OutboxDeadLetter] != 1 || len(dead) != 1 || dead[0].CorrelationID != first ||
		dead[0].DeadLetterCause != transmitter.ReceiverError || !strings.Contains(dead[0].LastError, "invalid_key") {
		t.Fatalf("%v %v", counts, dead)
	}
}

func TestEventTheStreamDoesNotDeliverIsNotQueued(t *testing.T) {
	f := newFixture(t)
	streamID := f.createStream(ssf.Claims{"events_requested": []string{eventtypes.CaepSessionRevoked}})
	if jtis := f.publish("CaepCredentialChange", "alice"); len(jtis) != 0 {
		t.Fatalf("%v", jtis)
	}
	if jtis := f.publish("CaepSessionRevoked", "alice"); len(jtis) != 1 {
		t.Fatalf("%v", jtis)
	}
	if sets, _ := f.poll(streamID, nil); len(sets) != 1 {
		t.Fatalf("%v", sets)
	}
}

func TestEventOfTheApplicationIsPublishedLikeAnyOther(t *testing.T) {
	doorOpened := "https://vendor.example/events/door-opened"
	f := newFixture(t, func(settings *transmitter.Settings, _ *transmitter.Options) {
		settings.EventsSupported = append(settings.EventsSupported, doorOpened)
	})
	streamID := f.createStream(ssf.Claims{"events_requested": []string{doorOpened}})
	jtis, err := f.transmitter.Publish(ctx, ssf.NewGenericEvent(doorOpened, ssf.Claims{"door": "front"}), ssf.Opaque("building-7"))
	if err != nil || len(jtis) != 1 {
		t.Fatalf("%v %v", jtis, err)
	}
	sets, _ := f.poll(streamID, nil)
	claims := claimsOf(t, sets[jtis[0]])
	if event := claims["events"].(map[string]any)[doorOpened].(map[string]any); event["door"] != "front" || claims["sub_id"].(map[string]any)["id"] != "building-7" {
		t.Fatalf("%v", claims)
	}
	// without an event, or without a subject, nothing is published
	if _, err := f.transmitter.Publish(ctx, nil, ssf.Opaque("x")); err == nil {
		t.Fatal("no event")
	}
	if _, err := f.transmitter.Publish(ctx, ssf.NewGenericEvent(doorOpened, nil), nil); err == nil {
		t.Fatal("no subject")
	}
}

func TestPausedStreamHoldsItsEvents(t *testing.T) {
	f := newFixture(t)
	streamID := f.createStream(nil)
	before := f.publish("CaepSessionRevoked", "alice")[0]
	f.call("POST", "/status", bearer, ssf.Claims{"stream_id": streamID, "status": "paused"})
	during := f.publish("CaepSessionRevoked", "bob")[0]
	if sets, more := f.poll(streamID, nil); len(sets) != 0 || more {
		t.Fatalf("%v %v", sets, more)
	}
	f.call("POST", "/status", bearer, ssf.Claims{"stream_id": streamID, "status": "enabled"})
	if sets, _ := f.poll(streamID, nil); len(sets) != 2 || sets[before] == "" || sets[during] == "" {
		t.Fatalf("%v", sets)
	}
}

func TestDisabledStreamDropsItsEvents(t *testing.T) {
	f := newFixture(t)
	streamID := f.createStream(nil)
	f.publish("CaepSessionRevoked", "alice")
	f.call("POST", "/status", bearer, ssf.Claims{"stream_id": streamID, "status": "disabled"})
	if jtis := f.publish("CaepSessionRevoked", "bob"); len(jtis) != 0 {
		t.Fatalf("%v", jtis)
	}
	// a verification is asked for in vain, and not counted
	if f.call("POST", "/verify", bearer, ssf.Claims{"stream_id": streamID}).status != 204 {
		t.Fatal("verify")
	}
	f.call("POST", "/status", bearer, ssf.Claims{"stream_id": streamID, "status": "enabled"})
	if sets, _ := f.poll(streamID, nil); len(sets) != 0 {
		t.Fatalf("%v", sets)
	}
	after := f.publish("CaepSessionRevoked", "carol")
	if sets, _ := f.poll(streamID, nil); len(sets) != 1 || sets[after[0]] == "" {
		t.Fatalf("%v", sets)
	}
}

func TestSetOfAPublisherThatReadItsStreamBeforeItWasDisabledIsNotDeliveredLater(t *testing.T) {
	f := newFixture(t)
	streamID := f.createStream(nil)
	// as a publisher has it that read the stream, and queues its SET after the stream was
	// disabled and enabled again
	asItWas, err := f.transmitter.Streams().FindEventStream(ctx, streamID)
	if err != nil {
		t.Fatal(err)
	}
	f.call("POST", "/status", bearer, ssf.Claims{"stream_id": streamID, "status": "disabled"})
	f.call("POST", "/status", bearer, ssf.Claims{"stream_id": streamID, "status": "enabled"})
	late := transmitter.NewOutboxEntry(transmitter.OutboxOwnerOf(asItWas), "late", eventtypes.CaepSessionRevoked, "a.b.c")
	late.Container = receiverName
	if _, queued, err := f.transmitter.OutboxDelivery().Store().Enqueue(ctx, late); err != nil || !queued {
		t.Fatal(err)
	}
	now := f.publish("CaepSessionRevoked", "alice")[0]
	// the SET of the generation before does not take the one place of the answer
	sets, more := f.poll(streamID, ssf.Claims{"maxEvents": 1})
	if len(sets) != 1 || sets[now] == "" || more {
		t.Fatalf("%v %v", sets, more)
	}
	if entry, _ := f.transmitter.OutboxDelivery().Store().Find(ctx, transmitter.OutboxOwnerOf(asItWas), "late"); entry != nil {
		t.Fatalf("%v", entry)
	}
}

func TestStreamGetsOnlyItsSubjectsWhenThatIsTheDefault(t *testing.T) {
	f := newFixture(t, func(settings *transmitter.Settings, _ *transmitter.Options) {
		settings.DefaultSubjects = transmitter.DefaultSubjectsNone
	})
	streamID := f.createStream(nil)
	if jtis := f.publish("CaepSessionRevoked", "alice"); len(jtis) != 0 {
		t.Fatalf("%v", jtis)
	}
	if answer := f.call("POST", "/subjects/add", bearer, ssf.Claims{"stream_id": streamID, "subject": ssf.IssSub(issuer, "alice")}); answer.status != 200 {
		t.Fatalf("%d %s", answer.status, answer.body)
	}
	if len(f.publish("CaepSessionRevoked", "alice")) != 1 || len(f.publish("CaepSessionRevoked", "bob")) != 0 {
		t.Fatal("the subjects the stream follows")
	}
	// a session of the user is an event about the user
	jtis, err := f.transmitter.Publish(ctx, ssf.NewGenericEvent("CaepSessionRevoked", nil), ssf.Complex(ssf.IssSub(issuer, "alice"), ssf.Opaque("session-1")))
	if err != nil || len(jtis) != 1 {
		t.Fatalf("%v %v", jtis, err)
	}
	if answer := f.call("POST", "/subjects/remove", bearer, ssf.Claims{"stream_id": streamID, "subject": ssf.IssSub(issuer, "alice")}); answer.status != 204 {
		t.Fatalf("%d %s", answer.status, answer.body)
	}
	if jtis := f.publish("CaepSessionRevoked", "alice"); len(jtis) != 0 {
		t.Fatalf("%v", jtis)
	}
	if f.call("GET", "/subjects/add", bearer, nil).status != http.StatusMethodNotAllowed {
		t.Fatal("method")
	}
}

func TestTransmitterThatStartsPutsRightWhatWaitsForItsStreams(t *testing.T) {
	f := newFixture(t)
	streamID := f.createStream(nil)
	stream, _ := f.transmitter.Streams().FindEventStream(ctx, streamID)
	// as a node left it that stopped between queueing a SET and looking at its stream again:
	// held for a stream that is enabled
	held := transmitter.NewOutboxEntry(transmitter.OutboxOwnerOf(stream), "held", eventtypes.CaepSessionRevoked, "a.b.c")
	held.Status = transmitter.OutboxHeld
	if _, _, err := f.transmitter.OutboxDelivery().Store().Enqueue(ctx, held); err != nil {
		t.Fatal(err)
	}
	if sets, _ := f.poll(streamID, nil); len(sets) != 0 {
		t.Fatalf("%v", sets)
	}
	f.transmitter.Start(ctx)
	deadline := time.Now().Add(5 * time.Second)
	for {
		if sets, _ := f.poll(streamID, nil); len(sets) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("what was held for an enabled stream is released when the transmitter starts")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestTransmitterDoesWithoutTheSubjectEndpointsWhereItIsToldTo(t *testing.T) {
	f := newFixture(t, func(settings *transmitter.Settings, _ *transmitter.Options) {
		settings.SubjectManagementEnabled, settings.DefaultSubjects = false, transmitter.DefaultSubjectsNone
	})
	// its metadata names neither, and they are not there, whoever asks
	metadata := f.transmitter.Metadata()
	if metadata.AddSubjectEndpoint() != nil || metadata.RemoveSubjectEndpoint() != nil || metadata.VerificationEndpoint() == nil {
		t.Fatalf("%v", metadata.Claims())
	}
	streamID := f.createStream(nil)
	for _, target := range []string{"/subjects/add", "/subjects/remove"} {
		for _, authorization := range []string{bearer, ""} {
			if answer := f.call("POST", target, authorization, ssf.Claims{"stream_id": streamID, "subject": ssf.IssSub(issuer, "alice")}); answer.status != 404 {
				t.Fatalf("%s: %d", target, answer.status)
			}
		}
	}
	// and whatever is sent: a body that is too large is not looked at either
	f.endpoints.MaxRequestSize = 64
	if answer := f.call("POST", "/subjects/add", "", strings.Repeat("x", 65)); answer.status != 404 {
		t.Fatalf("%d", answer.status)
	}
	if answer := f.call("POST", "/streams", "", strings.Repeat("x", 65)); answer.status != 413 {
		t.Fatalf("%d", answer.status)
	}
	f.endpoints.MaxRequestSize = 0
	// the application still says whose events a stream gets
	if len(f.publish("CaepSessionRevoked", "alice")) != 0 {
		t.Fatal("no subject, no events")
	}
	if err := f.transmitter.Streams().AddSubject(ctx, receiverName, streamID, ssf.IssSub(issuer, "alice")); err != nil {
		t.Fatal(err)
	}
	if len(f.publish("CaepSessionRevoked", "alice")) != 1 {
		t.Fatal("the subject the application registered")
	}
}

// What a store of the application says may quote what it called: the log of the endpoints
// names it by its type.
type failingSecretWrite struct{ transmitter.PlainSecrets }

func (failingSecretWrite) Store(context.Context, transmitter.SecretContext, string) (string, error) {
	return "", errors.New("review marker")
}

func TestWhatASecretStoreSaysIsNotLoggedByTheEndpoints(t *testing.T) {
	f := newFixture(t, func(_ *transmitter.Settings, o *transmitter.Options) { o.SecretStore = failingSecretWrite{} })
	var b strings.Builder
	f.endpoints.Log = slog.New(slog.NewTextHandler(&b, nil))
	r := f.call("POST", "/streams", bearer, pushDelivery("https://rx.example/push", "Bearer sample"))
	if r.status != 500 {
		t.Fatal(r)
	}
	if strings.Contains(b.String(), "review marker") || !strings.Contains(b.String(), "error=*errors.errorString") {
		t.Fatal(b.String())
	}
}
