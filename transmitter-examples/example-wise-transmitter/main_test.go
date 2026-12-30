package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/easyssf/easyssf-go/ssf/eventtypes"
)

// ExampleWiseTransmitterApplicationTests: the walk through the README. A relying party finds
// the transmitter of the trust domain, creates a stream, follows the trust domain, and fetches
// the events about its workloads.

const wise = "https://schemas.openid.net/secevent/wise/event-type/"

// started is the example behind a server of httptest, whose URL is its issuer.
func started(t *testing.T) string {
	t.Helper()
	var handler http.Handler
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	t.Cleanup(server.Close)
	t.Setenv("BASE_URL", server.URL)
	for _, name := range []string{"TRUST_DOMAIN", "RECEIVER_TOKEN", "INSECURE_PUSH_URLS"} {
		t.Setenv(name, "")
	}
	config, err := configured()
	if err != nil {
		t.Fatal(err)
	}
	tx, routes, err := application(context.Background(), config, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	tx.Start(context.Background())
	t.Cleanup(func() { tx.Stop(context.Background()) })
	handler = routes
	return server.URL
}

func send(t *testing.T, method, target, token, body string) (int, map[string]any) {
	t.Helper()
	request, err := http.NewRequest(method, target, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	content, _ := io.ReadAll(response.Body)
	answer := map[string]any{}
	_ = json.Unmarshal(content, &answer)
	return response.StatusCode, answer
}

// newStream is a stream of the receiver demo, with the URL of its poll endpoint.
func newStream(t *testing.T, base, request string) (stream map[string]any, id, poll string) {
	t.Helper()
	status, stream := send(t, "POST", base+"/streams", "demo-token", request)
	if status != 201 {
		t.Fatalf("%d %v", status, stream)
	}
	delivery, _ := stream["delivery"].(map[string]any)
	id, _ = stream["stream_id"].(string)
	poll, _ = delivery["endpoint_url"].(string)
	return stream, id, poll
}

func follow(t *testing.T, base, streamID, uri string) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"stream_id": streamID, "subject": map[string]any{"format": "uri", "uri": uri}})
	if status, answer := send(t, "POST", base+"/subjects/add", "demo-token", string(body)); status != 200 {
		t.Fatalf("%d %v", status, answer)
	}
}

// polled are the claims of the SETs a poll returns, which are not acknowledged and so come
// again with the next one.
func polled(t *testing.T, poll string) []map[string]any {
	t.Helper()
	status, answer := send(t, "POST", poll, "demo-token", "{}")
	if status != 200 {
		t.Fatalf("%d %v", status, answer)
	}
	sets, _ := answer["sets"].(map[string]any)
	claims := make([]map[string]any, 0, len(sets))
	for _, set := range sets {
		parts := strings.Split(set.(string), ".")
		payload, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			t.Fatal(err)
		}
		decoded := map[string]any{}
		if err := json.Unmarshal(payload, &decoded); err != nil {
			t.Fatal(err)
		}
		claims = append(claims, decoded)
	}
	return claims
}

// with are the SETs with an event of the type, and the event of the first of them.
func with(sets []map[string]any, eventName string) (found []map[string]any, event map[string]any) {
	for _, claims := range sets {
		events, _ := claims["events"].(map[string]any)
		if payload, ok := events[wise+eventName].(map[string]any); ok {
			if found == nil {
				event = payload
			}
			found = append(found, claims)
		}
	}
	return found, event
}

func subjectOf(claims map[string]any) (format, uri string) {
	subject, _ := claims["sub_id"].(map[string]any)
	format, _ = subject["format"].(string)
	uri, _ = subject["uri"].(string)
	return format, uri
}

func none(answer map[string]any) bool {
	sets, listed := answer["sets"].([]any)
	return listed && len(sets) == 0
}

func TestConfigurationOfTheExampleIsOneTheTransmitterTakes(t *testing.T) {
	t.Setenv("BASE_URL", "https://authority.example")
	t.Setenv("TRUST_DOMAIN", "")
	config, err := configured()
	if err != nil {
		t.Fatal(err)
	}
	if config.TrustDomain != "trust.example.com" || len(config.Shared.EventFamilies["wise"].EventTypes) != 26 || len(wiseEventTypes) != 26 {
		t.Fatalf("%+v", config.Shared)
	}
	if err := config.Shared.Apply(); err != nil {
		t.Fatal(err)
	}
	if err := config.Transmitter.Validate(); err != nil {
		t.Fatal(err)
	}
	// the name of the family stands for all its event types, and each has its alias
	settings, err := config.Transmitter.Settings()
	if err != nil || len(settings.EventsSupported) != 26 || config.Transmitter.Issuer != "https://authority.example" {
		t.Fatalf("%v %v", settings.EventsSupported, err)
	}
	for _, eventType := range wiseEventTypes {
		if !strings.HasPrefix(eventType.alias(), "Wise") || eventtypes.Resolve(eventType.alias()) != wise+eventType.name || !settings.Supports(eventType.alias()) {
			t.Errorf("%s: %q", eventType.name, eventType.alias())
		}
	}
	if first, _ := wiseEventTypeNamed("workload-disabled"); first.alias() != "WiseWorkloadDisabled" {
		t.Fatalf("%q", first.alias())
	}
}

func TestRelyingPartyFollowsATrustDomainAndLearnsWhatHappensToItsWorkloads(t *testing.T) {
	base := started(t)
	status, metadata := send(t, "GET", base+"/.well-known/ssf-configuration", "", "")
	// a stream gets the events of the subjects its receiver adds, and of no others
	if status != 200 || metadata["default_subjects"] != "NONE" || !strings.HasSuffix(metadata["add_subject_endpoint"].(string), "/subjects/add") {
		t.Fatalf("%d %v", status, metadata)
	}
	_, streamID, poll := newStream(t, base, `{"delivery":{"method":"urn:ietf:rfc:8936"},"events_requested":["`+wise+`workload-disabled","`+
		wise+`credential-revoked","`+wise+`trust-anchor-rotated"]}`)

	// nothing about a workload the relying party does not follow
	if _, answer := send(t, "POST", base+"/workloads/payment-service/disable", "", ""); !none(answer) {
		t.Fatalf("%v", answer)
	}
	// it follows the trust domain, by its Workload Identifier Origin, and with it every
	// workload of the trust domain
	follow(t, base, streamID, "wimse://trust.example.com")

	status, disabled := send(t, "POST", base+"/workloads/payment-service/disable?reason=compromise", "", "")
	txn, _ := disabled["txn"].(string)
	if status != 200 || txn == "" {
		t.Fatalf("%d %v", status, disabled)
	}
	// the workload that was disabled and its credential that was revoked with it
	sets := polled(t, poll)
	disabledSets, _ := with(sets, "workload-disabled")
	revokedSets, revoked := with(sets, "credential-revoked")
	if len(sets) != 2 || len(disabledSets) != 1 || len(revokedSets) != 1 {
		t.Fatalf("%v", sets)
	}
	for _, claims := range sets {
		// one cause: the same txn (WISE, "Correlating Related Events"); the subject is the
		// workload, a top-level sub_id in the uri format
		if format, uri := subjectOf(claims); claims["txn"] != txn || format != "uri" || uri != "wimse://trust.example.com/workload/payment-service" {
			t.Fatalf("%v", claims)
		}
		// every WISE event says when it happened, as a number
		for _, event := range claims["events"].(map[string]any) {
			if at, ok := event.(map[string]any)["event_timestamp"].(float64); !ok || at < 1e9 || at >= 1e10 {
				t.Fatalf("%v", event)
			}
		}
	}
	if revoked["credential_type"] != "wit" || revoked["reason"] != "compromise" {
		t.Fatalf("%v", revoked)
	}

	// an event the stream did not ask for is not delivered
	if _, answer := send(t, "POST", base+"/events/credential-compromised?workload=payment-service", "", `{"credential_type":"wit"}`); !none(answer) {
		t.Fatalf("%v", answer)
	}
	// an event about the trust domain itself has the trust domain as its subject
	if _, answer := send(t, "POST", base+"/events/trust-anchor-rotated", "", `{"anchor_type":"jwks","trust_domain":"trust.example.com"}`); none(answer) {
		t.Fatalf("%v", answer)
	}
	all := polled(t, poll)
	rotatedSets, rotated := with(all, "trust-anchor-rotated")
	if len(all) != 3 || len(rotatedSets) != 1 || rotated["trust_domain"] != "trust.example.com" {
		t.Fatalf("%v", all)
	}
	if _, uri := subjectOf(rotatedSets[0]); uri != "wimse://trust.example.com" {
		t.Fatalf("%v", rotatedSets[0])
	}
}

// Every event type of the profile is one the transmitter supports, by the alias the
// configuration registers for it, and one the application publishes.
func TestEveryEventTypeOfTheProfileIsDeliveredToAStreamThatFollowsItsSubject(t *testing.T) {
	base := started(t)
	// without events_requested a stream asks for every event type
	created, streamID, poll := newStream(t, base, `{"delivery":{"method":"urn:ietf:rfc:8936"}}`)
	follow(t, base, streamID, "wimse://trust.example.com")
	// the partner of a federation is another trust domain
	follow(t, base, streamID, "wimse://partner.example.org")
	delivered := map[string]bool{}
	for _, eventType := range created["events_delivered"].([]any) {
		delivered[eventType.(string)] = true
	}
	if len(wiseEventTypes) != 26 || len(delivered) != 26 {
		t.Fatalf("%v", delivered)
	}
	subjectOfType := func(eventType wiseEventType) string {
		switch {
		case eventType.scope == workload:
			return "wimse://trust.example.com/workload/ledger"
		case strings.HasPrefix(eventType.name, "trust-domain-federation"):
			return "wimse://partner.example.org"
		}
		return "wimse://trust.example.com"
	}
	for _, eventType := range wiseEventTypes {
		if !delivered[wise+eventType.name] {
			t.Fatalf("%s is not delivered", eventType.alias())
		}
		payload := map[string]any{}
		for _, member := range eventType.required {
			payload[member] = "x"
			if member == "trust_domain" {
				payload[member] = strings.TrimPrefix(subjectOfType(eventType), "wimse://")
			}
		}
		body, _ := json.Marshal(payload)
		target := base + "/events/" + eventType.name
		if eventType.scope == workload {
			target += "?" + url.Values{"workload": {"ledger"}}.Encode()
		}
		if status, published := send(t, "POST", target, "", string(body)); status != 200 || published["event"] != eventType.alias() || none(published) {
			t.Fatalf("%s: %d %v", eventType.alias(), status, published)
		}
	}
	sets := polled(t, poll)
	if len(sets) != 26 {
		t.Fatalf("%d SETs", len(sets))
	}
	for _, eventType := range wiseEventTypes {
		found, _ := with(sets, eventType.name)
		if len(found) != 1 {
			t.Fatalf("%s: %v", eventType.alias(), found)
		}
		if _, uri := subjectOf(found[0]); uri != subjectOfType(eventType) {
			t.Fatalf("%s: %v", eventType.alias(), found[0])
		}
	}
}

func TestEventThatTheProfileDoesNotHaveOrThatLacksWhatItNeedsIsRefused(t *testing.T) {
	base := started(t)
	for target, expected := range map[string]struct {
		body   string
		status int
	}{
		"/events/workload-teleported?workload=ledger": {"{}", 404},
		// an event about a workload names the workload
		"/events/workload-enabled": {"{}", 400},
		// and has the members the profile requires
		"/events/credential-issued?workload=ledger":   {"{}", 400},
		"/events/trust-anchor-added":                  {`{"anchor_type":"jwks"}`, 400},
		"/events/credential-rotated?workload=ledger":  {`[]`, 400},
		"/events/credential-revoked?workload=ledger":  {`{"credential_type":"wit"}`, 200},
		"/events/workload-restored?workload=ledger":   {"", 200},
		"/events/workload-purged?workload=ledger&txn": {"{}", 200},
	} {
		if status, answer := send(t, "POST", base+target, "", expected.body); status != expected.status {
			t.Errorf("%s: %d %v", target, status, answer)
		}
	}
}

func TestPublicationAlwaysAddsANumericEventTimestamp(t *testing.T) {
	base := started(t)
	_, streamID, poll := newStream(t, base, `{"delivery":{"method":"urn:ietf:rfc:8936"}}`)
	follow(t, base, streamID, "wimse://trust.example.com")
	// a request cannot replace the time with text, or take it out with null
	for _, value := range []string{"null", `"yesterday"`} {
		if status, answer := send(t, "POST", base+"/events/workload-enabled?workload=ledger", "", `{"event_timestamp":`+value+`}`); status != 200 {
			t.Fatalf("%d %v", status, answer)
		}
	}
	sets := polled(t, poll)
	found, _ := with(sets, "workload-enabled")
	if len(sets) != 2 || len(found) != 2 {
		t.Fatalf("%v", sets)
	}
	for _, claims := range found {
		event := claims["events"].(map[string]any)[wise+"workload-enabled"].(map[string]any)
		if at, ok := event["event_timestamp"].(float64); !ok || at < 1e9 || at >= 1e10 {
			t.Fatalf("%v", event)
		}
	}
}
