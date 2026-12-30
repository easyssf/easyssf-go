package conformance_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/easyssf/easyssf-go/conformance"
	"github.com/easyssf/easyssf-go/ssf"
)

// The transmitter under test without the suite, and without Docker

const underTestIssuer = "https://host.testcontainers.internal:9444"

func callUnderTest(t *testing.T, underTest *conformance.TransmitterUnderTest, method, path string, body any) (int, ssf.Claims) {
	t.Helper()
	encoded := ""
	if body != nil {
		raw, _ := json.Marshal(body)
		encoded = string(raw)
	}
	request := httptest.NewRequest(method, underTestIssuer+path, strings.NewReader(encoded))
	request.Header.Set("Authorization", "Bearer "+conformance.TransmitterAccessToken)
	recorder := httptest.NewRecorder()
	underTest.ServeHTTP(recorder, request)
	claims, _ := ssf.ParseClaims(recorder.Body.Bytes())
	return recorder.Code, claims
}

func TestTransmitterPlansAreCreatedWithAFixedTokenAndTheIssuerOfTheTransmitter(t *testing.T) {
	if len(conformance.TransmitterPlans) != 4 {
		t.Fatalf("%v", conformance.TransmitterPlans)
	}
	variant := conformance.TransmitterSSF10Push.Variant()
	if variant["ssf_delivery_mode"] != "push" || variant["ssf_auth_mode"] != "static" || variant["ssf_server_metadata"] != "discovery" || variant["ssf_profile"] != "default" {
		t.Fatalf("%v", variant)
	}
	// the plan of the CAEP Interoperability Profile fixes the profile itself
	if _, named := conformance.TransmitterCaepInterop10Poll.Variant()["ssf_profile"]; named {
		t.Fatal("the plan fixes the profile itself")
	}
	config, err := conformance.TransmitterCaepInterop10Poll.Config(underTestIssuer, "token")
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Alias string `json:"alias"`
		SSF   struct {
			Transmitter map[string]string `json:"transmitter"`
		} `json:"ssf"`
	}
	if err := json.Unmarshal(config, &parsed); err != nil || parsed.Alias != "easyssf-transmitter-caep-interop-1-0-poll" ||
		parsed.SSF.Transmitter["issuer"] != underTestIssuer || parsed.SSF.Transmitter["access_token"] != "token" {
		t.Fatalf("%s %v", config, err)
	}
	// a receiver has one stream here: the module that asks for a second may end as skipped
	if accepted := conformance.TransmitterSSF10Poll.AcceptedResults(conformance.PollEndpointPerStreamModule); len(accepted) != 2 {
		t.Fatalf("%v", accepted)
	}
	if accepted := conformance.TransmitterSSF10Poll.AcceptedResults(conformance.CaepInteropModule); len(accepted) != 1 || accepted[0] != "PASSED" {
		t.Fatalf("%v", accepted)
	}
}

func TestTransmitterUnderTestSendsTheCaepEventsWhenAVerificationIsRequested(t *testing.T) {
	underTest, err := conformance.NewTransmitterUnderTest(underTestIssuer, &http.Client{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer underTest.Stop(t.Context())
	// the metadata as the CAEP Interoperability Profile asks for it
	request := httptest.NewRequest(http.MethodGet, underTestIssuer+"/.well-known/ssf-configuration", nil)
	recorder := httptest.NewRecorder()
	underTest.ServeHTTP(recorder, request)
	metadata, err := ssf.ParseClaims(recorder.Body.Bytes())
	if err != nil || recorder.Code != 200 || metadata["issuer"] != underTestIssuer || !strings.Contains(recorder.Body.String(), "urn:ietf:rfc:6749") {
		t.Fatalf("%d %s", recorder.Code, recorder.Body.String())
	}
	status, created := callUnderTest(t, underTest, "POST", "/streams", ssf.Claims{})
	streamID, _ := created["stream_id"].(string)
	if audience := ssf.NewStreamConfiguration(created).Audience(); status != 201 || len(audience) != 1 || audience[0] != conformance.TransmitterAudience ||
		len(created["events_delivered"].([]any)) != 4 {
		t.Fatalf("%d %v", status, created)
	}
	if status, _ := callUnderTest(t, underTest, "POST", "/verify", ssf.Claims{"stream_id": streamID, "state": "state-1"}); status != 204 {
		t.Fatal(status)
	}
	// the verification event, and one of each of the CAEP events nobody triggers
	_, polled := callUnderTest(t, underTest, "POST", "/poll/"+streamID, ssf.Claims{})
	if sets := polled["sets"].(map[string]any); len(sets) != 5 {
		t.Fatalf("%v", polled)
	}
	// something of the application next to the endpoints is not the transmitter's to answer
	if status, _ := callUnderTest(t, underTest, "GET", "/api/users", nil); status != 404 {
		t.Fatal(status)
	}
	// every module gets a transmitter without streams, with the same key
	keys := func() string {
		recorder := httptest.NewRecorder()
		underTest.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, underTestIssuer+"/jwks", nil))
		return recorder.Body.String()
	}
	before := keys()
	if err := underTest.Reset(t.Context()); err != nil {
		t.Fatal(err)
	}
	if status, _ := callUnderTest(t, underTest, "GET", "/streams?stream_id="+streamID, nil); status != 404 || keys() != before {
		t.Fatal(status)
	}
}
