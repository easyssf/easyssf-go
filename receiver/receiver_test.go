package receiver_test

// The configured receiver: SsfReceiverOptionsValidator, SsfTransmitterFactory and the hosting
// integration tests of the .NET port.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/easyssf/easyssf-go/receiver"
	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/ssf/eventtypes"
	"github.com/easyssf/easyssf-go/ssftest"
)

func pushConfig(transmitter *ssftest.TestTransmitter) receiver.Config {
	config := receiver.DefaultConfig()
	config.TransmitterIssuer = transmitter.Issuer()
	config.ExpectedAudience = ssftest.Audience
	config.Push.ExpectedAuthHeader = secret
	return config
}

func TestConfigBindsFromJSONWithDefaultsAndKebabCaseKeys(t *testing.T) {
	config := receiver.DefaultConfig()
	err := json.Unmarshal([]byte(`{
		"transmitter-issuer": "https://idp.example/realms/demo",
		"delivery-method": "poll",
		"event-aliases": {"AcmeLoginCfg": "https://events.acme.example/login"},
		"oauth2": {"token-uri": "https://idp.example/token", "client-id": "app", "client-secret": "secret", "scopes": ["ssf.read"], "client-authentication-method": "post"},
		"stream": {"management": "receiver", "events-requested": ["CaepSessionRevoked"]},
		"poll": {"interval": "10s", "long-polling": true, "rate-limit": {"fallback-backoff": "2m"}},
		"set-validation": {"accepted-algorithms": ["RS256", "PS256"], "subject-compatibility": "legacy"},
		"dedup": {"lease": "90s"},
		"http": {"max-response-size": "1MB"},
		"revocation": {"ttl": "48h"},
		"session-termination": {"scim-attribute-claims": {"userName": "sub"}},
		"data": {"initialize-schema": "always", "table-prefix": "app.ssf_"},
		"transmitters": {"okta": {"transmitter-issuer": "https://okta.example", "expected-audience": "app"}}
	}`), &config)
	if err != nil {
		t.Fatal(err)
	}
	delivery, _ := config.Delivery()
	post, _ := config.OAuth2.AuthenticatesWithRequestBody()
	if delivery != ssf.Poll || config.OAuth2.Scopes[0] != "ssf.read" || !post || config.Stream.Management != receiver.StreamManagementReceiver ||
		config.Poll.Interval.Std() != 10*time.Second || !config.Poll.LongPolling || config.Poll.LongPollingHold.Std() != 30*time.Second ||
		config.Poll.RateLimit.FallbackBackoff.Std() != 2*time.Minute || len(config.EffectiveAcceptedAlgorithms()) != 2 ||
		config.Dedup.Lease.Std() != 90*time.Second || config.Revocation.TTL.Std() != 48*time.Hour || config.Push.EndpointPath != "/ssf/push" ||
		config.Transmitters["okta"].TransmitterIssuer != "https://okta.example" || len(config.AllTransmitters()) != 2 ||
		config.SessionTermination.EffectiveScimAttributeClaims()[0] != [2]string{"userName", "sub"} || config.Data.TablePrefix != "app.ssf_" ||
		config.HTTP.MaxResponseSize.Bytes() != 1<<20 {
		t.Fatalf("%+v", config)
	}
	if mode, _ := config.SubjectCompatibility(); mode != ssf.Legacy {
		t.Fatal("legacy")
	}
	if err := config.Validate(); err != nil {
		t.Fatal(err)
	}
	if eventtypes.Resolve("AcmeLoginCfg") != "AcmeLoginCfg" {
		t.Fatal("Validate registers nothing")
	}
	if _, err := receiver.New(config); err != nil {
		t.Fatal(err)
	}
	if eventtypes.Resolve("AcmeLoginCfg") != "https://events.acme.example/login" {
		t.Fatal("New registers the aliases")
	}
	if names := config.TransmitterNames(); len(names) != 2 || names[0] != "default" || names[1] != "okta" {
		t.Fatalf("%v", names)
	}
}

func TestByteSizeBindsLikeSpringsDataSize(t *testing.T) {
	for _, c := range []struct {
		text     string
		expected int64
	}{{"4MB", 4 << 20}, {"512kb", 512 << 10}, {" 1 GB ", 1 << 30}, {"10B", 10}, {"1048576", 1 << 20}, {"0", 0}} {
		var size receiver.ByteSize
		if err := size.UnmarshalText([]byte(c.text)); err != nil || size.Bytes() != c.expected {
			t.Errorf("%q: %d, %v", c.text, size.Bytes(), err)
		}
	}
	for _, text := range []string{"", "MB", "-1MB", "4 MiB", "1.5MB", "9999999TB"} {
		var size receiver.ByteSize
		if err := size.UnmarshalText([]byte(text)); err == nil {
			t.Errorf("%q: accepted as %d", text, size.Bytes())
		}
	}
	var fromNumber struct {
		Size receiver.ByteSize `json:"size"`
	}
	if err := json.Unmarshal([]byte(`{"size": 2048}`), &fromNumber); err != nil || fromNumber.Size.Bytes() != 2048 {
		t.Fatalf("%d, %v", fromNumber.Size.Bytes(), err)
	}
	if text, _ := receiver.ByteSize(receiver.DefaultMaxResponseSize).MarshalText(); string(text) != "4MB" {
		t.Fatal(string(text))
	}
	if text, _ := receiver.ByteSize(1536).MarshalText(); string(text) != "1536B" {
		t.Fatal(string(text))
	}
}

func TestValidationReportsEveryFailure(t *testing.T) {
	config := receiver.DefaultConfig()
	config.TransmitterIssuer = "http://idp.example"
	config.Push.EndpointPath = "ssf"
	config.Dedup.Capacity = 0
	config.OAuth2.TokenURI = "https://idp.example/token"
	config.SetValidation.AcceptedAlgorithms = []string{"HS256"}
	config.Data.TablePrefix = "bad prefix"
	config.Data.InitializeSchema = "sometimes"
	config.HTTP.MaxResponseSize = 0
	err := config.Validate()
	if err == nil {
		t.Fatal("invalid")
	}
	for _, expected := range []string{"transmitter-issuer", "https", "expected-audience", "oauth2.client-id", "accepted-algorithms", "push.endpoint-path", "dedup", "data.table-prefix", "data.initialize-schema", "http.max-response-size"} {
		if !strings.Contains(err.Error(), expected) {
			t.Errorf("missing %q in %v", expected, err)
		}
	}
	// poll without an endpoint
	poll := receiver.DefaultConfig()
	poll.TransmitterIssuer = "https://idp.example"
	poll.DeliveryMethod = "poll"
	poll.ExpectedAudience = "a"
	if err := poll.Validate(); err == nil || !strings.Contains(err.Error(), "poll.endpoint-url") {
		t.Fatalf("%v", err)
	}
	// a managed push stream needs the delivery endpoint
	managed := receiver.DefaultConfig()
	managed.TransmitterIssuer = "https://idp.example"
	managed.Stream.Management = receiver.StreamManagementReceiver
	if err := managed.Validate(); err == nil || !strings.Contains(err.Error(), "push.delivery-endpoint-url") {
		t.Fatalf("%v", err)
	}
}

func TestBuildsAPushReceiverAndHandlesSetsEndToEnd(t *testing.T) {
	transmitter := ssftest.New()
	r := &recorder{}
	rcv, err := receiver.New(pushConfig(transmitter), receiver.WithHTTPClient(transmitter.Client), receiver.WithHandler(receiver.ForEvent("CaepSessionRevoked", r)))
	if err != nil {
		t.Fatal(err)
	}
	rcv.Start(ctx)
	defer rcv.Stop(ctx)
	if rcv.PushEndpointPath() != "/ssf/push" || len(rcv.Transmitters()) != 1 {
		t.Fatal("defaults")
	}
	push := rcv.PushHandler()
	set := []byte(transmitter.Set("CaepSessionRevoked", ssf.Complex(alice(transmitter), ssf.Opaque("s1"))))
	if push.Handle(ctx, "", set).Status != 401 || push.Handle(ctx, secret, set).Status != 202 || r.count.Load() != 1 {
		t.Fatal("handled")
	}
	// the built-in revocation handler filled the store
	if !revoked(t, rcv.TokenRevocationStore(), receiver.TokenClaims{Issuer: transmitter.Issuer(), Subject: "alice", SessionID: "s1", IssuedAt: time.Now()}) {
		t.Fatal("revoked")
	}
	// a duplicate is accepted but not handled again
	if push.Handle(ctx, secret, set).Status != 202 || r.count.Load() != 1 {
		t.Fatal("duplicate")
	}
	health := rcv.Health(ctx)
	if health.Status != receiver.HealthHealthy || health.Transmitters[0].Delivery != "push" || !health.Transmitters[0].MetadataResolved {
		t.Fatalf("%+v", health)
	}
}

func TestHealthIsDegradedUntilTheTransmitterWasReached(t *testing.T) {
	transmitter := ssftest.WithMetadata(ssftest.MetadataNone, "")
	rcv, err := receiver.New(pushConfig(transmitter), receiver.WithHTTPClient(transmitter.Client))
	if err != nil {
		t.Fatal(err)
	}
	health := rcv.Health(ctx)
	if health.Status != receiver.HealthDegraded || health.Transmitters[0].MetadataResolved || health.Transmitters[0].Name != "default" {
		t.Fatalf("%+v", health)
	}
	// a SET cannot be verified without the keys: 503, the transmitter delivers it again
	set := []byte(transmitter.Set("CaepSessionRevoked", alice(transmitter)))
	if rcv.PushHandler().Handle(ctx, secret, set).Status != 503 {
		t.Fatal("503")
	}
}

func TestPollingReceiverRegistersItsStreamAndPolls(t *testing.T) {
	transmitter := ssftest.New()
	config := receiver.DefaultConfig()
	config.TransmitterIssuer = transmitter.Issuer()
	config.DeliveryMethod = "poll"
	config.OAuth2 = receiver.OAuth2Config{TokenURI: transmitter.TokenURL(), ClientID: ssftest.ClientID, ClientSecret: ssftest.ClientSecret}
	config.Stream.Management = receiver.StreamManagementReceiver
	config.Poll.Interval = receiver.D(100 * time.Millisecond)
	r := &recorder{}
	rcv, err := receiver.New(config, receiver.WithHTTPClient(transmitter.Client), receiver.WithHandler(r))
	if err != nil {
		t.Fatal(err)
	}
	rcv.Start(ctx)
	ssftest.Eventually(t, 5*time.Second, "the stream", func() bool { return len(transmitter.Streams()) > 0 })
	stream := transmitter.Streams()[0]
	if ssf.StringMember(ssf.ObjectMember(stream, "delivery"), "method") != ssf.PollURI {
		t.Fatal("poll stream")
	}
	// the audience of the stream is the audience the verifier expects
	audience := ssf.Audiences(stream["aud"])[0]
	claims := transmitter.SetClaims("CaepSessionRevoked", alice(transmitter))
	claims["aud"] = audience
	transmitter.QueueSet(transmitter.SignSET(claims))
	ssftest.Eventually(t, 5*time.Second, "the SET", func() bool { return r.count.Load() == 1 })
	ssftest.Eventually(t, 5*time.Second, "the acknowledgement", func() bool { return len(transmitter.AcknowledgedSets()) == 1 })
	// a SET for another audience is reported
	transmitter.QueueSet(transmitter.Set("CaepSessionRevoked", ssf.IssSub(transmitter.Issuer(), "bob")))
	ssftest.Eventually(t, 5*time.Second, "the error report", func() bool { return len(transmitter.ReportedErrors()) == 1 })
	if transmitter.ReportedErrors()[0].Code != "invalid_audience" {
		t.Fatal("invalid_audience")
	}
	health := rcv.Health(ctx)
	if health.Status != receiver.HealthHealthy || health.Transmitters[0].Delivery != "poll" || health.Transmitters[0].StreamID == "" || health.Transmitters[0].LastSuccessfulPollAt.IsZero() {
		t.Fatalf("%+v", health)
	}
	rcv.Stop(ctx)
	if rcv.Transmitters()[0].Poller.IsRunning() {
		t.Fatal("stopped")
	}
}

func TestSetsAreLeftForRedeliveryUntilTheStreamTellsTheAudience(t *testing.T) {
	transmitter := ssftest.New()
	transmitter.SetAvailable(false)
	config := receiver.DefaultConfig()
	config.TransmitterIssuer = transmitter.Issuer()
	config.TransmitterAccessToken = ssftest.AccessToken
	config.Stream.Management = receiver.StreamManagementReceiver
	config.Push.DeliveryEndpointURL = "https://app.example/ssf/push"
	rcv, err := receiver.New(config, receiver.WithHTTPClient(transmitter.Client))
	if err != nil {
		t.Fatal(err)
	}
	push := rcv.PushHandler()
	set := []byte(transmitter.Set("CaepSessionRevoked", alice(transmitter)))
	if push.Handle(ctx, "", set).Status != 503 {
		t.Fatal("the stream is not registered yet")
	}
	transmitter.SetAvailable(true)
	rcv.Start(ctx)
	defer rcv.Stop(ctx)
	ssftest.Eventually(t, 5*time.Second, "the stream", func() bool { return len(transmitter.Streams()) > 0 })
	if push.Handle(ctx, "", set).Status != 400 {
		t.Fatal("wrong audience now that the stream tells it")
	}
	claims := transmitter.SetClaims("CaepSessionRevoked", alice(transmitter))
	claims["aud"] = ssf.Audiences(transmitter.Streams()[0]["aud"])[0]
	if push.Handle(ctx, "", []byte(transmitter.SignSET(claims))).Status != 202 {
		t.Fatal("accepted")
	}
}

func TestCustomizerReplacesPartsBeforeTheTransmitterIsBuilt(t *testing.T) {
	transmitter := ssftest.New()
	var seen []string
	rcv, err := receiver.New(pushConfig(transmitter), receiver.WithHTTPClient(transmitter.Client),
		receiver.WithTransmitterCustomizer(func(t *receiver.Transmitter) {
			seen = append(seen, t.Name)
			t.PushAuthorizationHeader = "Bearer custom"
		}))
	if err != nil || len(seen) != 1 || seen[0] != "default" {
		t.Fatalf("%v %v", seen, err)
	}
	set := []byte(transmitter.Set("CaepSessionRevoked", alice(transmitter)))
	if rcv.PushHandler().Handle(ctx, "Bearer custom", set).Status != 202 {
		t.Fatal("custom header")
	}
}

func TestSessionTerminatorIsCalledForSessionEvents(t *testing.T) {
	transmitter := ssftest.New()
	var terminated []*ssf.Subject
	terminator := receiver.SessionTerminatorFunc(func(_ context.Context, subject *ssf.Subject, _ []string) (int, error) {
		terminated = append(terminated, subject)
		return 1, nil
	})
	rcv, err := receiver.New(pushConfig(transmitter), receiver.WithHTTPClient(transmitter.Client), receiver.WithSessionTerminator(terminator))
	if err != nil {
		t.Fatal(err)
	}
	set := []byte(transmitter.Set("CaepSessionRevoked", ssf.Complex(alice(transmitter), ssf.Opaque("s1"))))
	if rcv.PushHandler().Handle(ctx, secret, set).Status != 202 || len(terminated) != 1 || terminated[0].SessionID() != "s1" {
		t.Fatal("terminated")
	}
}

func TestEventActionsSayWhatAnEventDoes(t *testing.T) {
	config := receiver.DefaultConfig()
	sessionRevoked, credentialChange, accountDisabled := eventtypes.CaepSessionRevoked, eventtypes.CaepCredentialChange, eventtypes.RiscAccountDisabled
	// the defaults, of session termination
	if actions := config.ResolvedEventActions(); len(actions) != 2 || actions[sessionRevoked] != receiver.ActionTerminateSession || actions[credentialChange] != receiver.ActionLogoutUser {
		t.Fatalf("%v", actions)
	}
	// entries add to the defaults, by alias or URI, in any case; ignore takes a default away
	config.EventActions = map[string]string{"CaepCredentialChange": " Require_Authentication ", accountDisabled: "logout-user", "CaepSessionRevoked": "ignore", "CaepRiskLevelChange": "notify"}
	actions := config.ResolvedEventActions()
	if len(actions) != 3 || actions[credentialChange] != receiver.ActionRequireAuthentication || actions[accountDisabled] != receiver.ActionLogoutUser ||
		actions[eventtypes.CaepRiskLevelChange] != "notify" {
		t.Fatalf("%v", actions)
	}
	// the lists that were there before replace the events of their action
	config = receiver.DefaultConfig()
	config.EventActions = map[string]string{"CaepRiskLevelChange": "log"}
	config.SessionTermination.UserEventTypes = []string{"RiscAccountDisabled"} //nolint:staticcheck // the deprecated lists are still read
	actions = config.ResolvedEventActions()
	if len(actions) != 3 || actions[accountDisabled] != receiver.ActionLogoutUser || actions[sessionRevoked] != receiver.ActionTerminateSession || actions[eventtypes.CaepRiskLevelChange] != receiver.ActionLog {
		t.Fatalf("%v", actions)
	}
	// an event type of the list of sessions that logs the user out, by its default, keeps doing that
	config = receiver.DefaultConfig()
	config.SessionTermination.SessionEventTypes = []string{"CaepSessionRevoked", "CaepCredentialChange"} //nolint:staticcheck // the deprecated lists are still read
	actions = config.ResolvedEventActions()
	if len(actions) != 2 || actions[sessionRevoked] != receiver.ActionTerminateSession || actions[credentialChange] != receiver.ActionLogoutUser {
		t.Fatalf("%v", actions)
	}
	// without session termination there are no defaults, and its lists are not read: what is
	// left is what the entries say
	config.SessionTermination.Enabled = false
	config.EventActions = map[string]string{"https://schemas.openid.net/secevent/wise/event-type/workload-compromised": "isolate"}
	actions = config.ResolvedEventActions()
	if len(actions) != 1 || actions["https://schemas.openid.net/secevent/wise/event-type/workload-compromised"] != "isolate" {
		t.Fatalf("%v", actions)
	}
}

// loginRequirer is a session terminator that can take the login out of a session.
type loginRequirer struct {
	terminated, asked []*ssf.Subject
}

func (l *loginRequirer) TerminateSessions(_ context.Context, subject *ssf.Subject, _ []string) (int, error) {
	l.terminated = append(l.terminated, subject)
	return 1, nil
}

func (l *loginRequirer) RequireAuthentication(_ context.Context, subject *ssf.Subject, _ []string) (int, error) {
	l.asked = append(l.asked, subject)
	return 1, nil
}

func TestReceiverAppliesTheActionsEventTypesAreMappedTo(t *testing.T) {
	transmitter := ssftest.New()
	config := pushConfig(transmitter)
	config.SubjectIssuers = []string{idp}
	config.EventActions = map[string]string{"CaepCredentialChange": "require-authentication", "CaepRiskLevelChange": "notify", "RiscAccountDisabled": "logout-user"}
	sessions := &loginRequirer{}
	var notified, loggedOut []string
	notify := receiver.EventActionFunc("notify", func(_ context.Context, event ssf.Event, _ *receiver.Context) error {
		notified = append(notified, ssf.EventAlias(event))
		return nil
	})
	// an action of the application with the name of one of the receiver takes its place
	logout := receiver.EventActionFunc(receiver.ActionLogoutUser, func(_ context.Context, event ssf.Event, _ *receiver.Context) error {
		loggedOut = append(loggedOut, ssf.EventAlias(event))
		return nil
	})
	rcv, err := receiver.New(config, receiver.WithHTTPClient(transmitter.Client), receiver.WithSessionTerminator(sessions), receiver.WithEventAction(notify, logout))
	if err != nil {
		t.Fatal(err)
	}
	for _, eventType := range []string{"CaepCredentialChange", "CaepRiskLevelChange", "RiscAccountDisabled", "CaepSessionRevoked"} {
		if response := rcv.PushHandler().Handle(ctx, secret, []byte(transmitter.Set(eventType, ssf.IssSub(idp, "alice")))); response.Status != 202 {
			t.Fatalf("%s: %+v", eventType, response)
		}
	}
	if len(sessions.asked) != 1 || len(sessions.terminated) != 1 || len(notified) != 1 || notified[0] != "CaepRiskLevelChange" ||
		len(loggedOut) != 1 || loggedOut[0] != "RiscAccountDisabled" {
		t.Fatalf("%d asked, %d terminated, %v notified, %v logged out", len(sessions.asked), len(sessions.terminated), notified, loggedOut)
	}

	// an action nobody has fails the start, and names the entry
	_, err = receiver.New(config, receiver.WithHTTPClient(transmitter.Client), receiver.WithSessionTerminator(sessions))
	if err == nil || !strings.Contains(err.Error(), "easyssf.receiver.event-actions.CaepRiskLevelChange") || !strings.Contains(err.Error(), `"notify"`) ||
		!strings.Contains(err.Error(), "require-authentication") {
		t.Fatal(err)
	}
}

func TestEventActionsAreAppliedWithoutSessionTermination(t *testing.T) {
	transmitter := ssftest.New()
	compromised := "https://schemas.openid.net/secevent/wise/event-type/workload-compromised"
	var log bytes.Buffer
	config := pushConfig(transmitter)
	// a receiver of workload events: no sessions, and a subject that is a URI
	config.SessionTermination.Enabled = false
	config.EventActions = map[string]string{compromised: "isolate", "CaepRiskLevelChange": "log", "CaepSessionRevoked": "terminate-session",
		"RiscAccountDisabled": "logout-user"}
	var isolated []string
	isolate := receiver.EventActionFunc("isolate", func(_ context.Context, event ssf.Event, set *receiver.Context) error {
		isolated = append(isolated, set.SubjectFor(event.EventType()).Identifier().Value())
		return nil
	})
	rcv, err := receiver.New(config, receiver.WithHTTPClient(transmitter.Client), receiver.WithEventAction(isolate),
		receiver.WithLogger(slog.New(slog.NewTextHandler(&log, nil))))
	if err != nil {
		t.Fatal(err)
	}
	// an action for the sessions that cannot be applied is worth a word when the receiver starts:
	// for what the configuration names, not for what a default says
	if !strings.Contains(log.String(), "which is not applied") || !strings.Contains(log.String(), "event=RiscAccountDisabled action=logout-user") ||
		strings.Contains(log.String(), "event=CaepSessionRevoked") {
		t.Fatalf("no warning: %s", log.String())
	}
	workload := ssf.Claims{"format": "uri", "uri": "spiffe://trust.example/payments"}
	for _, eventType := range []string{compromised, eventtypes.CaepRiskLevelChange, eventtypes.CaepSessionRevoked} {
		if response := rcv.PushHandler().Handle(ctx, secret, []byte(transmitter.Set(eventType, workload))); response.Status != 202 {
			t.Fatalf("%s: %+v", eventType, response)
		}
	}
	if len(isolated) != 1 || isolated[0] != "spiffe://trust.example/payments" {
		t.Fatalf("%v", isolated)
	}
	if !strings.Contains(log.String(), "event logged") || !strings.Contains(log.String(), "CaepRiskLevelChange") {
		t.Fatalf("not logged: %s", log.String())
	}
}

func TestUserAgentIsSentWhenConfigured(t *testing.T) {
	transmitter := ssftest.New()
	config := pushConfig(transmitter)
	config.HTTP.UserAgent = "my-app/1.0"
	rcv, err := receiver.New(config, receiver.WithHTTPClient(transmitter.Client))
	if err != nil {
		t.Fatal(err)
	}
	rcv.PushHandler().Handle(ctx, secret, []byte(transmitter.Set("CaepSessionRevoked", alice(transmitter))))
	if transmitter.LastUserAgent() != "my-app/1.0" {
		t.Fatalf("%q", transmitter.LastUserAgent())
	}
}

func TestFailedValidationRegistersNoAliasSoALaterConfigurationMayMapItDifferently(t *testing.T) {
	invalid := receiver.DefaultConfig()
	invalid.TransmitterIssuer = "https://idp.example"
	invalid.ExpectedAudience = "app"
	invalid.EventAliases = map[string]string{"PurityTestAlias": "urn:acme:a"}
	invalid.Push.EndpointPath = "no-slash"
	if err := invalid.Validate(); err == nil {
		t.Fatal("invalid")
	}
	if eventtypes.Resolve("PurityTestAlias") != "PurityTestAlias" {
		t.Fatal("a failed validation registered the alias")
	}
	later := receiver.DefaultConfig()
	later.TransmitterIssuer = "https://idp.example"
	later.ExpectedAudience = "app"
	later.EventAliases = map[string]string{"PurityTestAlias": "urn:acme:b"}
	if err := later.Validate(); err != nil {
		t.Fatal(err)
	}
	if eventtypes.Resolve("PurityTestAlias") != "PurityTestAlias" {
		t.Fatal("a passed validation registered the alias")
	}
	if err := eventtypes.RegisterAlias("PurityTestAlias", "urn:acme:b"); err != nil {
		t.Fatal(err)
	}
	conflicting := later
	conflicting.EventAliases = map[string]string{"PurityTestAlias": "urn:acme:c"}
	if err := conflicting.Validate(); err == nil || !strings.Contains(err.Error(), "event-aliases.PurityTestAlias") {
		t.Fatalf("%v", err)
	}
}

func TestReceiverStartsAgainAfterTheContextOfStartWasCancelled(t *testing.T) {
	transmitter := ssftest.New()
	config := receiver.DefaultConfig()
	config.TransmitterIssuer = transmitter.Issuer()
	config.TransmitterAccessToken = ssftest.AccessToken
	config.Stream.Management = receiver.StreamManagementReceiver
	config.Stream.EventsRequested = []string{"CaepSessionRevoked"}
	config.Push.DeliveryEndpointURL = "https://app.example/ssf/push"
	config.Push.ExpectedAuthHeader = "Bearer s3cr3t"
	rcv, err := receiver.New(config, receiver.WithHTTPClient(transmitter.Client))
	if err != nil {
		t.Fatal(err)
	}
	registrar := rcv.Transmitters()[0].Registrar
	first, cancel := context.WithCancel(ctx)
	rcv.Start(first)
	ssftest.Eventually(t, 5*time.Second, "the stream", func() bool { return registrar.State() == receiver.StreamRegistered })
	cancel()
	ssftest.Eventually(t, 5*time.Second, "the registrar to end", func() bool { return !registrar.IsRunning() })
	rcv.Start(ctx)
	if !registrar.IsRunning() {
		t.Fatal("not started again")
	}
	rcv.Stop(ctx)
	if registrar.IsRunning() {
		t.Fatal("not stopped")
	}
}

// PerTransmitterPushEndpointIntegrationTests of the Spring Boot starter

func post(handler http.Handler, path, authorization, body string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	if authorization != "" {
		request.Header.Set("Authorization", authorization)
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

// pushing is a receiver with two transmitters that push and one that is polled.
func pushing(t *testing.T, endpoints string) (first, second *ssftest.TestTransmitter, rcv *receiver.Receiver) {
	t.Helper()
	first = ssftest.WithMetadata(ssftest.MetadataSSF, "first.example")
	second = ssftest.WithMetadata(ssftest.MetadataSSF, "second.example")
	polled := ssftest.WithMetadata(ssftest.MetadataSSF, "polled.example")
	config := receiver.DefaultConfig()
	config.TransmitterIssuer = first.Issuer()
	config.ExpectedAudience = ssftest.Audience
	config.Push.ExpectedAuthHeader = "Bearer first"
	config.Push.Endpoints = endpoints
	other := receiver.DefaultTransmitterConfig()
	other.TransmitterIssuer = second.Issuer()
	other.ExpectedAudience = ssftest.Audience
	other.Push.ExpectedAuthHeader = "Bearer second"
	poll := receiver.DefaultTransmitterConfig()
	poll.TransmitterIssuer = polled.Issuer()
	poll.ExpectedAudience = ssftest.Audience
	poll.DeliveryMethod = "poll"
	poll.Poll.EndpointURL = polled.PollURL()
	poll.Poll.AutoStartup = false
	config.Transmitters = map[string]receiver.TransmitterConfig{"second": other, "polled": poll}
	rcv, err := receiver.New(config, receiver.WithHTTPClient(ssftest.ClientFor(first, second, polled)))
	if err != nil {
		t.Fatal(err)
	}
	return first, second, rcv
}

func TestServesAnEndpointPerTransmitterNextToTheSharedOne(t *testing.T) {
	first, second, rcv := pushing(t, "both")
	endpoints := rcv.PushEndpoints()
	setOf := func(transmitter *ssftest.TestTransmitter) string {
		return transmitter.Set("CaepSessionRevoked", alice(transmitter))
	}
	if post(endpoints, "/ssf/push", "Bearer first", setOf(first)).Code != 202 || post(endpoints, "/ssf/push", "Bearer second", setOf(second)).Code != 202 {
		t.Fatal("the shared endpoint tells the transmitters apart by the issuer of the SET")
	}
	if post(endpoints, "/ssf/push/default", "Bearer first", setOf(first)).Code != 202 || post(endpoints, "/ssf/push/second", "Bearer second", setOf(second)).Code != 202 {
		t.Fatal("the endpoint of a transmitter")
	}
	// the header of the transmitter of the endpoint, checked before the body is read
	request := httptest.NewRequest(http.MethodPost, "/ssf/push/second", unread{t})
	request.Header.Set("Authorization", "Bearer first")
	response := httptest.NewRecorder()
	endpoints.ServeHTTP(response, request)
	if response.Code != 401 {
		t.Fatalf("%d", response.Code)
	}
	// a valid SET of another transmitter of the receiver
	wrong := post(endpoints, "/ssf/push/second", "Bearer second", setOf(first))
	if wrong.Code != 400 || !strings.Contains(wrong.Body.String(), "invalid_issuer") {
		t.Fatalf("%d %s", wrong.Code, wrong.Body)
	}
	// no transmitter of that name, one that is polled, and paths below
	for _, path := range []string{"/ssf/push/unknown", "/ssf/push/polled", "/ssf/push/", "/ssf/push/second/more", "/ssf/pushy", "/other"} {
		if code := post(endpoints, path, "Bearer second", setOf(second)).Code; code != 404 {
			t.Fatalf("%s: %d", path, code)
		}
	}
	if rcv.PushHandlerFor("second") == nil || rcv.PushHandlerFor("polled") != nil || rcv.PushHandlerFor("unknown") != nil {
		t.Fatal("a handler per transmitter that pushes")
	}
}

func TestServesTheEndpointsTheConfigurationAsksFor(t *testing.T) {
	first, _, shared := pushing(t, "")
	set := func() string { return first.Set("CaepSessionRevoked", alice(first)) }
	if post(shared.PushEndpoints(), "/ssf/push", "Bearer first", set()).Code != 202 || post(shared.PushEndpoints(), "/ssf/push/default", "Bearer first", set()).Code != 404 {
		t.Fatal("shared, the default: the endpoint for all transmitters only")
	}
	_, _, perTransmitter := pushing(t, "per-transmitter")
	if post(perTransmitter.PushEndpoints(), "/ssf/push", "Bearer first", set()).Code != 404 || post(perTransmitter.PushEndpoints(), "/ssf/push/default", "Bearer first", set()).Code != 202 {
		t.Fatal("per-transmitter: no shared endpoint")
	}
	config := pushConfig(first)
	config.Push.Endpoints = "each"
	if err := config.Validate(); err == nil || !strings.Contains(err.Error(), "push.endpoints") {
		t.Fatal(err)
	}
	// a single transmitter has its endpoint as well
	config.Push.Endpoints = "PER_TRANSMITTER"
	single, err := receiver.New(config, receiver.WithHTTPClient(first.Client))
	if err != nil {
		t.Fatal(err)
	}
	if post(single.PushEndpoints(), "/ssf/push/default", secret, set()).Code != 202 || post(single.PushEndpoints(), "/ssf/push/default", "Bearer wrong", set()).Code != 401 {
		t.Fatal("the endpoint of the default transmitter")
	}
}

func TestNewSettingsBindFromJSON(t *testing.T) {
	config := receiver.DefaultConfig()
	document := `{
		"transmitter-issuer": "https://ssf.example",
		"subject-issuers": ["https://idp.example"],
		"expected-audience": "https://app.example",
		"poll": {"allow-empty-response": true},
		"push": {"endpoints": "both"},
		"oauth2": {"token-uri": "https://idp.example/token", "client-id": "app", "client-authentication-method": "private-key-jwt",
			"private-key-jwt": {"private-key": "file:/etc/ssf/receiver.key", "key-id": "k1", "algorithm": "PS256", "audience": "https://idp.example"},
			"client-assertion": {"file": "/var/run/secrets/tokens/ssf"}}
	}`
	decoder := json.NewDecoder(strings.NewReader(document))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&config); err != nil {
		t.Fatal(err)
	}
	if err := config.Validate(); err != nil {
		t.Fatal(err)
	}
	method, _ := config.OAuth2.AuthenticationMethod()
	mode, _ := config.Push.PushEndpoints()
	if len(config.SubjectIssuers) != 1 || !config.Poll.AllowEmptyResponse || mode != receiver.PushEndpointsBoth || method != receiver.PrivateKeyJWT ||
		config.OAuth2.PrivateKeyJWT.KeyID != "k1" || config.OAuth2.PrivateKeyJWT.Algorithm != "PS256" || config.OAuth2.PrivateKeyJWT.Audience != "https://idp.example" ||
		config.OAuth2.ClientAssertion.File != "/var/run/secrets/tokens/ssf" {
		t.Fatalf("%+v", config)
	}
	defaults := receiver.DefaultConfig()
	if algorithms := strings.Join(defaults.EffectiveAcceptedAlgorithms(), " "); algorithms != "RS256 RS384 RS512 PS256 PS384 PS512 ES384 ES512" {
		t.Fatal(algorithms)
	}
	for name, expected := range map[string]string{"": receiver.ClientSecretBasic, "basic": receiver.ClientSecretBasic, "POST": receiver.ClientSecretPost,
		"client_secret_post": receiver.ClientSecretPost, "private_key_jwt": receiver.PrivateKeyJWT, "client-assertion": receiver.ClientAssertion,
		"tls-client-auth": receiver.TLSClientAuth, "self_signed_tls_client_auth": receiver.TLSClientAuth} {
		oauth2 := receiver.OAuth2Config{ClientAuthenticationMethod: name}
		if method, ok := oauth2.AuthenticationMethod(); !ok || method != expected {
			t.Fatalf("%q: %q", name, method)
		}
	}
	// without a secret: tls-client-auth needs the client id, client-assertion not even that
	config.OAuth2.ClientAuthenticationMethod, config.OAuth2.ClientID = "tls-client-auth", ""
	if err := config.Validate(); err == nil || !strings.Contains(err.Error(), "oauth2.client-id") {
		t.Fatal(err)
	}
	config.OAuth2.ClientAuthenticationMethod = "client-assertion"
	if err := config.Validate(); err != nil {
		t.Fatal(err)
	}
	config.OAuth2.ClientAuthenticationMethod = "none"
	if err := config.Validate(); err == nil || !strings.Contains(err.Error(), "client-authentication-method") {
		t.Fatal(err)
	}
}

// SsfReceiverAutoConfigurationTests of the starter: the age of a SET, the policies of the
// application, the names of event types in a configuration, and issuers the stores cannot keep

func oldSet(transmitter *ssftest.TestTransmitter, eventType string, age time.Duration) []byte {
	claims := transmitter.SetClaims(eventType, alice(transmitter))
	claims["iat"] = time.Now().Add(-age).Unix()
	return []byte(transmitter.SignSET(claims))
}

func TestSETIsRefusedThatIsOlderThanTheConfigurationSays(t *testing.T) {
	transmitter := ssftest.New()
	config := pushConfig(transmitter)
	document := `{"set-validation": {"max-age": "6h", "event-max-age": {"caep": "1h", "caepsessionrevoked": "5m"}}}`
	if err := json.Unmarshal([]byte(document), &config); err != nil {
		t.Fatal(err)
	}
	if config.SetValidation.MaxAge.Std() != 6*time.Hour || config.SetValidation.EventMaxAge["caep"].Std() != time.Hour || !config.SetValidation.RequireTypeHeader {
		t.Fatalf("%+v", config.SetValidation)
	}
	rcv, err := receiver.New(config, receiver.WithHTTPClient(transmitter.Client))
	if err != nil {
		t.Fatal(err)
	}
	for _, sent := range []struct {
		eventType string
		age       time.Duration
		status    int
	}{
		{"CaepSessionRevoked", time.Minute, 202}, {"CaepSessionRevoked", 10 * time.Minute, 400},
		{"CaepCredentialChange", 10 * time.Minute, 202}, {"CaepCredentialChange", 2 * time.Hour, 400},
		{"RiscAccountDisabled", 2 * time.Hour, 202}, {"RiscAccountDisabled", 7 * time.Hour, 400},
	} {
		response := rcv.PushHandler().Handle(ctx, secret, oldSet(transmitter, sent.eventType, sent.age))
		if response.Status != sent.status || (sent.status == 400 && !strings.Contains(string(response.Body), "invalid_request")) {
			t.Fatalf("%s of %s: %+v %s", sent.eventType, sent.age, response, response.Body)
		}
	}
	// nothing is refused by default: RFC 8417 does not limit the age of a SET
	rcv, err = receiver.New(pushConfig(transmitter), receiver.WithHTTPClient(transmitter.Client))
	if err != nil {
		t.Fatal(err)
	}
	if response := rcv.PushHandler().Handle(ctx, secret, oldSet(transmitter, "CaepSessionRevoked", 30*24*time.Hour)); response.Status != 202 {
		t.Fatalf("%+v", response)
	}
}

func TestAgeLimitForNothingFailsTheValidation(t *testing.T) {
	transmitter := ssftest.New()
	config := pushConfig(transmitter)
	config.SetValidation.MaxAge = receiver.D(-time.Minute)
	config.SetValidation.EventMaxAge = map[string]receiver.Duration{"CaepSessionRevokd": receiver.D(time.Minute), "risc": 0,
		"VendorThing": receiver.D(time.Minute), "vendorother": receiver.D(time.Minute), "https://events.example/billing/": receiver.D(time.Minute)}
	// an alias of the configuration is one, though it is registered only once the receiver is built
	config.EventAliases = map[string]string{"VendorThing": "https://vendor.example/events/max-age-thing", "VendorOther": "https://vendor.example/events/max-age-other"}
	err := config.Validate()
	if err == nil {
		t.Fatal("expected failures")
	}
	for _, expected := range []string{"easyssf.receiver.set-validation.max-age: must be positive",
		"easyssf.receiver.set-validation.event-max-age.CaepSessionRevokd: 'CaepSessionRevokd' is no event type",
		"easyssf.receiver.set-validation.event-max-age.risc: must be positive"} {
		if !strings.Contains(err.Error(), expected) {
			t.Fatalf("missing %q in %v", expected, err)
		}
	}
	if strings.Contains(err.Error(), "VendorThing") || strings.Contains(err.Error(), "vendorother") || strings.Contains(err.Error(), "billing") {
		t.Fatal(err)
	}
	// and of a transmitter with a name, under its own key
	config = pushConfig(transmitter)
	other := receiver.DefaultTransmitterConfig()
	other.TransmitterIssuer, other.ExpectedAudience = "https://other.example", ssftest.Audience
	other.SetValidation.EventMaxAge = map[string]receiver.Duration{"nothing": receiver.D(time.Minute)}
	config.Transmitters = map[string]receiver.TransmitterConfig{"other": other}
	if err := config.Validate(); err == nil || !strings.Contains(err.Error(), "easyssf.receiver.transmitters.other.set-validation.event-max-age.nothing") {
		t.Fatal(err)
	}
	// what ends like a namespace and is the start of no URI is one for nothing as well
	other.SetValidation.EventMaxAge = map[string]receiver.Duration{"foo/": receiver.D(time.Minute)}
	config.Transmitters = map[string]receiver.TransmitterConfig{"other": other}
	if err := config.Validate(); err == nil || !strings.Contains(err.Error(), "easyssf.receiver.transmitters.other.set-validation.event-max-age.foo/: 'foo/' is the start of no event type") {
		t.Fatal(err)
	}
}

// SsfSetMaxAgeEnvironmentTests: a family of event types of the application, a profile that is
// still a draft for instance, is named in the settings of the application and then where a
// family is named.
func TestEventFamilyOfTheConfigurationIsNamedWhereAFamilyIsNamed(t *testing.T) {
	namespace := "https://schemas.openid.example/go-family/event-type/"
	var settings ssf.Settings
	if err := json.Unmarshal([]byte(`{"event-families": {"go-family": "`+namespace+`"}}`), &settings); err != nil {
		t.Fatal(err)
	}
	if err := settings.Apply(); err != nil {
		t.Fatal(err)
	}
	transmitter := ssftest.New()
	config := pushConfig(transmitter)
	// as an environment variable has the name
	config.SetValidation.EventMaxAge = map[string]receiver.Duration{"GO-FAMILY": receiver.D(5 * time.Minute)}
	rcv, err := receiver.New(config, receiver.WithHTTPClient(transmitter.Client))
	if err != nil {
		t.Fatal(err)
	}
	old := rcv.PushHandler().Handle(ctx, secret, oldSet(transmitter, namespace+"thing-happened", 10*time.Minute))
	if old.Status != 400 || !strings.Contains(string(old.Body), "thing-happened") {
		t.Fatalf("%+v %s", old, old.Body)
	}
	if recent := rcv.PushHandler().Handle(ctx, secret, oldSet(transmitter, namespace+"thing-happened", time.Minute)); recent.Status != 202 {
		t.Fatalf("%+v %s", recent, recent.Body)
	}
}

func TestEventFamilyWithTheNameOfAnEventTypeIsRefusedAndTakesNoAgeLimit(t *testing.T) {
	err := ssf.Settings{EventFamilies: map[string]ssf.EventFamily{"caepsessionrevoked": {Namespace: "urn:example:unrelated:"}}}.Apply()
	var refused *ssf.SettingsError
	if !errors.As(err, &refused) || refused.Setting != ssf.SettingEventFamily || refused.Name != "caepsessionrevoked" {
		t.Fatal(err)
	}
	// the age limit is the one of the event type
	transmitter := ssftest.New()
	config := pushConfig(transmitter)
	config.SetValidation.EventMaxAge = map[string]receiver.Duration{"caepsessionrevoked": receiver.D(5 * time.Minute)}
	rcv, err := receiver.New(config, receiver.WithHTTPClient(transmitter.Client))
	if err != nil {
		t.Fatal(err)
	}
	if old := rcv.PushHandler().Handle(ctx, secret, oldSet(transmitter, "CaepSessionRevoked", 10*time.Minute)); old.Status != 400 {
		t.Fatalf("%+v", old)
	}
}

func TestStreamOfTheReceiverAsksForTheEventTypesOfAFamilyByItsName(t *testing.T) {
	namespace := "https://events.acme.example/requested/"
	err := ssf.Settings{EventFamilies: map[string]ssf.EventFamily{
		"acme-requested": {Namespace: namespace, EventTypes: []string{"thing-happened", "thing-ended"}},
		"acme-unnamed":   {Namespace: "https://events.acme.example/unnamed/"}}}.Apply()
	if err != nil {
		t.Fatal(err)
	}
	transmitter := ssftest.New()
	config := receiver.DefaultConfig()
	config.TransmitterIssuer = transmitter.Issuer()
	config.TransmitterAccessToken = ssftest.AccessToken
	config.Stream.Management = receiver.StreamManagementReceiver
	config.Stream.EventsRequested = []string{"acme-requested", "CaepSessionRevoked"}
	config.Push.DeliveryEndpointURL = "https://app.example/ssf/push"
	config.Push.ExpectedAuthHeader = "Bearer s3cr3t"
	rcv, err := receiver.New(config, receiver.WithHTTPClient(transmitter.Client))
	if err != nil {
		t.Fatal(err)
	}
	rcv.Start(ctx)
	defer rcv.Stop(ctx)
	ssftest.Eventually(t, 5*time.Second, "the stream", func() bool { return len(transmitter.Streams()) == 1 })
	requested := ssf.Strings(transmitter.Streams()[0]["events_requested"])
	if !reflect.DeepEqual(requested, []string{namespace + "thing-ended", namespace + "thing-happened", eventtypes.CaepSessionRevoked}) {
		t.Fatalf("%v", requested)
	}
	// a family nobody named event types of would ask for nothing: the configuration says so
	config.Stream.EventsRequested = []string{"acme-unnamed"}
	if err := config.Validate(); err == nil || !strings.Contains(err.Error(), "stream.events-requested") || !strings.Contains(err.Error(), "acme-unnamed") {
		t.Fatal(err)
	}
}

func TestAgeLimitForAFamilyNobodyRegisteredFailsTheValidation(t *testing.T) {
	config := pushConfig(ssftest.New())
	config.SetValidation.EventMaxAge = map[string]receiver.Duration{"no-such-family": receiver.D(5 * time.Minute)}
	err := config.Validate()
	if err == nil || !strings.Contains(err.Error(), "event-max-age.no-such-family") || !strings.Contains(err.Error(), "caep") {
		t.Fatal(err)
	}
}

// The aliases were at the receiver before 0.10.0, where they still work: an alias may be at
// both places with the same URI, and one with the name of a family is refused at either.
func TestTakesAnEventTypeAliasThatIsAtBothPlacesWithTheSameURI(t *testing.T) {
	moved := map[string]string{"AcmeMoved": "https://events.acme.example/moved"}
	if err := (ssf.Settings{EventAliases: moved, EventFamilies: map[string]ssf.EventFamily{"acme-both": {Namespace: "https://events.acme.example/both/"}}}).Apply(); err != nil {
		t.Fatal(err)
	}
	transmitter := ssftest.New()
	config := pushConfig(transmitter)
	// the deprecated place for them, which still works
	config.EventAliases = moved
	if _, err := receiver.New(config, receiver.WithHTTPClient(transmitter.Client)); err != nil {
		t.Fatal(err)
	}
	config.EventAliases = map[string]string{"Acme-Both": "https://events.acme.example/both/one"}
	if err := config.Validate(); err == nil || !strings.Contains(err.Error(), "easyssf.receiver.event-aliases.Acme-Both") ||
		!strings.Contains(err.Error(), "event family") {
		t.Fatal(err)
	}
}

func TestVerifierATransmitterEndsUpWithIsHeldToThePoliciesOfTheReceiver(t *testing.T) {
	transmitter := ssftest.New()
	config := pushConfig(transmitter)
	config.SetValidation.EventMaxAge = map[string]receiver.Duration{"CaepSessionRevoked": receiver.D(5 * time.Minute)}
	var asked []string
	noCredentialChanges := receiver.SETPolicyFunc(func(_ context.Context, token *ssf.EventToken) error {
		asked = append(asked, token.JTI())
		if _, ok := token.Events()[eventtypes.CaepCredentialChange]; ok {
			return receiver.Rejected(receiver.AccessDenied, "No credential changes from this transmitter")
		}
		return nil
	})
	// a verifier of the application around the one of the receiver, put in by a customizer
	var made receiver.Verifier
	wrap := func(transmitter *receiver.Transmitter) {
		made = transmitter.Verifier
		transmitter.Verifier = wrapped{made}
	}
	for name, options := range map[string][]receiver.Option{
		"the verifier of the receiver":  {receiver.WithSETPolicy(noCredentialChanges)},
		"a verifier of the application": {receiver.WithSETPolicy(noCredentialChanges), receiver.WithTransmitterCustomizer(wrap)},
	} {
		asked = nil
		rcv, err := receiver.New(config, append(options, receiver.WithHTTPClient(transmitter.Client))...)
		if err != nil {
			t.Fatal(err)
		}
		if response := rcv.PushHandler().Handle(ctx, secret, oldSet(transmitter, "CaepSessionRevoked", time.Minute)); response.Status != 202 {
			t.Fatalf("%s: %+v", name, response)
		}
		// the age limit of the configuration comes first: the policy is not asked about a SET it refuses
		if response := rcv.PushHandler().Handle(ctx, secret, oldSet(transmitter, "CaepSessionRevoked", time.Hour)); response.Status != 400 || len(asked) != 1 {
			t.Fatalf("%s: %+v %v", name, response, asked)
		}
		response := rcv.PushHandler().Handle(ctx, secret, oldSet(transmitter, "CaepCredentialChange", time.Hour))
		if response.Status != 400 || !strings.Contains(string(response.Body), "access_denied") || len(asked) != 2 {
			t.Fatalf("%s: %+v %s %v", name, response, response.Body, asked)
		}
	}
	// the verifier the receiver made says nothing of the age itself: it is asked once, by
	// what the transmitter ended up with
	if jwt, ok := made.(*receiver.JWTVerifier); !ok || len(jwt.Options().Policies) != 0 {
		t.Fatalf("%T", made)
	}
}

// wrapped is a verifier of an application around another one.
type wrapped struct{ receiver.Verifier }

func (w wrapped) KnowsIssuer(issuer string) bool {
	return w.Verifier.(receiver.KnowsIssuer).KnowsIssuer(issuer)
}

func TestEventTypeOfAnEventActionIsFoundWhateverItsCaseIs(t *testing.T) {
	sessionRevoked, credentialChange := eventtypes.CaepSessionRevoked, eventtypes.CaepCredentialChange
	config := receiver.DefaultConfig()
	// as EASYSSF_RECEIVER_EVENTACTIONS_CAEPSESSIONREVOKED=ignore arrives: it takes the default away
	config.EventActions = map[string]string{"caepsessionrevoked": "ignore"}
	if actions := config.ResolvedEventActions(); len(actions) != 1 || actions[credentialChange] != receiver.ActionLogoutUser {
		t.Fatalf("%v", actions)
	}
	// and goes before an entry that writes the alias as it is, of a file for instance, and its URI
	config.EventActions = map[string]string{"CaepSessionRevoked": "log", "CAEPSESSIONREVOKED": "require-authentication",
		"CaepCredentialChange": "log", credentialChange: "ignore"}
	if actions := config.ResolvedEventActions(); len(actions) != 1 || actions[sessionRevoked] != receiver.ActionRequireAuthentication {
		t.Fatalf("%v", actions)
	}
	if err := config.Validate(); err == nil || strings.Contains(err.Error(), "event-actions") {
		// the issuer is missing, nothing else
		t.Fatal(err)
	}
	// an alias of the configuration, which is registered only once the receiver is built
	config.EventAliases = map[string]string{"VendorDoorOpened": "https://vendor.example/events/door-opened"}
	config.EventActions = map[string]string{"vendordooropened": "log"}
	if actions := config.ResolvedEventActions(); actions["https://vendor.example/events/door-opened"] != receiver.ActionLog {
		t.Fatalf("%v", actions)
	}
}

func TestEventActionForNothingFailsTheValidation(t *testing.T) {
	transmitter := ssftest.New()
	config := pushConfig(transmitter)
	config.EventActions = map[string]string{"CaepSessionRevokd": "ignore", "not a uri": "log", "CaepCredentialChange": "log"}
	err := config.Validate()
	if err == nil || !strings.Contains(err.Error(), "easyssf.receiver.event-actions.CaepSessionRevokd: 'CaepSessionRevokd' is no event type") ||
		!strings.Contains(err.Error(), "easyssf.receiver.event-actions.not a uri") || strings.Contains(err.Error(), "event-actions.CaepCredentialChange") {
		t.Fatal(err)
	}
	// and it is left out of what the events do, with the default in place
	if actions := config.ResolvedEventActions(); len(actions) != 2 || actions[eventtypes.CaepSessionRevoked] != receiver.ActionTerminateSession {
		t.Fatalf("%v", actions)
	}
	if _, err := receiver.New(config, receiver.WithHTTPClient(transmitter.Client)); err == nil {
		t.Fatal("the receiver does not start")
	}
}

// shortStore is a store that keeps short issuers only, as one in a database.
type shortStore struct {
	receiver.JTIDedupStore
	receiver.PollAckStore
	asked []string
}

func (s *shortStore) RequireStorableIssuer(issuer string) error {
	s.asked = append(s.asked, issuer)
	if len(issuer) > 40 {
		return errors.New("An issuer of that length cannot be kept")
	}
	return nil
}

func TestIssuerTheStoresCannotKeepFailsTheStart(t *testing.T) {
	transmitter := ssftest.New()
	short := func() *shortStore {
		return &shortStore{JTIDedupStore: receiver.NewInMemoryJTIDedupStore(10, time.Minute, time.Now), PollAckStore: receiver.NewInMemoryPollAckStore()}
	}
	store := short()
	if _, err := receiver.New(pushConfig(transmitter), receiver.WithHTTPClient(transmitter.Client), receiver.WithDedupStore(store)); err != nil ||
		len(store.asked) != 1 || store.asked[0] != transmitter.Issuer() {
		t.Fatalf("%v %v", err, store.asked)
	}
	long := "https://other.example/" + strings.Repeat("t", 40)
	// under the setting that names it, the default transmitter under transmitters.default as well
	for _, name := range []string{"other", "default"} {
		config := receiver.DefaultConfig()
		other := receiver.DefaultTransmitterConfig()
		other.TransmitterIssuer, other.ExpectedAudience = long, ssftest.Audience
		config.Transmitters = map[string]receiver.TransmitterConfig{name: other}
		_, err := receiver.New(config, receiver.WithHTTPClient(transmitter.Client), receiver.WithDedupStore(short()))
		if err == nil || !strings.Contains(err.Error(), "easyssf.receiver.transmitters."+name+".transmitter-issuer: An issuer of that length cannot be kept") {
			t.Fatal(err)
		}
	}
}

func TestIssuerTheStoresCannotKeepIsNotRefusedForAStoreThatIsNotUsed(t *testing.T) {
	transmitter := ssftest.New()
	config := receiver.DefaultConfig()
	config.TransmitterIssuer, config.ExpectedAudience = "https://other.example/"+strings.Repeat("t", 40), ssftest.Audience
	// the store for acknowledgements is there without a poller as well, and the one for
	// processed SETs with de-duplication switched off
	config.Dedup.Enabled = false
	store := &shortStore{JTIDedupStore: receiver.NewInMemoryJTIDedupStore(10, time.Minute, time.Now), PollAckStore: receiver.NewInMemoryPollAckStore()}
	rcv, err := receiver.New(config, receiver.WithHTTPClient(transmitter.Client), receiver.WithDedupStore(store), receiver.WithPollAckStore(store))
	if err != nil || len(store.asked) != 0 || rcv.Transmitters()[0].Poller != nil {
		t.Fatalf("%v %v", err, store.asked)
	}
	// a poller is known by the issuer in the store for acknowledgements
	config.DeliveryMethod = "poll"
	config.Poll.EndpointURL = "https://other.example/poll"
	if _, err := receiver.New(config, receiver.WithHTTPClient(transmitter.Client), receiver.WithPollAckStore(store)); err == nil ||
		!strings.Contains(err.Error(), "easyssf.receiver.transmitter-issuer") {
		t.Fatal(err)
	}
}

// What a configuration says where it cannot be meant: a push endpoint with a password in its
// URL, which is no way a push is authorized, and a name that is no event type among the events
// a stream asks for, a misspelled alias for instance.
func TestPushEndpointWithUserInformationAndANameThatIsNoEventTypeFailTheValidation(t *testing.T) {
	config := receiver.DefaultConfig()
	config.TransmitterIssuer = "https://idp.example"
	config.Push.ExpectedAuthHeader = secret
	config.Stream.Management = receiver.StreamManagementReceiver
	config.OAuth2.TokenURI, config.OAuth2.ClientID, config.OAuth2.ClientSecret = "https://idp.example/token", "receiver", "s3cret"
	config.Push.DeliveryEndpointURL = "https://user:pw0rd@receiver.example/ssf/push"
	config.Stream.EventsRequested = []string{"CaepSesionRevoked"}
	err := config.Validate()
	if err == nil || !strings.Contains(err.Error(), "push.delivery-endpoint-url: must not have user information") || strings.Contains(err.Error(), "pw0rd") ||
		!strings.Contains(err.Error(), `stream.events-requested: "CaepSesionRevoked" is no event type`) {
		t.Fatalf("%v", err)
	}
	// and an issuer with user information is no issuer of a transmitter
	config.TransmitterIssuer = "https://user:pw0rd@idp.example"
	if err := config.Validate(); err == nil || !strings.Contains(err.Error(), "transmitter-issuer: transmitter issuer must not have user information") ||
		strings.Contains(err.Error(), "pw0rd") {
		t.Fatalf("%v", err)
	}
}

// The health names no URL of the transmitter: its JWK Set location is one, and may hold a
// token as the poll endpoint may.
func TestHealthNamesNoURLOfTheTransmitter(t *testing.T) {
	transmitter := ssftest.New()
	rcv, err := receiver.New(pushConfig(transmitter), receiver.WithHTTPClient(transmitter.Client))
	if err != nil {
		t.Fatal(err)
	}
	if rcv.PushHandler().Handle(ctx, secret, []byte(transmitter.Set("CaepSessionRevoked", alice(transmitter)))).Status != 202 {
		t.Fatal("202")
	}
	health, _ := json.Marshal(rcv.Health(ctx))
	if !strings.Contains(string(health), `"metadataResolved":true`) || strings.Contains(string(health), "certs") || strings.Contains(string(health), "jwks") {
		t.Fatal(string(health))
	}
}

// An alias of the configuration is registered only once receiver.New took the configuration:
// Validate knows it before, where the event types to request are listed, and registers nothing.
func TestStreamRequestsAnAliasOfTheConfiguration(t *testing.T) {
	config := receiver.DefaultConfig()
	config.TransmitterIssuer = "https://idp.example"
	config.TransmitterAccessToken = "test-token"
	config.Stream.Management = receiver.StreamManagementReceiver
	config.Stream.EventsRequested = []string{"ExampleLocalLogin"}
	config.Push.DeliveryEndpointURL = "https://app.example/ssf/push"
	config.Push.ExpectedAuthHeader = "Bearer test"
	config.EventAliases = map[string]string{"ExampleLocalLogin": "https://events.example/login"}
	if err := config.Validate(); err != nil {
		t.Fatal(err)
	}
	if eventtypes.Resolve("ExampleLocalLogin") != "ExampleLocalLogin" {
		t.Fatal("Validate registered a process-wide alias")
	}
	if _, err := receiver.New(config); err != nil {
		t.Fatal(err)
	}
}

// An alias that is registered and one of the configuration may differ in their case only and
// name two event types. Written in a third way the name stands for neither: the stream request
// would leave it out, so the validation says it.
func TestAliasInAnotherCaseThatTheRegistryAndTheConfigurationResolveDifferentlyFailsTheValidation(t *testing.T) {
	// Both aliases are legal when spelled exactly. A third casing is ambiguous.
	if err := eventtypes.RegisterAlias("ReviewLogin", "urn:review:one"); err != nil {
		t.Fatal(err)
	}
	transmitter := ssftest.New()
	config := receiver.DefaultConfig()
	config.TransmitterIssuer = transmitter.Issuer()
	config.TransmitterAccessToken = ssftest.AccessToken
	config.Stream.Management = receiver.StreamManagementReceiver
	config.Stream.EventsRequested = []string{"reviewlogin", "CaepSessionRevoked"}
	config.Push.DeliveryEndpointURL = "https://app.example/ssf/push"
	config.Push.ExpectedAuthHeader = "Bearer test"
	config.EventAliases = map[string]string{"REVIEWLOGIN": "urn:review:two"}
	if err := config.Validate(); err == nil || !strings.Contains(err.Error(), `stream.events-requested: "reviewlogin" stands for more than one event type`) {
		t.Fatalf("an alias that stands for two event types in events-requested: %v", err)
	}
	// as it is registered, and as the configuration has it
	for _, written := range []string{"ReviewLogin", "REVIEWLOGIN"} {
		config.Stream.EventsRequested = []string{written}
		if err := config.Validate(); err != nil {
			t.Fatalf("%s: %v", written, err)
		}
	}
}

// Two aliases that are registered may differ in their case only and name two event types. An
// alias of the configuration that is one of them does not make a name in a third case stand
// for one event type: the stream request would leave it out, so the validation says it.
func TestAliasOfTheConfigurationDoesNotMakeANameOneThatTheRegistryHasTwoEventTypesFor(t *testing.T) {
	for alias, uri := range map[string]string{"ThirdLogin": "urn:review:one", "THIRDLOGIN": "urn:review:two"} {
		if err := eventtypes.RegisterAlias(alias, uri); err != nil {
			t.Fatal(err)
		}
	}
	transmitter := ssftest.New()
	config := receiver.DefaultConfig()
	config.TransmitterIssuer = transmitter.Issuer()
	config.TransmitterAccessToken = ssftest.AccessToken
	config.Stream.Management = receiver.StreamManagementReceiver
	config.Stream.EventsRequested = []string{"thirdlogin", "CaepSessionRevoked"}
	config.Push.DeliveryEndpointURL = "https://app.example/ssf/push"
	config.Push.ExpectedAuthHeader = "Bearer test"
	config.EventAliases = map[string]string{"ThirdLogin": "urn:review:one"}
	if err := config.Validate(); err == nil || !strings.Contains(err.Error(), `stream.events-requested: "thirdlogin" stands for more than one event type`) {
		t.Fatalf("expected ambiguity for thirdlogin, got %v", err)
	}
}
