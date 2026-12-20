package receiver_test

// The configured receiver: SsfReceiverOptionsValidator, SsfTransmitterFactory and the hosting
// integration tests of the .NET port.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
