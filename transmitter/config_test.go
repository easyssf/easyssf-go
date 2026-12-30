package transmitter_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/ssf/eventtypes"
	"github.com/easyssf/easyssf-go/transmitter"
)

// SsfTransmitterAutoConfigurationTests of the Spring Boot starter: the transmitter of a
// configuration, and what a configuration may not say, each with its key.

// configured is the default configuration with a document bound over it, as an application
// binds its own.
func configured(t *testing.T, document string) transmitter.Config {
	t.Helper()
	config := transmitter.DefaultConfig()
	config.Issuer = issuer
	if document != "" {
		if err := json.Unmarshal([]byte(document), &config); err != nil {
			t.Fatal(err)
		}
	}
	return config
}

// withSigner are options with the key of the tests, so that none is generated.
func withSigner(t *testing.T) transmitter.ConfigOptions {
	return transmitter.ConfigOptions{Signer: signer(t)}
}

// assertConfigRefused checks that a configuration is refused with failures that hold the given
// texts, a key and what is wrong with it for instance.
func assertConfigRefused(t *testing.T, err error, expected ...string) {
	t.Helper()
	var refused *transmitter.ConfigError
	if !errors.As(err, &refused) {
		t.Fatalf("not refused as a configuration: %v", err)
	}
	for _, text := range expected {
		if !strings.Contains(err.Error(), text) {
			t.Fatalf("missing %q in %v", text, err)
		}
	}
}

func TestRefusesAnIssuerThatIsNoHTTPSURL(t *testing.T) {
	for _, wrong := range []string{"", "http://tx.example", "https://tx.example?tenant=1", "not a url"} {
		config := configured(t, "")
		config.Issuer = wrong
		assertConfigRefused(t, config.Validate(), "easyssf.transmitter.issuer: ")
		_, err := transmitter.NewFromConfig(ctx, config, withSigner(t))
		assertConfigRefused(t, err, "easyssf.transmitter.issuer: ")
	}
}

func TestIsSwitchedOff(t *testing.T) {
	config := configured(t, `{"enabled": false}`)
	if built, err := transmitter.NewFromConfig(ctx, config, withSigner(t)); !errors.Is(err, transmitter.ErrDisabled) || built != nil {
		t.Fatalf("%v %v", built, err)
	}
}

func TestBuildsTheTransmitterOfTheConfiguration(t *testing.T) {
	config := configured(t, `{
		"events-supported": ["CaepSessionRevoked", "`+eventtypes.CaepCredentialChange+`"],
		"delivery-methods": ["POLL"],
		"default-subjects": "none",
		"authorization-schemes": ["urn:ietf:rfc:6749"],
		"max-poll-events": 7,
		"max-set-size": "8KB",
		"min-verification-interval": "0s",
		"verify-stream-after-creation": true,
		"verify-stream-after-creation-delay": "250ms",
		"stream-per-delivery-method": true,
		"inactivity-timeout": "720h",
		"inactivity-action": "disable",
		"insecure-push-endpoint-urls": ["http://localhost:9001/ssf/*"],
		"receivers": {
			"ops": {"access-token": "ops-token"},
			"auditor": {"access-token": "auditor-token", "access": "read", "events": ["CaepCredentialChange"], "delivery-methods": ["poll"],
				"audience": ["https://auditor.example"], "push-endpoint-urls": ["https://auditor.example/ssf/*"],
				"min-verification-interval": "5m", "inactivity-timeout": "0s", "default-stream-status": "paused",
				"verify-stream-after-creation": false, "verification-regardless-of-status": true, "trace-propagation": true}
		}
	}`)
	if err := config.Validate(); err != nil {
		t.Fatal(err)
	}
	built, err := transmitter.NewFromConfig(ctx, config, withSigner(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { built.Transmitter.Stop(ctx) })
	settings := built.Transmitter.Settings()
	if settings.Issuer != issuer || len(settings.EventsSupported) != 2 || settings.EventsSupported[0] != eventtypes.CaepSessionRevoked ||
		len(settings.DeliveryMethods) != 1 || settings.DeliveryMethods[0] != ssf.Poll || settings.DefaultSubjects != transmitter.DefaultSubjectsNone ||
		settings.AuthorizationSchemes[0] != "urn:ietf:rfc:6749" || settings.MaxPollEvents != 7 || settings.MaxSETSize != 8192 ||
		settings.MinVerificationInterval != 0 || !settings.VerifyStreamAfterCreation || settings.VerifyStreamAfterCreationDelay != 250*time.Millisecond ||
		!settings.StreamPerDeliveryMethod || settings.InactivityTimeout != 720*time.Hour || settings.InactivityAction != transmitter.InactivityDisable ||
		len(settings.InsecurePushEndpointPatterns) != 1 || !settings.SubjectManagementEnabled {
		t.Fatalf("%+v", settings)
	}
	// the receivers are registered, by name
	if len(built.Receivers) != 2 || built.Receivers[0].Name() != "auditor" || built.Receivers[1].Name() != "ops" {
		t.Fatalf("%v", built.Receivers)
	}
	auditor, err := built.Transmitter.ReceiverRegistration(ctx, "auditor")
	if err != nil || auditor == nil {
		t.Fatalf("%v %v", auditor, err)
	}
	if auditor.Access != transmitter.AccessRead || len(auditor.Events) != 1 || auditor.Events[0] != eventtypes.CaepCredentialChange ||
		len(auditor.DeliveryMethods) != 1 || auditor.Audience[0] != "https://auditor.example" || auditor.PushEndpointPatterns[0] != "https://auditor.example/ssf/*" ||
		*auditor.MinVerificationInterval != 5*time.Minute || *auditor.InactivityTimeout != 0 || auditor.DefaultStreamStatus != ssf.StreamPaused ||
		*auditor.VerifyStreamAfterCreation || !auditor.VerificationRegardlessOfStatus || !auditor.TracePropagation || auditor.ClientID != "" {
		t.Fatalf("%+v", auditor)
	}
	if ops, _ := built.Transmitter.ReceiverRegistration(ctx, "ops"); ops == nil || ops.Access != transmitter.AccessManage || ops.Events != nil ||
		ops.MinVerificationInterval != nil || ops.InactivityTimeout != nil || ops.VerifyStreamAfterCreation != nil {
		t.Fatalf("%+v", ops)
	}
	// the endpoints answer, and know the receivers by their tokens
	metadata := callHandler(t, built.Endpoints, "GET", issuer+"/.well-known/ssf-configuration", "", nil)
	if metadata.status != 200 || metadata.json(t)["issuer"] != issuer {
		t.Fatalf("%d %s", metadata.status, metadata.body)
	}
	if created := callHandler(t, built.Endpoints, "POST", issuer+"/streams", "Bearer ops-token", ssf.Claims{}); created.status != 201 {
		t.Fatalf("%d %s", created.status, created.body)
	}
	// reading is not creating
	if refused := callHandler(t, built.Endpoints, "POST", issuer+"/streams", "Bearer auditor-token", ssf.Claims{}); refused.status != 403 {
		t.Fatalf("%d %s", refused.status, refused.body)
	}
	if unknown := callHandler(t, built.Endpoints, "POST", issuer+"/streams", "Bearer another", ssf.Claims{}); unknown.status != 401 {
		t.Fatalf("%d %s", unknown.status, unknown.body)
	}
}

func TestSubjectManagementCanBeSwitchedOff(t *testing.T) {
	built, err := transmitter.NewFromConfig(ctx, configured(t, `{"subject-management-enabled": false, "receivers": {"ops": {"access-token": "t"}}}`),
		withSigner(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { built.Transmitter.Stop(ctx) })
	metadata := callHandler(t, built.Endpoints, "GET", issuer+"/.well-known/ssf-configuration", "", nil).json(t)
	if _, named := metadata["add_subject_endpoint"]; named || built.Transmitter.Settings().SubjectManagementEnabled {
		t.Fatalf("%v", metadata)
	}
}

func TestRequestSizeOfTheConfigurationHoldsForTheEndpoints(t *testing.T) {
	built, err := transmitter.NewFromConfig(ctx, configured(t, `{"endpoints": {"max-request-size": "1KB"}, "receivers": {"ops": {"access-token": "t"}}}`),
		withSigner(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { built.Transmitter.Stop(ctx) })
	large := `{"description": "` + strings.Repeat("x", 2048) + `"}`
	if answer := callHandler(t, built.Endpoints, "POST", issuer+"/streams", "Bearer t", large); answer.status != 413 {
		t.Fatalf("%d %s", answer.status, answer.body)
	}
}

func TestMetadataAndKeysAreReadFromAnotherOriginUnlessTheConfigurationSaysOtherwise(t *testing.T) {
	for setting, permitted := range map[string]bool{`{}`: true, `{"cors": {"enabled": true}}`: true, `{"cors": {"enabled": false}}`: false} {
		built, err := transmitter.NewFromConfig(ctx, configured(t, `{"endpoints": `+setting+`, "receivers": {"ops": {"access-token": "t"}}}`), withSigner(t))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { built.Transmitter.Stop(ctx) })
		keys := callHandler(t, built.Endpoints, "GET", issuer+"/jwks", "", nil)
		if keys.status != 200 || (keys.header.Get("Access-Control-Allow-Origin") == "*") != permitted || built.Endpoints.PermitsCrossOrigin(ctx, mustURL(t, issuer+"/jwks")) != permitted {
			t.Fatalf("%s: %d %v", setting, keys.status, keys.header)
		}
	}
}

func TestReportsEveryFailureOfAConfigurationWithItsKey(t *testing.T) {
	config := configured(t, `{
		"events-supported": ["CaepSessionRevokd"],
		"delivery-methods": ["carrier-pigeon"],
		"default-subjects": "some",
		"authorization-schemes": [],
		"max-poll-events": 0,
		"max-set-size": "0B",
		"min-verification-interval": "-1s",
		"inactivity-timeout": "10ms",
		"inactivity-action": "forget",
		"insecure-push-endpoint-urls": ["https://receiver.example/*"],
		"oauth2": {"introspection-cache-duration": "-1s", "insecure-urls": ["https://keycloak/*"]},
		"outbox": {"batch-size": 0, "poll": {"cleanup-interval": "-1s"}},
		"endpoints": {"max-request-size": "0B"},
		"signing": {"jwk-location": "key.json", "jwk-set-location": "keys.json"},
		"receivers": {"acme": {"access-token": "t", "access": "admin", "events": ["NoSuchEvent"], "delivery-methods": ["fax"],
			"profile": "ssf-2-0", "default-stream-status": "asleep", "push-endpoint-urls": ["https://*.example/*/x"],
			"inactivity-timeout": "10ms", "min-verification-interval": "-1s",
			"introspection": {"uri": "https://login.acme.example/introspect", "client-authentication-method": "private_key_jwt"}}}
	}`)
	assertConfigRefused(t, config.Validate(),
		"easyssf.transmitter.events-supported: 'CaepSessionRevokd' is no event type",
		"easyssf.transmitter.delivery-methods: must be push or poll (value: 'carrier-pigeon')",
		"easyssf.transmitter.default-subjects: ", "easyssf.transmitter.authorization-schemes: ", "easyssf.transmitter.max-poll-events: ",
		"easyssf.transmitter.max-set-size: ", "easyssf.transmitter.min-verification-interval: ", "easyssf.transmitter.inactivity-timeout: ",
		"easyssf.transmitter.inactivity-action: ", "easyssf.transmitter.insecure-push-endpoint-urls: ",
		"easyssf.transmitter.oauth2.introspection-cache-duration: ", "easyssf.transmitter.oauth2.insecure-urls: ",
		"easyssf.transmitter.outbox: ", "easyssf.transmitter.endpoints.max-request-size: ", "easyssf.transmitter.signing.jwk-set-location: ",
		"easyssf.transmitter.receivers.acme.access: ", "easyssf.transmitter.receivers.acme.events: ",
		"easyssf.transmitter.receivers.acme.delivery-methods: ", "easyssf.transmitter.receivers.acme.profile: ",
		"easyssf.transmitter.receivers.acme.default-stream-status: ", "easyssf.transmitter.receivers.acme.push-endpoint-urls: ",
		"easyssf.transmitter.receivers.acme.inactivity-timeout: ", "easyssf.transmitter.receivers.acme.min-verification-interval: ",
		"easyssf.transmitter.receivers.acme.introspection.client-authentication-method: ")
	// the token of a receiver is not what a failure shows
	if strings.Contains(config.Validate().Error(), `"t"`) {
		t.Fatal(config.Validate())
	}
	// a value that cannot be read at all fails where it is bound
	broken := transmitter.DefaultConfig()
	if err := json.Unmarshal([]byte(`{"max-set-size": "a lot"}`), &broken); err == nil {
		t.Fatal("a size that is none is bound")
	}
}

func TestOutboxIsDrainedAsTheConfigurationSays(t *testing.T) {
	config := configured(t, `{"outbox": {"interval": "1s", "batch-size": 10, "max-attempts": 3, "backoff": ["1s", "2s"], "claim-lease": "1m",
		"per-stream-batch-size": 2, "delivery-concurrency": 4, "pending-max-age": "1h", "delivered-retention": "2h",
		"dead-letter-retention": "3h", "parallel": true,
		"poll": {"pending-max-age": "4h", "delivered-retention": "5h", "dead-letter-retention": "6h", "cleanup-interval": "7s"}}}`)
	if err := config.Validate(); err != nil {
		t.Fatal(err)
	}
	push := config.PushSettings()
	if push.Kind != transmitter.OutboxPush || push.Interval != time.Second || push.BatchSize != 10 || push.Backoff.MaxAttempts != 3 ||
		len(push.Backoff.Delays) != 2 || push.Backoff.Delays[1] != 2*time.Second || push.ClaimLease != time.Minute || push.PerOwnerBatchSize != 2 ||
		push.DeliveryConcurrency != 4 || push.PendingMaxAge != time.Hour || push.DeliveredRetention != 2*time.Hour ||
		push.DeadLetterRetention != 3*time.Hour || !push.Parallel {
		t.Fatalf("%+v", push)
	}
	poll := config.PollSettings()
	if poll.Kind != transmitter.OutboxPoll || poll.Interval != 7*time.Second || poll.BatchSize != 10 || poll.PendingMaxAge != 4*time.Hour ||
		poll.DeliveredRetention != 5*time.Hour || poll.DeadLetterRetention != 6*time.Hour || !poll.Parallel {
		t.Fatalf("%+v", poll)
	}
	// the defaults are the ones of the library and of the Spring Boot starter
	defaults := transmitter.DefaultConfig()
	if push, library := defaults.PushSettings(), transmitter.DefaultOutboxSettings(transmitter.OutboxPush); push.Interval != library.Interval ||
		push.Backoff.MaxAttempts != library.Backoff.MaxAttempts || len(push.Backoff.Delays) != len(library.Backoff.Delays) ||
		push.PendingMaxAge != library.PendingMaxAge {
		t.Fatalf("%+v", push)
	}
	if poll := defaults.PollSettings(); poll.PendingMaxAge != 7*24*time.Hour || poll.DeadLetterRetention != 14*24*time.Hour || poll.Interval != time.Minute {
		t.Fatalf("%+v", poll)
	}
}

func TestRefusesAReceiverWithoutAccessToken(t *testing.T) {
	config := configured(t, `{"receivers": {"acme": {}}}`)
	_, err := transmitter.NewFromConfig(ctx, config, withSigner(t))
	assertConfigRefused(t, err, "easyssf.transmitter.receivers.acme.access-token: The receiver needs an access token")
	// an authenticator of the application knows its clients, and the receiver is registered
	// with its name as its client
	options := withSigner(t)
	options.Authenticators = []transmitter.ReceiverAuthenticator{transmitter.AnyOf()}
	built, err := transmitter.NewFromConfig(ctx, config, options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { built.Transmitter.Stop(ctx) })
	if acme, _ := built.Transmitter.ReceiverRegistration(ctx, "acme"); acme == nil || acme.ClientID != "acme" {
		t.Fatalf("%+v", acme)
	}
}

func TestRefusesAReceiverWithoutAccess(t *testing.T) {
	assertConfigRefused(t, configured(t, `{"receivers": {"acme": {"access-token": "t", "access": "none"}}}`).Validate(),
		"easyssf.transmitter.receivers.acme.access: ")
}

func TestRefusesTwoReceiversThatAreTheSameClient(t *testing.T) {
	options := withSigner(t)
	options.Authenticators = []transmitter.ReceiverAuthenticator{transmitter.AnyOf()}
	_, err := transmitter.NewFromConfig(ctx, configured(t, `{"receivers": {"acme": {"client-id": "shared"}, "globex": {"client-id": "shared"}}}`), options)
	assertConfigRefused(t, err, "easyssf.transmitter.receivers.globex.client-id: ")
}

func TestRefusesAReceiverWithATokenThatIsAClientAsWell(t *testing.T) {
	assertConfigRefused(t, configured(t, `{"receivers": {"acme": {"access-token": "t", "client-id": "acme-client"}}}`).Validate(),
		"easyssf.transmitter.receivers.acme.access-token: ")
	// and one with a token and an issuer
	assertConfigRefused(t, configured(t, `{"receivers": {"acme": {"access-token": "t", "issuer-uri": "`+acmeAS+`"}}}`).Validate(),
		"easyssf.transmitter.receivers.acme.access-token: ")
}

func TestRefusesAReceiverOfAProfileTheTransmitterDoesNotSpeak(t *testing.T) {
	assertConfigRefused(t, configured(t, `{"receivers": {"legacy": {"access-token": "t", "profile": "sse-caep"}}}`).Validate(),
		"easyssf.transmitter.receivers.legacy.profile: The transmitter does not speak the profile SSE_CAEP")
}

func TestRefusesIntrospectionForAReceiverThatIsNoClientOfAnotherAuthorizationServerInAConfiguration(t *testing.T) {
	assertConfigRefused(t, configured(t, `{"receivers": {"fixed": {"access-token": "t", "introspection": {"uri": "`+acmeAS+`/introspect"}}}}`).Validate(),
		"easyssf.transmitter.receivers.fixed.introspection: ")
}

func TestRefusesAnIntrospectionEndpointWithoutTLSOrWithoutTheClientThatCallsIt(t *testing.T) {
	receiver := func(introspection string) transmitter.Config {
		return configured(t, `{"receivers": {"acme": {"issuer-uri": "`+acmeAS+`", "introspection": `+introspection+`}}}`)
	}
	assertConfigRefused(t, receiver(`{"uri": "http://login.acme.example/introspect", "client-id": "tx", "client-secret": "s"}`).Validate(),
		"easyssf.transmitter.receivers.acme.introspection.uri: ", "(value: 'http://login.acme.example/introspect')")
	assertConfigRefused(t, receiver(`{"uri": "`+acmeAS+`/introspect", "client-secret": "s"}`).Validate(),
		"easyssf.transmitter.receivers.acme.introspection.client-id: ")
	err := receiver(`{"uri": "` + acmeAS + `/introspect", "client-id": "tx", "client-secret": "short", "client-authentication-method": "client_secret_jwt"}`).Validate()
	assertConfigRefused(t, err, "easyssf.transmitter.receivers.acme.introspection.client-secret: ")
	// the secret is not what a failure shows
	if strings.Contains(err.Error(), "'short'") {
		t.Fatal(err)
	}
	if err := receiver(`{"uri": "` + acmeAS + `/introspect", "client-id": "tx", "client-secret": "` + longSecret + `", "client-authentication-method": "CLIENT_SECRET_JWT"}`).Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestRefusesTwoWaysToAskOneAuthorizationServerInAConfiguration(t *testing.T) {
	assertConfigRefused(t, configured(t, `{"receivers": {
		"first": {"issuer-uri": "`+acmeAS+`", "introspection": {"uri": "`+acmeAS+`/introspect", "client-id": "tx", "client-secret": "s"}},
		"second": {"issuer-uri": "`+acmeAS+`", "introspection": {"uri": "`+acmeAS+`/other", "client-id": "tx", "client-secret": "s"}}}}`).Validate(),
		"easyssf.transmitter.receivers.second.introspection.uri: ")
}

func TestRefusesToIntrospectAtMoreThanOneAuthorizationServer(t *testing.T) {
	// said of the receivers as a whole
	assertConfigRefused(t, configured(t, `{"receivers": {
		"acme": {"issuer-uri": "`+acmeAS+`", "introspection": {"uri": "`+acmeAS+`/introspect", "client-id": "tx", "client-secret": "s"}},
		"globex": {"issuer-uri": "`+globexAS+`", "introspection": {"uri": "`+globexAS+`/introspect", "client-id": "tx", "client-secret": "s"}}}}`).Validate(),
		"easyssf.transmitter.receivers: The access tokens of more than one authorization server")
}

func TestRefusesAnIssuerWhoseMetadataIsNotAtHTTPSUnlessItIsAllowed(t *testing.T) {
	document := `{"receivers": {"acme": {"issuer-uri": "http://keycloak:8080/realms/acme"}}`
	assertConfigRefused(t, configured(t, document+`}`).Validate(),
		"easyssf.transmitter.receivers.acme.issuer-uri: The metadata of the issuer", "(value: 'http://keycloak:8080/realms/acme')")
	if err := configured(t, document+`, "oauth2": {"insecure-urls": ["http://keycloak:8080/*"]}}`).Validate(); err != nil {
		t.Fatal(err)
	}
	// a JWK Set URI is held to the same
	assertConfigRefused(t, configured(t, `{"receivers": {"acme": {"issuer-uri": "`+acmeAS+`", "jwk-set-uri": "http://login.acme.example/keys"}}}`).Validate(),
		"easyssf.transmitter.receivers.acme.jwk-set-uri: ")
}

func TestRefusesAnIssuerThatIsNoURLOfAnAuthorizationServerAndSaysWhatItLacks(t *testing.T) {
	assertConfigRefused(t, configured(t, `{"receivers": {"acme": {"issuer-uri": "https:/login.acme.example/realm"}}}`).Validate(),
		"easyssf.transmitter.receivers.acme.issuer-uri: ", "needs a host")
}

func TestClientsOfOtherAuthorizationServersAreReceiversOfAConfiguration(t *testing.T) {
	config := configured(t, `{"receivers": {
		"acme": {"issuer-uri": "`+acmeAS+`", "client-id": "ssf-client", "access": "read"},
		"ops": {"access-token": "ops-token"}}}`)
	config.Issuer = oauthTransmitter
	options := withSigner(t)
	options.Verifiers = func(_ context.Context, issuer, _ string) (transmitter.AccessTokenVerifier, error) {
		return testVerifier(issuer), nil
	}
	built, err := transmitter.NewFromConfig(ctx, config, options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { built.Transmitter.Stop(ctx) })
	// the token has ssf.manage, the receiver may read
	acme := authenticateBearer(t, built.Authenticator, accessToken(t, acmeKey, acmeAS, nil))
	if acme.Receiver != "acme" || acme.Access != transmitter.AccessRead {
		t.Fatalf("%+v", acme)
	}
	if ops := authenticateBearer(t, built.Authenticator, "ops-token"); ops.Receiver != "ops" || ops.Access != transmitter.AccessManage {
		t.Fatalf("%+v", ops)
	}
	// a client of another authorization server is not found by its client
	if registration, _ := built.Transmitter.ReceiverRegistration(ctx, "acme"); registration == nil || registration.ClientID != "" {
		t.Fatalf("%+v", registration)
	}
	// the receivers of the configuration are the ones of this transmitter and of no other
	elsewhere, err := built.Authenticator.Authenticate(ctx, transmitter.AuthenticationRequest{Issuer: "https://other.example",
		Header: map[string][]string{"Authorization": {"Bearer ops-token"}}})
	if err != nil || elsewhere.IsAuthenticated() {
		t.Fatalf("%+v %v", elsewhere, err)
	}
}

func TestAuthenticatesNobodyWithoutReceivers(t *testing.T) {
	built, err := transmitter.NewFromConfig(ctx, configured(t, ""), withSigner(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { built.Transmitter.Stop(ctx) })
	if answer := callHandler(t, built.Endpoints, "POST", issuer+"/streams", "Bearer anything", ssf.Claims{}); answer.status != 401 {
		t.Fatalf("%d %s", answer.status, answer.body)
	}
}

func TestPushesToPublicAddressesOnlyWhereThatIsAsked(t *testing.T) {
	create := func(document string) response {
		built, err := transmitter.NewFromConfig(ctx, configured(t, document), withSigner(t))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { built.Transmitter.Stop(ctx) })
		return callHandler(t, built.Endpoints, "POST", issuer+"/streams", "Bearer t", pushDelivery("https://10.1.2.3/ssf/push", ""))
	}
	if created := create(`{"receivers": {"ops": {"access-token": "t"}}}`); created.status != 201 {
		t.Fatalf("%d %s", created.status, created.body)
	}
	if refused := create(`{"public-push-endpoints-only": true, "receivers": {"ops": {"access-token": "t"}}}`); refused.status != 400 {
		t.Fatalf("%d %s", refused.status, refused.body)
	}
}

func TestEventTypesOfTheApplicationAreNamedByTheirAliases(t *testing.T) {
	if err := (ssf.Settings{EventAliases: map[string]string{"ConfigAcmeLogin": "https://events.acme.example/config-login"}}).Apply(); err != nil {
		t.Fatal(err)
	}
	config := configured(t, `{"events-supported": ["configacmelogin"], "receivers": {"ops": {"access-token": "t", "events": ["ConfigAcmeLogin"]}}}`)
	settings, err := config.Settings()
	if err != nil || len(settings.EventsSupported) != 1 || settings.EventsSupported[0] != "https://events.acme.example/config-login" {
		t.Fatalf("%v %v", settings.EventsSupported, err)
	}
	receivers, err := config.ReceiverSettings()
	if err != nil || receivers[0].Registration.Events[0] != "https://events.acme.example/config-login" {
		t.Fatalf("%v %v", receivers, err)
	}
}

// A family with its event types: each gets an alias, and the name of the family stands for
// all of them where event types are listed.
func TestEventTypesOfAFamilyAreSupportedByTheNameOfTheFamily(t *testing.T) {
	namespace := "https://events.acme.example/transmitter-fleet/"
	if err := (ssf.Settings{EventFamilies: map[string]ssf.EventFamily{
		"acme-fleet": {Namespace: namespace, EventTypes: []string{"vehicle-parked", "vehicle-moved"}}}}).Apply(); err != nil {
		t.Fatal(err)
	}
	if eventtypes.Resolve("AcmeFleetVehicleParked") != namespace+"vehicle-parked" {
		t.Fatal("the alias of an event type of the family")
	}
	config := configured(t, `{"events-supported": ["acme-fleet", "CaepSessionRevoked", "acmefleetvehicleparked"],
		"receivers": {"acme": {"access-token": "secret", "events": ["ACME-FLEET"]}}}`)
	settings, err := config.Settings()
	if err != nil || !reflect.DeepEqual(settings.EventsSupported, []string{namespace + "vehicle-moved", namespace + "vehicle-parked", eventtypes.CaepSessionRevoked}) {
		t.Fatalf("%v %v", settings.EventsSupported, err)
	}
	receivers, err := config.ReceiverSettings()
	if err != nil || !reflect.DeepEqual(receivers[0].Registration.Events, []string{namespace + "vehicle-moved", namespace + "vehicle-parked"}) {
		t.Fatalf("%v %v", receivers, err)
	}
	// the settings and a registration of a program take the name as well
	programmed := transmitter.NewSettings("https://tx.example")
	programmed.EventsSupported = []string{"acme-fleet"}
	if err := programmed.Validate(); err != nil || !programmed.Supports("AcmeFleetVehicleMoved") || programmed.Supports("CaepSessionRevoked") {
		t.Fatalf("%v", err)
	}
	registration := transmitter.NewReceiverRegistration("acme")
	registration.Events = []string{"acme-fleet"}
	normalized, err := registration.Normalized()
	if err != nil || !reflect.DeepEqual(normalized.Events, []string{namespace + "vehicle-moved", namespace + "vehicle-parked"}) {
		t.Fatalf("%v %v", normalized, err)
	}
	if allowed := registration.EventsOutOf([]string{eventtypes.CaepSessionRevoked, namespace + "vehicle-parked"}); !reflect.DeepEqual(allowed, []string{namespace + "vehicle-parked"}) {
		t.Fatalf("%v", allowed)
	}
}

func TestRefusesAFamilyWithoutEventTypesWhereEventTypesAreListed(t *testing.T) {
	if err := (ssf.Settings{EventFamilies: map[string]ssf.EventFamily{"acme-empty": {Namespace: "https://events.acme.example/transmitter-empty/"}}}).Apply(); err != nil {
		t.Fatal(err)
	}
	_, err := configured(t, `{"events-supported": ["acme-empty"]}`).Settings()
	assertConfigRefused(t, err, "events-supported", "acme-empty")
	_, err = configured(t, `{"receivers": {"acme": {"access-token": "secret", "events": ["acme-empty"]}}}`).ReceiverSettings()
	assertConfigRefused(t, err, "receivers.acme.events", "acme-empty")
	_, err = configured(t, `{"events-supported": ["NoSuchThing"]}`).Settings()
	assertConfigRefused(t, err, "events-supported", "'NoSuchThing' is no event type")
	// and in the settings and a registration of a program
	programmed := transmitter.NewSettings("https://tx.example")
	programmed.EventsSupported = []string{"acme-empty"}
	registration := transmitter.NewReceiverRegistration("acme")
	registration.Events = []string{"acme-empty"}
	if err := programmed.Validate(); err == nil || !strings.Contains(err.Error(), "acme-empty") {
		t.Fatalf("%v", err)
	}
	if err := registration.Validate(); err == nil || !strings.Contains(err.Error(), "acme-empty") {
		t.Fatalf("%v", err)
	}
}

// the keys of a configuration

func privateJWK(t *testing.T, keyID string) (jose.JSONWebKey, []byte) {
	t.Helper()
	key := jose.JSONWebKey{Key: ecKey(), KeyID: keyID, Use: "sig"}
	encoded, err := key.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	return key, encoded
}

func fileWith(t *testing.T, name string, content []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSignsWithTheKeyOfTheConfiguration(t *testing.T) {
	_, encoded := privateJWK(t, "config-key")
	config := configured(t, `{"receivers": {"ops": {"access-token": "t"}}}`)
	config.Signing.JWKLocation = fileWith(t, "key.json", encoded)
	built, err := transmitter.NewFromConfig(ctx, config, transmitter.ConfigOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { built.Transmitter.Stop(ctx) })
	published, err := built.Transmitter.JWKSet(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var keys jose.JSONWebKeySet
	if err := json.Unmarshal(published, &keys); err != nil || len(keys.Keys) != 1 || keys.Keys[0].KeyID != "config-key" || !keys.Keys[0].IsPublic() ||
		keys.Keys[0].Algorithm != "ES256" {
		t.Fatalf("%s %v", published, err)
	}
	// what is published holds no private key
	if strings.Contains(string(published), `"d"`) {
		t.Fatalf("%s", published)
	}
}

func TestSignsWithTheFirstPrivateKeyOfTheKeysOfTheConfigurationAndPublishesAll(t *testing.T) {
	before, _ := privateJWK(t, "before")
	current, _ := privateJWK(t, "current")
	set, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{before.Public(), current, before}})
	if err != nil {
		t.Fatal(err)
	}
	// the first private key signs; the public one before it is published only
	if _, err := transmitter.NewKeySignerFromJWKSet(set); err == nil || !strings.Contains(err.Error(), "before") {
		t.Fatalf("two keys with one key id are taken: %v", err)
	}
	other, _ := privateJWK(t, "other")
	set, _ = json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{other.Public(), current, before}})
	config := configured(t, "")
	config.Signing.JWKSetLocation = fileWith(t, "keys.json", set)
	configuredSigner, err := config.Signer()
	if err != nil {
		t.Fatal(err)
	}
	if configuredSigner.KeyID() != "current" || strings.Join(configuredSigner.PublishedKeyIDs(), " ") != "current other before" {
		t.Fatalf("%s %v", configuredSigner.KeyID(), configuredSigner.PublishedKeyIDs())
	}
	published, _ := configuredSigner.JWKSet(ctx)
	if strings.Contains(string(published), `"d"`) {
		t.Fatalf("a private key is published: %s", published)
	}
}

func TestRefusesAKeyOfTheConfigurationThatCannotBeRead(t *testing.T) {
	public, _ := privateJWK(t, "public")
	onlyPublic, _ := public.Public().MarshalJSON()
	withoutID, _ := jose.JSONWebKey{Key: ecKey()}.MarshalJSON()
	for name, content := range map[string][]byte{"no JSON": []byte("not a key"), "a public key": onlyPublic, "no key id": withoutID} {
		config := configured(t, "")
		config.Signing.JWKLocation = fileWith(t, "key.json", content)
		if _, err := config.Signer(); err == nil {
			t.Fatalf("%s is a key to sign with", name)
		} else {
			assertConfigRefused(t, err, "easyssf.transmitter.signing.jwk-location: The signing key could not be read")
		}
	}
	config := configured(t, "")
	config.Signing.JWKSetLocation = filepath.Join(t.TempDir(), "missing.json")
	_, err := transmitter.NewFromConfig(ctx, config, transmitter.ConfigOptions{})
	assertConfigRefused(t, err, "easyssf.transmitter.signing.jwk-set-location: The signing keys could not be read")
	config.Signing.JWKSetLocation = fileWith(t, "keys.json", []byte(`{"keys": [`+string(onlyPublic)+`]}`))
	_, err = config.Signer()
	assertConfigRefused(t, err, "no private key to sign with")
	// no key is named: none is read, and one is generated for the run
	if none, err := configured(t, "").Signer(); none != nil || err != nil {
		t.Fatalf("%v %v", none, err)
	}
	built, err := transmitter.NewFromConfig(ctx, configured(t, ""), transmitter.ConfigOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { built.Transmitter.Stop(ctx) })
}
