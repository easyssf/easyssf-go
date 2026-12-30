package conformance

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/transmitter"
)

// TransmitterPlan is a transmitter test plan of the OpenID conformance suite, with the variant
// the tests create it with (TransmitterConformancePlan in Java). All of them use a fixed access
// token (ssf_auth_mode=static) and find the transmitter metadata from the issuer
// (ssf_server_metadata=discovery).
type TransmitterPlan struct {
	// Key names the plan for the alias of its suite configuration.
	Key string
	// Name is the name of the test plan in the suite.
	Name string
	// DeliveryMode is push or poll.
	DeliveryMode string
	// Profile is the ssf_profile of the variant, "" for a plan that fixes the profile itself.
	Profile string
}

// The four transmitter plans.
var (
	TransmitterSSF10Poll         = TransmitterPlan{"ssf-1-0-poll", "openid-ssf-transmitter-test-plan", "poll", "default"}
	TransmitterSSF10Push         = TransmitterPlan{"ssf-1-0-push", "openid-ssf-transmitter-test-plan", "push", "default"}
	TransmitterCaepInterop10Poll = TransmitterPlan{"caep-interop-1-0-poll", "openid-ssf-transmitter-caep-test-plan", "poll", ""}
	TransmitterCaepInterop10Push = TransmitterPlan{"caep-interop-1-0-push", "openid-ssf-transmitter-caep-test-plan", "push", ""}
)

// TransmitterPlans are the four transmitter plans.
var TransmitterPlans = []TransmitterPlan{TransmitterSSF10Poll, TransmitterSSF10Push, TransmitterCaepInterop10Poll, TransmitterCaepInterop10Push}

const (
	// CaepInteropModule is the module of the CAEP Interoperability Profile that asks for a
	// verification event and then waits for events somebody triggers at the transmitter; the
	// suite calls nothing for that.
	CaepInteropModule = "openid-ssf-transmitter-stream-caep-interop"
	// PollEndpointPerStreamModule is the module that asks for a second stream: a transmitter
	// that answers 409, as it has one stream per receiver, makes the suite end it as skipped.
	PollEndpointPerStreamModule = "openid-ssf-transmitter-poll-endpoint-url-unique-per-stream"
)

// Variant is the variant the plan is created with.
func (p TransmitterPlan) Variant() map[string]string {
	variant := map[string]string{"ssf_delivery_mode": p.DeliveryMode, "ssf_auth_mode": "static", "ssf_server_metadata": "discovery"}
	if p.Profile != "" {
		variant["ssf_profile"] = p.Profile
	}
	return variant
}

// Config is the suite configuration of the plan for a transmitter under test: its issuer as
// the suite reaches it and the bearer token the suite authenticates with.
func (p TransmitterPlan) Config(issuer, accessToken string) (json.RawMessage, error) {
	return json.Marshal(map[string]any{
		"alias":       "easyssf-transmitter-" + p.Key,
		"description": "transmitter under test: " + p.Name + ", " + p.DeliveryMode + " delivery",
		"ssf":         map[string]any{"transmitter": map[string]any{"issuer": issuer, "access_token": accessToken}},
	})
}

// AcceptedResults are what a module of a transmitter plan may end with: PASSED, and for the
// module that asks for a second stream SKIPPED as well, as a receiver has one stream here and
// the second create is answered with 409.
func (p TransmitterPlan) AcceptedResults(module string) []string {
	if module == PollEndpointPerStreamModule {
		return []string{"PASSED", "SKIPPED"}
	}
	return []string{"PASSED"}
}

const (
	// TransmitterAccessToken is the bearer token the suite authenticates with at the
	// transmitter under test.
	TransmitterAccessToken = "easyssf-go-transmitter-access-token" //nolint:gosec // the token of a test, known to the suite and to nobody else
	// TransmitterReceiverName is the name the transmitter under test knows the suite by.
	TransmitterReceiverName = "conformance-suite"
	// TransmitterAudience is the audience of the SETs for the suite.
	TransmitterAudience = "https://receiver.example/conformance-suite"
)

// the events the transmitter under test supports: the ones the CAEP Interoperability Profile
// asks about
var transmitterEvents = []string{"CaepSessionRevoked", "CaepCredentialChange", "CaepDeviceComplianceChange", "CaepRiskLevelChange"}

// TransmitterUnderTest is the transmitter the plans run against: package transmitter with what
// the suite needs and an application would not have (CtsTransmitterApplication and
// SpringTransmitterConformanceTest in Java). The pushes trust the certificate of the suite, and
// the CAEP events the module of the CAEP Interoperability Profile waits for are published when
// a verification is requested, as nobody triggers them.
//
// It is an http.Handler, to serve over https where the suite reaches it. Reset gives it a state
// without streams, with the same issuer and the same signing key, so that what one module
// leaves behind does not reach the next.
type TransmitterUnderTest struct {
	issuer string
	signer transmitter.SETSigner
	client *http.Client
	log    *slog.Logger

	mu        sync.RWMutex
	current   *transmitter.Transmitter
	endpoints *transmitter.Endpoints
}

// NewTransmitterUnderTest is a transmitter under test with the issuer, as the suite reaches it.
// client is what it pushes with: one that trusts the certificate of the suite, Suite.HTTPClient.
func NewTransmitterUnderTest(issuer string, client *http.Client, log *slog.Logger) (*TransmitterUnderTest, error) {
	signer, err := transmitter.GenerateKeySigner()
	if err != nil {
		return nil, err
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	underTest := &TransmitterUnderTest{issuer: issuer, signer: signer, client: client, log: log}
	return underTest, underTest.Reset(context.Background())
}

// Issuer is the issuer of the transmitter under test.
func (u *TransmitterUnderTest) Issuer() string { return u.issuer }

// Transmitter is the transmitter as it is now, since the last Reset.
func (u *TransmitterUnderTest) Transmitter() *transmitter.Transmitter {
	u.mu.RLock()
	defer u.mu.RUnlock()
	return u.current
}

// Reset stops the transmitter and starts one anew, which is a transmitter without streams.
func (u *TransmitterUnderTest) Reset(ctx context.Context) error {
	settings := transmitter.NewSettings(u.issuer)
	settings.EventsSupported = transmitterEvents
	// CAEP Interoperability Profile 1.0, section 2.3.7; the suite authenticates with a token it
	// was given all the same
	settings.AuthorizationSchemes = []string{"urn:ietf:rfc:6749"}
	settings.Audience = func(string) []string { return []string{TransmitterAudience} }
	var built *transmitter.Transmitter
	built, err := transmitter.New(settings, u.signer, transmitter.Options{
		Pusher: transmitter.NewHTTPSETPusher(u.client),
		Log:    u.log,
		// the module of the CAEP Interoperability Profile asks for a verification and then
		// waits for events: nobody is there to trigger them, so the verification request does
		VerificationListener: func(ctx context.Context, stream *transmitter.EventStream) { u.publishCaepEvents(ctx, built, stream) },
	})
	if err != nil {
		return err
	}
	authenticator, err := transmitter.NewFixedTokenAuthenticator(TransmitterReceiverName, TransmitterAccessToken, transmitter.AccessManage)
	if err != nil {
		return err
	}
	endpoints, err := transmitter.NewEndpointsOf(built, authenticator)
	if err != nil {
		return err
	}
	endpoints.Log = u.log
	built.Start(context.WithoutCancel(ctx))
	u.mu.Lock()
	previous := u.current
	u.current, u.endpoints = built, endpoints
	u.mu.Unlock()
	if previous != nil {
		previous.Stop(ctx)
	}
	return nil
}

// Stop stops the transmitter under test.
func (u *TransmitterUnderTest) Stop(ctx context.Context) {
	if current := u.Transmitter(); current != nil {
		current.Stop(ctx)
	}
}

// ServeHTTP implements http.Handler: the endpoints of the transmitter as it is now, and
// something of the application next to them.
func (u *TransmitterUnderTest) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	u.mu.RLock()
	endpoints := u.endpoints
	u.mu.RUnlock()
	if !transmitter.MayHandle(r.URL.EscapedPath()) {
		http.NotFound(w, r)
		return
	}
	endpoints.ServeHTTP(w, r)
}

// publishCaepEvents publishes one of each of the CAEP events the transmitter supports, with a
// subject in iss_sub format and a reason_admin where the event has one.
func (u *TransmitterUnderTest) publishCaepEvents(ctx context.Context, tx *transmitter.Transmitter, stream *transmitter.EventStream) {
	now := time.Now().Unix()
	reason := map[string]any{"en": "Triggered for the conformance test"}
	user := ssf.IssSub("https://idp.example.com", "user-1234")
	for _, event := range []ssf.Event{
		ssf.NewGenericEvent("CaepSessionRevoked", ssf.Claims{"event_timestamp": now, "initiating_entity": "admin", "reason_admin": reason}),
		ssf.NewGenericEvent("CaepCredentialChange", ssf.Claims{"event_timestamp": now, "credential_type": "password", "change_type": "update",
			"initiating_entity": "user", "reason_admin": reason}),
		ssf.NewGenericEvent("CaepDeviceComplianceChange", ssf.Claims{"event_timestamp": now, "previous_status": "compliant",
			"current_status": "not-compliant", "initiating_entity": "policy", "reason_admin": reason}),
		ssf.NewGenericEvent("CaepRiskLevelChange", ssf.Claims{"event_timestamp": now, "principal": "USER", "previous_level": "LOW",
			"current_level": "HIGH", "risk_reason": "PASSWORD_FOUND_IN_DATA_BREACH", "initiating_entity": "system"}),
	} {
		if _, err := tx.Publish(ctx, event, user); err != nil {
			u.log.Error("Could not publish a CAEP event for the conformance test", "event", event.EventType(), "error", err)
		}
	}
	u.log.Info("Published the CAEP events", "stream", stream.StreamID())
}

// RunTransmitterPlan runs a transmitter plan of the OpenID conformance suite against the
// transmitter under test, which has to be reachable by the suite at its issuer: creates the
// plan in the suite, which plays the receiver, and runs every module of it as a subtest, each
// against a transmitter without streams. A module fails with the failures and warnings the
// suite logged and the link to its log page; the AbstractTransmitterConformanceTest of the
// Java library.
func RunTransmitterPlan(t *testing.T, suite *Suite, plan TransmitterPlan, underTest *TransmitterUnderTest) {
	t.Helper()
	ctx := context.Background()
	config, err := plan.Config(underTest.Issuer(), TransmitterAccessToken)
	if err != nil {
		t.Fatal(err)
	}
	created, err := suite.Client().CreatePlan(ctx, plan.Name, plan.Variant(), config)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("Created plan %s %v with %d modules: %s", plan.Name, plan.Variant(), len(created.Modules), created.URL)
	for _, module := range created.Modules {
		t.Run(module.Name, func(t *testing.T) {
			if err := underTest.Reset(ctx); err != nil {
				t.Fatal(err)
			}
			moduleID, err := suite.Client().StartModule(ctx, created, module)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("Module %s %s runs: %s/log-detail.html?log=%s", module, moduleID, suite.BaseURL(), moduleID)
			result, err := suite.Client().AwaitResult(ctx, created, module, moduleID, ModuleTimeout)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("Module %s ended with %s %s", module.Name, result.Status, result.Result)
			for _, accepted := range plan.AcceptedResults(module.Name) {
				if result.FinishedWith(accepted) {
					return
				}
			}
			logs, _ := json.MarshalIndent(result.Logs, "", "  ")
			t.Logf("Full log of the failed module %s:\n%s", module, logs)
			t.Fatal(result.Summary())
		})
	}
}

// TransmitterIssuer is the issuer of a transmitter under test on the Docker host, as the suite
// reaches it: https, the host of the system under test and the port it listens on.
func TransmitterIssuer(suite *Suite) string {
	return fmt.Sprintf("https://%s:%d", strings.TrimSuffix(suite.SystemUnderTestHost(), "."), suite.Settings().ReceiverPort)
}
