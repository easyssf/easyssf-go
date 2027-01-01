package receiver_test

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/easyssf/easyssf-go/receiver"
	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/ssf/eventtypes"
	"github.com/easyssf/easyssf-go/ssftest"
)

// The policy tests of NimbusSsfSetVerifierTests, and SsfSetPoliciesTests

// tokenOf is a SET that was verified, issued at the given time with events of the given types.
func tokenOf(issuedAt time.Time, eventTypes ...string) *ssf.EventToken {
	events := ssf.Claims{}
	for _, eventType := range eventTypes {
		events[eventtypes.Resolve(eventType)] = map[string]any{}
	}
	return ssf.EventTokenFromClaims(ssf.Claims{"iss": "https://transmitter.example", "jti": "jti-1", "iat": issuedAt.Unix(), "events": events})
}

// otherVerifier is a verifier of another kind than the one of the library: it takes the SET for
// the alias of its event.
type otherVerifier struct{}

func (otherVerifier) Verify(_ context.Context, encodedSET string) (*ssf.EventToken, error) {
	return tokenOf(time.Now(), encodedSET), nil
}

func (otherVerifier) KnowsIssuer(issuer string) bool { return issuer == "https://transmitter.example" }

// plainVerifier says nothing of issuers.
type plainVerifier struct{}

func (plainVerifier) Verify(_ context.Context, encodedSET string) (*ssf.EventToken, error) {
	return tokenOf(time.Now(), encodedSET), nil
}

func assertRefused(t *testing.T, policy receiver.SETPolicy, token *ssf.EventToken, named string) {
	t.Helper()
	err := policy.Check(ctx, token)
	if code(t, err) != receiver.InvalidRequest || !strings.Contains(err.Error(), named) {
		t.Fatalf("expected a SET that is too old for %s: %v", named, err)
	}
}

func assertPasses(t *testing.T, policy receiver.SETPolicy, token *ssf.EventToken) {
	t.Helper()
	if err := policy.Check(ctx, token); err != nil {
		t.Fatal(err)
	}
}

func TestRejectsSETThatIsOlderThanItMayBe(t *testing.T) {
	transmitter := ssftest.New()
	claims := transmitter.SetClaims("CaepSessionRevoked", alice(transmitter))
	claims["iat"] = time.Now().Unix() - 3600
	hourOld := transmitter.SignSET(claims)
	// any age unless a policy says otherwise
	if _, err := verifier(t, transmitter).Verify(ctx, hourOld); err != nil {
		t.Fatal(err)
	}
	halfAnHour, err := receiver.NewSETMaxAgePolicy(30 * time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	o := options()
	o.Policies = []receiver.SETPolicy{halfAnHour}
	limited := verifierWith(t, transmitter, o)
	if _, err := limited.Verify(ctx, hourOld); code(t, err) != receiver.InvalidRequest {
		t.Fatal(err)
	}
	if _, err := limited.Verify(ctx, transmitter.Set("CaepSessionRevoked", alice(transmitter))); err != nil {
		t.Fatal(err)
	}
}

func TestRejectsAgeLimitThatIsNotPositiveOrForNothing(t *testing.T) {
	if _, err := receiver.NewSETMaxAgePolicy(0); err == nil {
		t.Fatal("no limit is no policy for one age")
	}
	builders := map[string]*receiver.SETMaxAgePolicyBuilder{
		"negative":           receiver.NewSETMaxAgePolicyBuilder().MaxAge(-time.Second),
		"zero for a family":  receiver.NewSETMaxAgePolicyBuilder().FamilyMaxAge(eventtypes.CAEP, 0),
		"no family":          receiver.NewSETMaxAgePolicyBuilder().FamilyMaxAge(0, time.Minute),
		"zero for an event":  receiver.NewSETMaxAgePolicyBuilder().EventMaxAge("CaepSessionRevoked", 0),
		"no event":           receiver.NewSETMaxAgePolicyBuilder().EventMaxAge(" ", time.Minute),
		"unknown alias":      receiver.NewSETMaxAgePolicyBuilder().EventMaxAge("CaepSessionRevokd", time.Minute),
		"no namespace":       receiver.NewSETMaxAgePolicyBuilder().NamespaceMaxAge("", time.Minute),
		"zero for namespace": receiver.NewSETMaxAgePolicyBuilder().NamespaceMaxAge("https://events.example/", 0),
		"unknown name":       receiver.NewSETMaxAgePolicyBuilder().MaxAgeOf("CaepSessionRevokd", time.Minute),
		"no name":            receiver.NewSETMaxAgePolicyBuilder().MaxAgeOf("", time.Minute),
		"no clock":           receiver.NewSETMaxAgePolicyBuilder().Clock(nil),
	}
	for name, builder := range builders {
		if policy, err := builder.Build(); err == nil {
			t.Fatalf("%s: %v", name, policy)
		}
	}
	// nor is what ends like a namespace and is the start of no URI
	for _, noNamespace := range []string{"foo/", "/", ":", "caep events:", "1abc:"} {
		if _, err := receiver.NewSETMaxAgePolicyBuilder().MaxAgeOf(noNamespace, 5*time.Minute).Build(); err == nil || !strings.Contains(err.Error(), noNamespace) {
			t.Fatalf("%q by name: %v", noNamespace, err)
		}
		if _, err := receiver.NewSETMaxAgePolicyBuilder().NamespaceMaxAge(noNamespace, 5*time.Minute).Build(); err == nil {
			t.Fatalf("%q as a namespace", noNamespace)
		}
	}
	if _, err := receiver.NewSETMaxAgePolicyBuilder().NamespaceMaxAge("schemas.openid.net/secevent/", 5*time.Minute).Build(); err == nil {
		t.Fatal("a namespace without a scheme")
	}
	if _, err := receiver.NewSETMaxAgePolicyBuilder().MaxAgeOf("CaepSessionRevokd", time.Minute).Build(); !strings.Contains(err.Error(), "is no event type") {
		t.Fatal(err)
	}
}

func TestSETIsHeldToTheAgeOfItsEventTypeThenOfItsFamilyThenOfAll(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	policy := receiver.NewSETMaxAgePolicyBuilder().
		MaxAge(6*time.Hour).
		FamilyMaxAge(eventtypes.CAEP, time.Hour).
		EventMaxAge("CaepSessionRevoked", 5*time.Minute).
		Clock(clock).
		MustBuild()
	for eventType, expected := range map[string]time.Duration{
		eventtypes.CaepSessionRevoked: 5 * time.Minute, "CaepCredentialChange": time.Hour, "RiscAccountDisabled": 6 * time.Hour,
		"https://events.example/custom": 6 * time.Hour,
	} {
		if maxAge, ok := policy.MaxAgeOf(eventType); !ok || maxAge != expected {
			t.Fatalf("%s: %s", eventType, maxAge)
		}
	}

	assertPasses(t, policy, tokenOf(now.Add(-299*time.Second), "CaepSessionRevoked"))
	assertRefused(t, policy, tokenOf(now.Add(-301*time.Second), "CaepSessionRevoked"), "CaepSessionRevoked")
	assertPasses(t, policy, tokenOf(now.Add(-3599*time.Second), "CaepCredentialChange"))
	assertRefused(t, policy, tokenOf(now.Add(-3601*time.Second), "CaepCredentialChange"), "CaepCredentialChange")
	assertPasses(t, policy, tokenOf(now.Add(-3601*time.Second), "RiscAccountDisabled"))
	assertRefused(t, policy, tokenOf(now.Add(-7*time.Hour), "RiscAccountDisabled"), "RiscAccountDisabled")
	// a SET with several events is held to the shortest of their ages
	assertRefused(t, policy, tokenOf(now.Add(-301*time.Second), "RiscAccountDisabled", "CaepSessionRevoked"), "CaepSessionRevoked")

	// nothing said of an event: any age
	caepOnly := receiver.NewSETMaxAgePolicyBuilder().FamilyMaxAge(eventtypes.CAEP, time.Hour).Clock(clock).MustBuild()
	if maxAge, ok := caepOnly.MaxAgeOf("RiscAccountDisabled"); ok || maxAge != 0 {
		t.Fatal(maxAge)
	}
	assertPasses(t, caepOnly, tokenOf(now.Add(-30*24*time.Hour), "RiscAccountDisabled"))
	if caepOnly.IsEmpty() || !receiver.NewSETMaxAgePolicyBuilder().MustBuild().IsEmpty() {
		t.Fatal("a policy that says something is not empty, and one that says nothing is")
	}

	// the event types of a profile, by what their URIs start with: the longest start counts,
	// and an event type comes before it
	wise := "https://schemas.openid.net/secevent/wise/event-type/"
	byNamespace := receiver.NewSETMaxAgePolicyBuilder().
		MaxAge(6*time.Hour).
		NamespaceMaxAge("https://schemas.openid.net/secevent/", 2*time.Hour).
		NamespaceMaxAge(wise, 10*time.Minute).
		EventMaxAge(wise+"credential-compromised", time.Minute).
		Clock(clock).
		MustBuild()
	for eventType, expected := range map[string]time.Duration{
		wise + "credential-compromised": time.Minute, wise + "workload-terminated": 10 * time.Minute,
		// what is said of a namespace comes before the family
		"CaepSessionRevoked": 2 * time.Hour, "ScimProvDelete": 6 * time.Hour,
	} {
		if maxAge, ok := byNamespace.MaxAgeOf(eventType); !ok || maxAge != expected {
			t.Fatalf("%s: %s", eventType, maxAge)
		}
	}
	assertRefused(t, byNamespace, tokenOf(now.Add(-11*time.Minute), wise+"workload-terminated"), wise+"workload-terminated")
}

func TestAgeLimitIsNamedAsAConfigurationHasIt(t *testing.T) {
	// a family of the application among them, here the one of a profile that is a draft
	wise, err := eventtypes.RegisterFamily("wise", "https://schemas.openid.net/secevent/wise/event-type/")
	if err != nil {
		t.Fatal(err)
	}
	policy := receiver.NewSETMaxAgePolicyBuilder().
		MaxAgeOf("WISE", time.Minute).
		MaxAgeOf("caep", time.Hour).
		// as an environment variable has an alias
		MaxAgeOf("caepsessionrevoked", 5*time.Minute).
		MaxAgeOf("https://events.example/billing/", 2*time.Minute).
		MaxAgeOf("urn:example:events:", 3*time.Minute).
		MaxAgeOf(eventtypes.RiscAccountDisabled, 4*time.Minute).
		MustBuild()
	for eventType, expected := range map[string]time.Duration{
		wise.Namespace() + "credential-revoked": time.Minute, "CaepCredentialChange": time.Hour,
		"CaepSessionRevoked": 5 * time.Minute, "https://events.example/billing/invoice-paid": 2 * time.Minute,
		"urn:example:events:thing": 3 * time.Minute, "RiscAccountDisabled": 4 * time.Minute,
	} {
		if maxAge, ok := policy.MaxAgeOf(eventType); !ok || maxAge != expected {
			t.Fatalf("%s: %s", eventType, maxAge)
		}
	}
	if _, ok := policy.MaxAgeOf("RiscAccountEnabled"); ok {
		t.Fatal("nothing is said of the other events of RISC")
	}
	// a name nobody registered is no family, and the message says which there are
	if _, err := receiver.NewSETMaxAgePolicyBuilder().MaxAgeOf("no-such-family", time.Minute).Build(); err == nil ||
		!strings.Contains(err.Error(), "caep") || !strings.Contains(err.Error(), "wise") {
		t.Fatal(err)
	}
}

// Of the families that have a limit, the one with the longest namespace counts: an application
// may have registered one inside another, and only one of them may have a limit.
func TestAgeLimitOfAFamilyInsideAnotherComesFirst(t *testing.T) {
	outer, err := eventtypes.RegisterFamily("policy-outer", "https://policy.example/events/")
	if err != nil {
		t.Fatal(err)
	}
	inner, err := eventtypes.RegisterFamily("policy-inner", "https://policy.example/events/billing/")
	if err != nil {
		t.Fatal(err)
	}
	both := receiver.NewSETMaxAgePolicyBuilder().FamilyMaxAge(outer, time.Hour).FamilyMaxAge(inner, time.Minute).MustBuild()
	if maxAge, _ := both.MaxAgeOf(inner.Namespace() + "paid"); maxAge != time.Minute {
		t.Fatal(maxAge)
	}
	if maxAge, _ := both.MaxAgeOf(outer.Namespace() + "other"); maxAge != time.Hour {
		t.Fatal(maxAge)
	}
	// the outer one holds for the inner one where that has none
	outerOnly := receiver.NewSETMaxAgePolicyBuilder().FamilyMaxAge(outer, time.Hour).MustBuild()
	if maxAge, ok := outerOnly.MaxAgeOf(inner.Namespace() + "paid"); !ok || maxAge != time.Hour {
		t.Fatal(maxAge)
	}
}

func TestPolicyOfTheApplicationIsAskedAboutAVerifiedSET(t *testing.T) {
	transmitter := ssftest.New()
	var asked []string
	o := options()
	o.Policies = []receiver.SETPolicy{receiver.SETPolicyFunc(func(_ context.Context, token *ssf.EventToken) error {
		asked = append(asked, token.JTI())
		if _, ok := token.Events()[eventtypes.CaepCredentialChange]; ok {
			return receiver.Rejected(receiver.AccessDenied, "No credential changes from this transmitter")
		}
		return nil
	})}
	limited := verifierWith(t, transmitter, o)
	if _, err := limited.Verify(ctx, transmitter.Set("CaepSessionRevoked", alice(transmitter))); err != nil {
		t.Fatal(err)
	}
	if _, err := limited.Verify(ctx, transmitter.Set("CaepCredentialChange", alice(transmitter))); code(t, err) != receiver.AccessDenied {
		t.Fatal(err)
	}
	if len(asked) != 2 {
		t.Fatalf("%v", asked)
	}
	// not about one that is no SET of the transmitter
	claims := transmitter.SetClaims("CaepSessionRevoked", alice(transmitter))
	claims["iss"] = "https://other.example"
	if _, err := limited.Verify(ctx, transmitter.SignSET(claims)); code(t, err) != receiver.InvalidIssuer || len(asked) != 2 {
		t.Fatalf("%v %v", err, asked)
	}
}

func TestPoliciesAreAskedAboutWhatAnotherVerifierHasVerified(t *testing.T) {
	var asked []string
	first := receiver.SETPolicyFunc(func(context.Context, *ssf.EventToken) error { asked = append(asked, "first"); return nil })
	second := receiver.SETPolicyFunc(func(_ context.Context, token *ssf.EventToken) error {
		asked = append(asked, "second")
		if _, ok := token.Events()[eventtypes.CaepCredentialChange]; ok {
			return receiver.Rejected(receiver.InvalidRequest, "refused")
		}
		return nil
	})
	applied := receiver.ApplySETPolicies(otherVerifier{}, first, second)
	if _, err := applied.Verify(ctx, "CaepSessionRevoked"); err != nil || !reflect.DeepEqual(asked, []string{"first", "second"}) {
		t.Fatalf("%v %v", err, asked)
	}
	if token, err := applied.Verify(ctx, "CaepCredentialChange"); token != nil || code(t, err) != receiver.InvalidRequest ||
		receiver.RejectionOf(err).Description != "refused" {
		t.Fatalf("%v %v", token, err)
	}
	// what the verifier says of an issuer is passed on, and nothing is said for one that says
	// nothing
	knows := applied.(receiver.KnowsIssuer)
	if !knows.KnowsIssuer("https://transmitter.example") || knows.KnowsIssuer("https://other.example") {
		t.Fatal("the issuers of the verifier the policies are around")
	}
	if receiver.ApplySETPolicies(plainVerifier{}, first).(receiver.KnowsIssuer).KnowsIssuer("https://transmitter.example") {
		t.Fatal("a verifier that knows no issuer does not know one with policies around it")
	}
}

func TestPolicyThatRefusesIsAskedAroundAVerifierOfAnotherKind(t *testing.T) {
	refusing := receiver.SETPolicyFunc(func(context.Context, *ssf.EventToken) error {
		return receiver.Rejected(receiver.AccessDenied, "refused")
	})
	applied := receiver.ApplySETPolicies(plainVerifier{}, refusing)
	if _, err := applied.Verify(ctx, "CaepSessionRevoked"); code(t, err) != receiver.AccessDenied {
		t.Fatal(err)
	}
	// an error that is no rejection is a failure of the policy, and stays one
	failed := errors.New("the directory is down")
	failing := receiver.ApplySETPolicies(plainVerifier{}, receiver.SETPolicyFunc(func(context.Context, *ssf.EventToken) error { return failed }))
	if _, err := failing.Verify(ctx, "CaepSessionRevoked"); !errors.Is(err, failed) || receiver.RejectionOf(err) != nil {
		t.Fatal(err)
	}
}

func TestVerifierOfTheLibraryKeepsItsPoliciesAndIsGivenTheOthersAfterThem(t *testing.T) {
	transmitter := ssftest.New()
	configured, _ := receiver.NewSETMaxAgePolicy(5 * time.Minute)
	o := options()
	o.Policies = []receiver.SETPolicy{configured}
	made := verifierWith(t, transmitter, o)
	asked := 0
	counting := receiver.SETPolicyFunc(func(context.Context, *ssf.EventToken) error { asked++; return nil })
	applied, ok := receiver.ApplySETPolicies(made, counting, nil).(*receiver.JWTVerifier)
	if !ok || applied == made {
		t.Fatal("a verifier of the library stays one, and the one that was given is not changed")
	}
	// the one that was given may be used on its own as well
	if len(made.Options().Policies) != 1 || len(applied.Options().Policies) != 2 || applied.Options().Policies[0] != receiver.SETPolicy(configured) {
		t.Fatalf("%v %v", made.Options().Policies, applied.Options().Policies)
	}
	if _, err := applied.Verify(ctx, transmitter.Set("CaepSessionRevoked", alice(transmitter))); err != nil || asked != 1 {
		t.Fatalf("%v %d", err, asked)
	}
	// the age limit it had is asked first
	claims := transmitter.SetClaims("CaepSessionRevoked", alice(transmitter))
	claims["iat"] = time.Now().Unix() - 600
	if _, err := applied.Verify(ctx, transmitter.SignSET(claims)); code(t, err) != receiver.InvalidRequest || asked != 1 {
		t.Fatalf("%v %d", err, asked)
	}
	if !applied.KnowsIssuer(transmitter.Issuer()) {
		t.Fatal("the issuer of the verifier")
	}
}

func TestVerifierIsLeftAsItIsWhenNothingIsDemanded(t *testing.T) {
	other := receiver.Verifier(plainVerifier{})
	if receiver.ApplySETPolicies(other) != other || receiver.ApplySETPolicies(other, nil) != other {
		t.Fatal("nothing to ask: the verifier as it is")
	}
}
