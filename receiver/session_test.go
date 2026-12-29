package receiver_test

// SsfSessionTerminationEventHandlerTests and SsfSubjectClaimsMatcherTests of the Java library.

import (
	"context"
	"sync"
	"testing"

	"github.com/easyssf/easyssf-go/receiver"
	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/ssftest"
)

// sessions are the claims of logged-in users that a terminator ends when the subject matches.
type sessions struct {
	mu         sync.Mutex
	loggedIn   []ssf.Claims
	terminated []*ssf.Subject
}

func (s *sessions) TerminateSessions(_ context.Context, subject *ssf.Subject, issuers []string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.terminated = append(s.terminated, subject)
	before := len(s.loggedIn)
	kept := s.loggedIn[:0]
	for _, claims := range s.loggedIn {
		if !receiver.SubjectMatchesWithin(subject, claims, "", nil, issuers) {
			kept = append(kept, claims)
		}
	}
	s.loggedIn = kept
	return before - len(kept), nil
}

func claims(iss, sub, sid string) ssf.Claims {
	c := ssf.Claims{}
	if iss != "" {
		c["iss"] = iss
	}
	if sub != "" {
		c["sub"] = sub
	}
	if sid != "" {
		c["sid"] = sid
	}
	return c
}

func subject(identifier ssf.Claims) *ssf.Subject { return ssf.SubjectFrom(identifier) }

func loginAndHandle(t *testing.T, transmitter *ssftest.TestTransmitter, s *sessions, eventType string, subject ssf.Claims) int {
	t.Helper()
	s.mu.Lock()
	s.terminated = nil
	s.loggedIn = []ssf.Claims{claims(idp, "alice", "s1"), claims(idp, "alice", "s2"), claims(idp, "bob", "s3")}
	s.mu.Unlock()
	p := processor(t, transmitter, receiver.NewSessionTerminationHandler(s, nil, nil, nil))
	if _, err := p.Process(ctx, transmitter.Set(eventType, subject), ssf.Push); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return 3 - len(s.loggedIn)
}

func TestSessionEventTerminatesTheSessionNamed(t *testing.T) {
	transmitter := ssftest.New()
	s := &sessions{}
	if terminated := loginAndHandle(t, transmitter, s, "CaepSessionRevoked", ssf.Complex(ssf.IssSub(idp, "alice"), ssf.Opaque("s1"))); terminated != 1 || s.terminated[0].SessionID() != "s1" {
		t.Fatalf("%d", terminated)
	}
	// naming only the user ends all sessions of the user
	if terminated := loginAndHandle(t, transmitter, s, "CaepSessionRevoked", ssf.IssSub(idp, "alice")); terminated != 2 {
		t.Fatalf("%d", terminated)
	}
}

func TestUserEventTerminatesAllSessionsOfTheUser(t *testing.T) {
	transmitter := ssftest.New()
	s := &sessions{}
	if terminated := loginAndHandle(t, transmitter, s, "CaepCredentialChange", ssf.IssSub(idp, "alice")); terminated != 2 || len(s.terminated) != 1 {
		t.Fatalf("%d", terminated)
	}
}

func TestUserEventThatNamesASessionTerminatesThatSessionAndAllSessionsOfTheUser(t *testing.T) {
	transmitter := ssftest.New()
	s := &sessions{}
	// the session by itself: a receiver that does not find the user of the event in it would
	// otherwise leave open the one session the transmitter names
	terminated := loginAndHandle(t, transmitter, s, "CaepCredentialChange", ssf.Complex(ssf.IssSub(idp, "alice"), ssf.Opaque("s3")))
	if terminated != 3 || len(s.terminated) != 2 || s.terminated[0].SessionID() != "s3" || s.terminated[1].SessionID() != "" || s.terminated[1].Sub() != "alice" {
		t.Fatalf("%d sessions ended with %d calls", terminated, len(s.terminated))
	}
}

func TestUserEventThatNamesASessionAndNoUserTerminatesThatSession(t *testing.T) {
	transmitter := ssftest.New()
	s := &sessions{}
	// nothing says whose session it is: ending no session would leave open the one the
	// transmitter revoked
	terminated := loginAndHandle(t, transmitter, s, "CaepCredentialChange", ssf.Complex(nil, ssf.Opaque("s1")))
	if terminated != 1 || len(s.terminated) != 1 || s.terminated[0].SessionID() != "s1" || s.terminated[0].HasUser() {
		t.Fatalf("%d sessions ended with %d calls", terminated, len(s.terminated))
	}
}

func TestEventTypeOfBothListsTerminatesTheSessionAndTheSessionsOfTheUserOnceEach(t *testing.T) {
	transmitter := ssftest.New()
	s := &sessions{}
	both := processor(t, transmitter, receiver.NewSessionTerminationHandler(s, []string{"CaepSessionRevoked"}, []string{"CaepSessionRevoked"}, nil))
	// the session, where nothing says whose it is
	if _, err := both.Process(ctx, transmitter.Set("CaepSessionRevoked", ssf.Complex(nil, ssf.Opaque("s1"))), ssf.Push); err != nil {
		t.Fatal(err)
	}
	if len(s.terminated) != 1 || s.terminated[0].SessionID() != "s1" {
		t.Fatalf("%d calls", len(s.terminated))
	}
	// the session and all sessions of the user, as until 0.9.0: the session also where the
	// receiver does not find the user of the event in it
	s.terminated = nil
	if _, err := both.Process(ctx, transmitter.Set("CaepSessionRevoked", ssf.Complex(ssf.IssSub(idp, "alice"), ssf.Opaque("s1"))), ssf.Push); err != nil {
		t.Fatal(err)
	}
	if len(s.terminated) != 2 || s.terminated[0].SessionID() != "s1" || s.terminated[1].SessionID() != "" || s.terminated[1].Sub() != "alice" {
		t.Fatalf("%d calls", len(s.terminated))
	}
}

// reauthenticating is a terminator that can take the login out of a session.
type reauthenticating struct {
	sessions
	asked []*ssf.Subject
}

func (r *reauthenticating) RequireAuthentication(_ context.Context, subject *ssf.Subject, _ []string) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.asked = append(r.asked, subject)
	return 1, nil
}

func handleWith(t *testing.T, transmitter *ssftest.TestTransmitter, terminator receiver.SessionTerminator, options receiver.SessionTerminationOptions, eventType string, subject ssf.Claims) {
	t.Helper()
	p := processor(t, transmitter, receiver.NewSessionTerminationHandlerWith(terminator, options))
	if _, err := p.Process(ctx, transmitter.Set(eventType, subject), ssf.Push); err != nil {
		t.Fatal(err)
	}
}

func TestEventThatIsOnlyLoggedEndsNoSession(t *testing.T) {
	transmitter := ssftest.New()
	s := &sessions{loggedIn: []ssf.Claims{claims(idp, "alice", "s1")}}
	handleWith(t, transmitter, s, receiver.SessionTerminationOptions{LoggedEventTypes: []string{"CaepSessionRevoked"}}, "CaepSessionRevoked", ssf.IssSub(idp, "alice"))
	if len(s.terminated) != 0 || len(s.loggedIn) != 1 {
		t.Fatal("nothing terminated")
	}
}

func TestEventThatAsksForANewLoginIsNotActedOnForASubjectOfAnotherIssuer(t *testing.T) {
	transmitter := ssftest.New()
	r := &reauthenticating{}
	handleWith(t, transmitter, r, receiver.SessionTerminationOptions{ReauthenticationEventTypes: []string{"CaepCredentialChange"}},
		"CaepCredentialChange", ssf.IssSub("https://other.example", "alice"))
	if len(r.asked) != 0 || len(r.terminated) != 0 {
		t.Fatal("not acted on")
	}
}

func TestEventThatAsksForANewLoginEndsNoSession(t *testing.T) {
	transmitter := ssftest.New()
	r := &reauthenticating{}
	handleWith(t, transmitter, r, receiver.SessionTerminationOptions{ReauthenticationEventTypes: []string{"CaepCredentialChange"}},
		"CaepCredentialChange", ssf.IssSub(idp, "alice"))
	if len(r.asked) != 1 || len(r.terminated) != 0 {
		t.Fatalf("%d asked, %d terminated", len(r.asked), len(r.terminated))
	}
}

func TestTerminatorThatCannotTakeTheLoginOutOfASessionEndsIt(t *testing.T) {
	transmitter := ssftest.New()
	s := &sessions{}
	handleWith(t, transmitter, s, receiver.SessionTerminationOptions{ReauthenticationEventTypes: []string{"CaepCredentialChange"}},
		"CaepCredentialChange", ssf.IssSub(idp, "alice"))
	// nobody stays logged in who should not
	if len(s.terminated) != 1 {
		t.Fatalf("%d terminated", len(s.terminated))
	}
}

func TestScimDeactivateAndDeleteTerminateTheSessionsOfTheResource(t *testing.T) {
	transmitter := ssftest.New()
	s := &sessions{loggedIn: []ssf.Claims{claims(idp, "ext-alice", "s1")}}
	handler := receiver.NewSessionTerminationHandler(s, []string{"CaepSessionRevoked"}, []string{"ScimProvDeactivate", "ScimProvDelete"}, nil)
	p := processor(t, transmitter, handler)
	if _, err := p.Process(ctx, transmitter.Set("ScimProvDeactivate", ssf.SCIM("/Users/42", "ext-alice")), ssf.Push); err != nil {
		t.Fatal(err)
	}
	if len(s.loggedIn) != 0 {
		t.Fatal("terminated")
	}
}

func TestEventWithoutSubjectTerminatesNothing(t *testing.T) {
	transmitter := ssftest.New()
	s := &sessions{loggedIn: []ssf.Claims{claims(idp, "alice", "s1")}}
	p := processor(t, transmitter, receiver.NewSessionTerminationHandler(s, nil, nil, nil))
	// a subject without a format resolves to nothing
	if _, err := p.Process(ctx, transmitter.Set("CaepSessionRevoked", ssf.Claims{"sub": "alice"}), ssf.Push); err != nil {
		t.Fatal(err)
	}
	if len(s.terminated) != 0 || len(s.loggedIn) != 1 {
		t.Fatal("nothing terminated")
	}
}

// SsfSubjectClaimsMatcherTests

func matches(subject *ssf.Subject, claims ssf.Claims) bool {
	return receiver.SubjectMatches(subject, claims, "")
}

func TestSessionSubjectMatchesThatSessionOnly(t *testing.T) {
	s := subject(ssf.Complex(ssf.IssSub(idp, "alice"), ssf.Opaque("s1")))
	if !matches(s, claims(idp, "alice", "s1")) || matches(s, claims(idp, "alice", "s2")) || matches(s, claims(idp, "alice", "")) {
		t.Fatal("session")
	}
	// the user is not compared when a session is named
	if !matches(s, claims(idp, "bob", "s1")) {
		t.Fatal("user not compared")
	}
}

func TestSessionSubjectMatchesOnlyAtTheIssuerOfItsUser(t *testing.T) {
	s := subject(ssf.Complex(ssf.IssSub(idp, "alice"), ssf.Opaque("s1")))
	if matches(s, claims("https://other.example", "", "s1")) || matches(s, claims("", "", "s1")) {
		t.Fatal("issuer")
	}
	// a session without an issuer matches any
	if !matches(subject(ssf.Complex(nil, ssf.Opaque("s1"))), claims("", "", "s1")) {
		t.Fatal("no issuer")
	}
	// or the issuer of an iss_sub session identifier
	withIssuer := subject(ssf.Complex(nil, ssf.IssSub(idp, "s1")))
	if !matches(withIssuer, claims(idp, "", "s1")) || matches(withIssuer, claims("https://other.example", "", "s1")) {
		t.Fatal("session issuer")
	}
}

func TestUserSubjectMatchesSubjectOfThatIssuer(t *testing.T) {
	s := subject(ssf.IssSub(idp, "alice"))
	if !matches(s, claims(idp, "alice", "s1")) || !matches(s, claims(idp, "alice", "s2")) || matches(s, claims(idp, "bob", "")) {
		t.Fatal("user")
	}
	// iss_sub requires the issuer of the claims
	if matches(s, claims("", "alice", "")) || matches(s, claims("https://other.example", "alice", "")) {
		t.Fatal("issuer required")
	}
}

func TestEmailSubjectMatchesIgnoringCase(t *testing.T) {
	s := subject(ssf.Email("Alice@Example.com"))
	if !matches(s, ssf.Claims{"email": "alice@example.com"}) || matches(s, ssf.Claims{"email": "bob@example.com"}) || matches(s, ssf.Claims{"sub": "Alice@Example.com"}) {
		t.Fatal("email")
	}
}

func TestOpaqueSubjectMatchesSessionOrUser(t *testing.T) {
	s := subject(ssf.Opaque("xyz"))
	if !matches(s, ssf.Claims{"sid": "xyz"}) || !matches(s, ssf.Claims{"sub": "xyz"}) || matches(s, claims("", "abc", "def")) {
		t.Fatal("opaque")
	}
}

func TestNameIsUsedWhenClaimsHaveNoSubject(t *testing.T) {
	s := subject(ssf.IssSub(idp, "alice"))
	if !receiver.SubjectMatches(s, claims(idp, "", ""), "alice") || receiver.SubjectMatches(s, claims(idp, "", ""), "bob") {
		t.Fatal("name")
	}
	if receiver.SubjectMatches(s, claims(idp, "bob", ""), "alice") {
		t.Fatal("a sub claim wins over the name")
	}
}

func TestPhoneNumberAndOtherFormatsMatchTheClaimOfTheSameName(t *testing.T) {
	if !matches(subject(ssf.PhoneNumber("+15555550123")), ssf.Claims{"phone_number": "+15555550123"}) ||
		matches(subject(ssf.PhoneNumber("+15555550123")), ssf.Claims{"phone_number": "+15555550124"}) {
		t.Fatal("phone")
	}
	if matches(subject(ssf.Claims{"format": "employee_id", "employee_id": "E-1"}), ssf.Claims{"employee_id": "E-1"}) {
		t.Fatal("an unknown format has no value")
	}
	if !matches(subject(ssf.DID("did:example:1")), ssf.Claims{"did": "did:example:1"}) {
		t.Fatal("did")
	}
}

func TestAliasesMatchIfAnyIdentifierDoes(t *testing.T) {
	s := subject(ssf.Aliases(ssf.IssSub(idp, "alice"), ssf.Email("alice@example.com")))
	if !matches(s, ssf.Claims{"email": "ALICE@example.com"}) || !matches(s, claims(idp, "alice", "")) || matches(s, claims(idp, "bob", "")) {
		t.Fatal("aliases")
	}
}

func TestScimResourceMatchesByExternalIDOrIDAgainstTheSubject(t *testing.T) {
	s := subject(ssf.SCIM("/Users/42", "ext-alice"))
	if !matches(s, ssf.Claims{"sub": "ext-alice"}) || !matches(s, ssf.Claims{"sub": "42"}) || matches(s, ssf.Claims{"sub": "bob"}) {
		t.Fatal("scim")
	}
	if !receiver.SubjectMatches(s, ssf.Claims{}, "42") {
		t.Fatal("name")
	}
}

func TestScimResourceMatchesByUserNameAgainstThePreferredUsername(t *testing.T) {
	s := subject(ssf.Claims{"format": "scim", "uri": "/Users/42", "userName": "alice"})
	if !matches(s, ssf.Claims{"preferred_username": "alice"}) || matches(s, ssf.Claims{"preferred_username": "bob"}) {
		t.Fatal("userName")
	}
}

func TestScimAttributeClaimsAreConfigurable(t *testing.T) {
	s := subject(ssf.Claims{"format": "scim", "uri": "/Users/42", "userName": "alice", "externalId": "ext"})
	pairs := [][2]string{{"userName", "sub"}}
	if !receiver.SubjectMatchesWith(s, ssf.Claims{"sub": "alice"}, "", pairs) || receiver.SubjectMatchesWith(s, ssf.Claims{"sub": "ext"}, "", pairs) {
		t.Fatal("configurable")
	}
	if len(receiver.DefaultScimAttributeClaims) != 3 {
		t.Fatal("defaults")
	}
}

func TestMultiValuedScimAttributesMatchByAnyValue(t *testing.T) {
	s := subject(ssf.Claims{"format": "scim", "uri": "/Users/42",
		"emails": []any{map[string]any{"value": "Alice@Example.com", "primary": true}, "alias@example.com", float64(3)}})
	pairs := [][2]string{{"emails", "email"}}
	if !receiver.SubjectMatchesWith(s, ssf.Claims{"email": "alice@example.com"}, "", pairs) ||
		!receiver.SubjectMatchesWith(s, ssf.Claims{"email": "alias@example.com"}, "", pairs) ||
		receiver.SubjectMatchesWith(s, ssf.Claims{"email": "bob@example.com"}, "", pairs) {
		t.Fatal("emails")
	}
}

func TestComplexSubjectWithOtherMembersOnlyDoesNotMatch(t *testing.T) {
	s := subject(ssf.ComplexMembers(map[string]ssf.Claims{"device": ssf.Opaque("d1"), "tenant": ssf.Opaque("t1")}))
	if matches(s, claims(idp, "alice", "d1")) || matches(ssf.EmptySubject(), ssf.Claims{"sub": "alice"}) || matches(subject(ssf.SCIM("/Users/42", "")), ssf.Claims{"sub": "43"}) {
		t.Fatal("no match")
	}
}

// issuer scoping, SsfSessionTerminationEventHandlerTests and SsfSubjectClaimsMatcherTests

const otherTenant = "https://other-tenant.example"

func terminatedBy(t *testing.T, transmitter *ssftest.TestTransmitter, s *sessions, subject ssf.Claims) int {
	t.Helper()
	before := len(s.loggedIn)
	p := processor(t, transmitter, receiver.NewSessionTerminationHandler(s, nil, nil, nil))
	if _, err := p.Process(ctx, transmitter.Set("CaepSessionRevoked", subject), ssf.Push); err != nil {
		t.Fatal(err)
	}
	return before - len(s.loggedIn)
}

func TestSubjectOfAnIssuerTheTransmitterIsNotResponsibleForTerminatesNothing(t *testing.T) {
	transmitter := ssftest.New()
	s := &sessions{loggedIn: []ssf.Claims{claims(otherTenant, "alice", "s1")}}
	for _, subject := range []ssf.Claims{
		ssf.IssSub(otherTenant, "alice"),
		ssf.Complex(ssf.IssSub(otherTenant, "alice"), ssf.Opaque("s1")),
		ssf.Complex(nil, ssf.IssSub(otherTenant, "s1")),
	} {
		if terminatedBy(t, transmitter, s, subject) != 0 || len(s.terminated) != 0 {
			t.Fatalf("the terminator was asked for %v", subject)
		}
	}
}

func TestSessionsAreTerminatedWithinTheIssuersOfTheTransmitter(t *testing.T) {
	transmitter := ssftest.New()
	// alice of the identity provider the transmitter speaks for, and alice of another tenant,
	// with the same email address and a session identifier that happens to be the same
	mine := ssf.Claims{"iss": idp, "sub": "alice", "sid": "s1", "email": "alice@example.com"}
	theirs := ssf.Claims{"iss": otherTenant, "sub": "alice", "sid": "s1", "email": "alice@example.com"}
	anonymous := ssf.Claims{"sub": "alice", "sid": "s1", "email": "alice@example.com"}
	for _, subject := range []ssf.Claims{ssf.Email("alice@example.com"), ssf.Opaque("s1"), ssf.Opaque("alice"), ssf.Complex(nil, ssf.Opaque("s1"))} {
		s := &sessions{loggedIn: []ssf.Claims{mine, theirs, anonymous}}
		if terminatedBy(t, transmitter, s, subject) != 1 || len(s.loggedIn) != 2 || s.loggedIn[0]["iss"] != otherTenant {
			t.Fatalf("%v ended %v", subject, s.loggedIn)
		}
	}
}

func TestSubjectOfAFurtherIssuerOfTheTransmitterTerminatesItsSessions(t *testing.T) {
	transmitter := ssftest.New()
	s := &sessions{loggedIn: []ssf.Claims{claims(idp, "alice", "s1"), claims(transmitter.Issuer(), "alice", "s2"), claims(otherTenant, "alice", "s3")}}
	if terminatedBy(t, transmitter, s, ssf.IssSub(idp, "alice")) != 1 || terminatedBy(t, transmitter, s, ssf.IssSub(transmitter.Issuer(), "alice")) != 1 {
		t.Fatalf("%v", s.loggedIn)
	}
	if len(s.loggedIn) != 1 || s.loggedIn[0]["iss"] != otherTenant {
		t.Fatalf("%v", s.loggedIn)
	}
}

func TestSubjectMatchesOnlyUsersAndSessionsOfTheGivenIssuers(t *testing.T) {
	within := func(s *ssf.Subject, c ssf.Claims, issuers []string) bool {
		return receiver.SubjectMatchesWithin(s, c, "", nil, issuers)
	}
	alice := ssf.Claims{"iss": idp, "sub": "alice", "sid": "s1", "email": "alice@example.com"}
	for _, identifier := range []ssf.Claims{ssf.Email("alice@example.com"), ssf.Opaque("alice"), ssf.Opaque("s1"), ssf.IssSub(idp, "alice"),
		ssf.Complex(nil, ssf.Opaque("s1")), ssf.SCIM("/Users/42", "alice")} {
		s := subject(identifier)
		if !within(s, alice, []string{idp}) || !within(s, alice, []string{otherTenant, idp}) || !within(s, alice, nil) {
			t.Fatalf("%v matches within its issuer", identifier)
		}
		if within(s, alice, []string{otherTenant}) || within(s, alice, []string{}) {
			t.Fatalf("%v matches a user of another issuer", identifier)
		}
		// claims that do not tell their issuer never match within issuers
		noIssuer := ssf.Claims{"sub": "alice", "sid": "s1", "email": "alice@example.com"}
		if within(s, noIssuer, []string{idp}) {
			t.Fatalf("%v matches claims without iss", identifier)
		}
	}
}
