package receiver_test

// NimbusSsfSetVerifierTests of the Java library.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/easyssf/easyssf-go/ssf/signing"

	"github.com/easyssf/easyssf-go/receiver"
	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/ssf/eventtypes"
	"github.com/easyssf/easyssf-go/ssftest"
)

var ctx = context.Background()

// testClock is a clock the tests move by hand.
type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func newTestClock() *testClock { return &testClock{now: time.Now()} }

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func options() receiver.VerifierOptions {
	o := receiver.DefaultVerifierOptions()
	o.ExpectedAudiences = []string{ssftest.Audience}
	return o
}

func jwksURL(t *testing.T, transmitter *ssftest.TestTransmitter) *url.URL {
	t.Helper()
	u, err := url.Parse(transmitter.JWKSURL())
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func verifierWith(t *testing.T, transmitter *ssftest.TestTransmitter, o receiver.VerifierOptions) *receiver.JWTVerifier {
	t.Helper()
	keys := receiver.NewHTTPJWKSetSource(transmitter.Client, jwksURL(t, transmitter))
	v, err := receiver.NewJWTVerifier(transmitter.Issuer(), keys, o)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func verifier(t *testing.T, transmitter *ssftest.TestTransmitter) *receiver.JWTVerifier {
	return verifierWith(t, transmitter, options())
}

func code(t *testing.T, err error) receiver.ErrorCode {
	t.Helper()
	rejected := receiver.RejectionOf(err)
	if rejected == nil {
		t.Fatalf("not a rejection: %v", err)
	}
	return rejected.Code
}

func alice(transmitter *ssftest.TestTransmitter) ssf.Claims {
	return ssf.IssSub(transmitter.Issuer(), "alice")
}

func TestVerifiesSET(t *testing.T) {
	transmitter := ssftest.New()
	set := transmitter.Set("CaepSessionRevoked", alice(transmitter))
	token, err := verifier(t, transmitter).Verify(ctx, set)
	if err != nil {
		t.Fatal(err)
	}
	if token.Issuer() != transmitter.Issuer() || token.Audience()[0] != ssftest.Audience {
		t.Fatalf("unexpected %+v", token)
	}
	if _, ok := token.Events()[eventtypes.CaepSessionRevoked]; !ok || token.SubjectID()["sub"] != "alice" {
		t.Fatalf("unexpected %+v", token)
	}
}

func TestRejectsMalformedSET(t *testing.T) {
	v := verifier(t, ssftest.New())
	for _, malformed := range []string{"", "   ", "not.a.jwt", "a.b", "a.b.c.d", "eyJ.eyJ.sig"} {
		_, err := v.Verify(ctx, malformed)
		if code(t, err) != receiver.InvalidRequest {
			t.Errorf("%q: %v", malformed, err)
		}
	}
}

func TestRejectsSETSignedWithUnknownKey(t *testing.T) {
	transmitter := ssftest.New()
	other := ssftest.GenerateKey(2048, "other-key")
	claims := transmitter.SetClaims("CaepSessionRevoked", alice(transmitter))
	_, err := verifier(t, transmitter).Verify(ctx, ssftest.Sign(other, ssftest.SecEventJWTType, claims))
	if code(t, err) != receiver.InvalidKey {
		t.Fatal(err)
	}
	// the same kid as the transmitter's key, another key: the signature does not verify
	forged := ssftest.GenerateKey(2048, "test-key")
	_, err = verifier(t, transmitter).Verify(ctx, ssftest.Sign(forged, ssftest.SecEventJWTType, claims))
	if code(t, err) != receiver.InvalidKey {
		t.Fatal(err)
	}
}

func TestRejectsUnsignedSET(t *testing.T) {
	transmitter := ssftest.New()
	_, err := verifier(t, transmitter).Verify(ctx, ssftest.Unsigned(transmitter.SetClaims("CaepSessionRevoked", alice(transmitter))))
	if code(t, err) != receiver.InvalidRequest {
		t.Fatal(err)
	}
}

func TestRejectsAlgorithmThatIsNotAccepted(t *testing.T) {
	transmitter := ssftest.New()
	claims := transmitter.SetClaims("CaepSessionRevoked", alice(transmitter))
	set := ssftest.SignWith(transmitter.Key(), jose.RS512, ssftest.SecEventJWTType, claims)
	rs256 := options()
	rs256.AcceptedAlgorithms = []jose.SignatureAlgorithm{jose.RS256}
	if _, err := verifierWith(t, transmitter, rs256).Verify(ctx, set); code(t, err) != receiver.InvalidKey {
		t.Fatal(err)
	}
	accepting := options()
	accepting.AcceptedAlgorithms = []jose.SignatureAlgorithm{jose.RS256, jose.RS512}
	if _, err := verifierWith(t, transmitter, accepting).Verify(ctx, set); err != nil {
		t.Fatal(err)
	}
	ps := ssftest.SignWith(transmitter.Key(), jose.PS256, ssftest.SecEventJWTType, claims)
	psOnly := options()
	psOnly.AcceptedAlgorithms = []jose.SignatureAlgorithm{jose.PS256}
	if _, err := verifierWith(t, transmitter, psOnly).Verify(ctx, ps); err != nil {
		t.Fatal(err)
	}
}

func TestRejectsSigningKeyBelowMinimumSize(t *testing.T) {
	transmitter := ssftest.New()
	weak := ssftest.GenerateKey(1024, "weak")
	transmitter.PublishJWKS(transmitter.Key(), weak)
	set := ssftest.Sign(weak, ssftest.SecEventJWTType, transmitter.SetClaims("CaepSessionRevoked", alice(transmitter)))
	if _, err := verifier(t, transmitter).Verify(ctx, set); code(t, err) != receiver.InvalidKey {
		t.Fatal(err)
	}
	anySize := options()
	anySize.MinRSAKeySize = 0
	if _, err := verifierWith(t, transmitter, anySize).Verify(ctx, set); err != nil {
		t.Fatal(err)
	}
}

func TestRejectsSETThatIsNotTypedAsSecurityEvent(t *testing.T) {
	transmitter := ssftest.New()
	claims := transmitter.SetClaims("CaepSessionRevoked", alice(transmitter))
	untyped := ssftest.Sign(transmitter.Key(), "", claims)
	if _, err := verifier(t, transmitter).Verify(ctx, untyped); code(t, err) != receiver.InvalidRequest {
		t.Fatal(err)
	}
	lenient := options()
	lenient.RequireTypeHeader = false
	if _, err := verifierWith(t, transmitter, lenient).Verify(ctx, untyped); err != nil {
		t.Fatal(err)
	}
	// the type is compared ignoring case
	if _, err := verifier(t, transmitter).Verify(ctx, ssftest.Sign(transmitter.Key(), "SECEVENT+JWT", claims)); err != nil {
		t.Fatal(err)
	}
}

func TestRejectsAccessTokenPresentedAsSET(t *testing.T) {
	transmitter := ssftest.New()
	_, err := verifier(t, transmitter).Verify(ctx, transmitter.AccessTokenFor("alice", "session-1", time.Now()))
	if code(t, err) != receiver.InvalidRequest {
		t.Fatal(err)
	}
}

func TestRejectsSETOfAnotherIssuer(t *testing.T) {
	transmitter := ssftest.New()
	claims := transmitter.SetClaims("CaepSessionRevoked", alice(transmitter))
	claims["iss"] = "https://evil.example"
	_, err := verifier(t, transmitter).Verify(ctx, transmitter.SignSET(claims))
	if code(t, err) != receiver.InvalidIssuer {
		t.Fatal(err)
	}
}

func TestRejectsSETForAnotherAudience(t *testing.T) {
	transmitter := ssftest.New()
	claims := transmitter.SetClaims("CaepSessionRevoked", alice(transmitter))
	claims["aud"] = []string{"https://other.example"}
	if _, err := verifier(t, transmitter).Verify(ctx, transmitter.SignSET(claims)); code(t, err) != receiver.InvalidAudience {
		t.Fatal(err)
	}
	// one of several audiences is enough
	claims["aud"] = []string{"https://other.example", ssftest.Audience}
	if _, err := verifier(t, transmitter).Verify(ctx, transmitter.SignSET(claims)); err != nil {
		t.Fatal(err)
	}
	// a provider decides per SET
	provided := options()
	provided.ExpectedAudiences = nil
	provided.ExpectedAudiencesProvider = func() ([]string, error) { return []string{"https://other.example"}, nil }
	claims["aud"] = ssftest.Audience
	if _, err := verifierWith(t, transmitter, provided).Verify(ctx, transmitter.SignSET(claims)); code(t, err) != receiver.InvalidAudience {
		t.Fatal(err)
	}
}

func TestAcceptsAnyAudienceWhenNoneIsExpected(t *testing.T) {
	transmitter := ssftest.New()
	claims := transmitter.SetClaims("CaepSessionRevoked", alice(transmitter))
	claims["aud"] = "https://other.example"
	anyAudience := options()
	anyAudience.ExpectedAudiences = nil
	if _, err := verifierWith(t, transmitter, anyAudience).Verify(ctx, transmitter.SignSET(claims)); err != nil {
		t.Fatal(err)
	}
	delete(claims, "aud")
	if _, err := verifierWith(t, transmitter, anyAudience).Verify(ctx, transmitter.SignSET(claims)); err != nil {
		t.Fatal(err)
	}
}

func TestRejectsSETWithoutRequiredClaims(t *testing.T) {
	transmitter := ssftest.New()
	v := verifier(t, transmitter)
	for _, claim := range []string{"jti", "iat", "events"} {
		claims := transmitter.SetClaims("CaepSessionRevoked", alice(transmitter))
		delete(claims, claim)
		if _, err := v.Verify(ctx, transmitter.SignSET(claims)); code(t, err) != receiver.InvalidRequest {
			t.Errorf("%s: %v", claim, err)
		}
	}
	claims := transmitter.SetClaims("CaepSessionRevoked", alice(transmitter))
	claims["events"] = ssf.Claims{}
	if _, err := v.Verify(ctx, transmitter.SignSET(claims)); code(t, err) != receiver.InvalidRequest {
		t.Fatal(err)
	}
	claims["events"] = ssf.Claims{"e": ssf.Claims{}}
	claims["aud"] = 42
	if _, err := v.Verify(ctx, transmitter.SignSET(claims)); code(t, err) != receiver.InvalidRequest {
		t.Fatal(err)
	}
}

func TestRejectsSETWithoutTopLevelSubjectUnlessAllowed(t *testing.T) {
	transmitter := ssftest.New()
	payload := ssf.Claims{"subject": ssf.Email("alice@example.com")}
	set := transmitter.SignSET(transmitter.SetClaimsWithPayload("CaepSessionRevoked", nil, payload))
	if _, err := verifier(t, transmitter).Verify(ctx, set); code(t, err) != receiver.InvalidRequest {
		t.Fatal(err)
	}
	legacy := options()
	legacy.SubjectCompatibility = ssf.Legacy
	token, err := verifierWith(t, transmitter, legacy).Verify(ctx, set)
	if err != nil || token.SubjectID() != nil {
		t.Fatalf("%v %v", token, err)
	}
}

func TestRejectsSETIssuedInTheFuture(t *testing.T) {
	transmitter := ssftest.New()
	claims := transmitter.SetClaims("CaepSessionRevoked", alice(transmitter))
	claims["iat"] = time.Now().Unix() + 120
	if _, err := verifier(t, transmitter).Verify(ctx, transmitter.SignSET(claims)); code(t, err) != receiver.InvalidRequest {
		t.Fatal(err)
	}
	// within the clock skew
	claims["iat"] = time.Now().Unix() + 30
	if _, err := verifier(t, transmitter).Verify(ctx, transmitter.SignSET(claims)); err != nil {
		t.Fatal(err)
	}
}

func TestUnreachableJWKSetIsReportedAsUnavailable(t *testing.T) {
	transmitter := ssftest.New()
	transmitter.RemoveDocument("/realms/test/protocol/openid-connect/certs")
	set := transmitter.Set("CaepSessionRevoked", alice(transmitter))
	v := verifier(t, transmitter)
	if _, err := v.Verify(ctx, set); !receiver.IsTransmitterUnavailable(err) {
		t.Fatalf("expected unavailable, got %v", err)
	}
	// not cached: the next SET fetches again
	transmitter.PublishJWKS(transmitter.Key())
	if _, err := v.Verify(ctx, set); err != nil {
		t.Fatal(err)
	}
}

func TestFetchesTheJWKSetAgainForAnUnknownKeyButRateLimited(t *testing.T) {
	transmitter := ssftest.New()
	clock := newTestClock()
	keys := receiver.NewHTTPJWKSetSource(transmitter.Client, jwksURL(t, transmitter))
	keys.RefreshRateLimit = 30 * time.Second
	keys.Clock = clock.Now
	v, err := receiver.NewJWTVerifier(transmitter.Issuer(), keys, options())
	if err != nil {
		t.Fatal(err)
	}
	set := transmitter.Set("CaepSessionRevoked", alice(transmitter))
	if _, err := v.Verify(ctx, set); err != nil {
		t.Fatal(err)
	}
	fetches := transmitter.Requests()

	// the transmitter rotates its key: the first SET with the new kid triggers a fetch
	rotated := ssftest.GenerateKey(2048, "rotated")
	transmitter.PublishJWKS(rotated)
	signedWithRotated := ssftest.Sign(rotated, ssftest.SecEventJWTType, transmitter.SetClaims("CaepSessionRevoked", alice(transmitter)))
	if _, err := v.Verify(ctx, signedWithRotated); code(t, err) != receiver.InvalidKey {
		t.Fatal(err)
	}
	if transmitter.Requests() != fetches {
		t.Fatal("within the rate limit no fetch happens")
	}
	clock.Advance(31 * time.Second)
	if _, err := v.Verify(ctx, signedWithRotated); err != nil {
		t.Fatal(err)
	}
	if transmitter.Requests() != fetches+1 {
		t.Fatalf("%d requests", transmitter.Requests())
	}
	// and the old key is gone
	if _, err := v.Verify(ctx, set); code(t, err) != receiver.InvalidKey {
		t.Fatal(err)
	}
}

func TestJWKSetLocationIsResolvedFromTheMetadataOnFirstUse(t *testing.T) {
	transmitter := ssftest.New()
	resolver, err := receiver.NewMetadataResolver(transmitter.Issuer(), nil, transmitter.Client, receiver.URIPolicy{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	keys := receiver.NewResolvedHTTPJWKSetSource(transmitter.Client, func(ctx context.Context) (*url.URL, error) {
		metadata, err := resolver.Resolve(ctx)
		if err != nil {
			return nil, err
		}
		return metadata.JWKSURI(), nil
	})
	v, err := receiver.NewJWTVerifier(transmitter.Issuer(), keys, options())
	if err != nil {
		t.Fatal(err)
	}
	if transmitter.Requests() != 0 {
		t.Fatal("nothing is fetched before the first SET")
	}
	set := transmitter.Set("CaepSessionRevoked", alice(transmitter))
	if _, err := v.Verify(ctx, set); err != nil {
		t.Fatal(err)
	}
	if transmitter.Requests() != 2 {
		t.Fatalf("metadata and JWK Set: %d requests", transmitter.Requests())
	}
	if _, err := v.Verify(ctx, set); err != nil {
		t.Fatal(err)
	}
	if transmitter.Requests() != 2 {
		t.Fatal("both are cached")
	}
}

// signEC signs the claims as a SET with an ECDSA key under the kid "ec".
func signEC(t *testing.T, key *ecdsa.PrivateKey, algorithm jose.SignatureAlgorithm, claims ssf.Claims) string {
	t.Helper()
	signer, err := signing.NewSigner(key, algorithm, "ec")
	if err != nil {
		t.Fatal(err)
	}
	set, err := signer.Sign(claims)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func ecKey(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestAcceptsRSAAndTheLargerCurvesByDefault(t *testing.T) {
	transmitter := ssftest.New()
	claims := transmitter.SetClaims("CaepSessionRevoked", alice(transmitter))
	for _, algorithm := range []jose.SignatureAlgorithm{jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512} {
		if _, err := verifier(t, transmitter).Verify(ctx, ssftest.SignWith(transmitter.Key(), algorithm, ssftest.SecEventJWTType, claims)); err != nil {
			t.Fatalf("%s: %v", algorithm, err)
		}
	}
	p384, p256 := ecKey(t, elliptic.P384()), ecKey(t, elliptic.P256())
	transmitter.PublishJWKs(jose.JSONWebKey{Key: &p384.PublicKey, KeyID: "ec", Use: "sig"})
	if _, err := verifier(t, transmitter).Verify(ctx, signEC(t, p384, jose.ES384, claims)); err != nil {
		t.Fatalf("ES384: %v", err)
	}
	// the algorithms on 256-bit curves are being deprecated: only when asked for, with a warning
	transmitter.PublishJWKs(jose.JSONWebKey{Key: &p256.PublicKey, KeyID: "ec", Use: "sig"})
	es256 := signEC(t, p256, jose.ES256, claims)
	if _, err := verifier(t, transmitter).Verify(ctx, es256); code(t, err) != receiver.InvalidKey {
		t.Fatal(err)
	}
	var log bytes.Buffer
	asked := options()
	asked.AcceptedAlgorithms = []jose.SignatureAlgorithm{jose.RS256, jose.ES256}
	asked.Log = slog.New(slog.NewTextHandler(&log, nil))
	if _, err := verifierWith(t, transmitter, asked).Verify(ctx, es256); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), "256-bit elliptic curves") || !strings.Contains(log.String(), "ES256") {
		t.Fatalf("no warning: %s", log.String())
	}
	log.Reset()
	asked.AcceptedAlgorithms = []jose.SignatureAlgorithm{jose.RS256, jose.ES384}
	verifierWith(t, transmitter, asked)
	if log.Len() != 0 {
		t.Fatalf("warned about %s", log.String())
	}
}

func TestRejectsECDSASignatureMadeWithAKeyOfAnotherCurveThanTheOneOfTheAlgorithm(t *testing.T) {
	transmitter := ssftest.New()
	p384 := ecKey(t, elliptic.P384())
	transmitter.PublishJWKs(jose.JSONWebKey{Key: &p384.PublicKey, KeyID: "ec", Use: "sig"})
	claims := transmitter.SetClaims("CaepSessionRevoked", alice(transmitter))
	// RFC 7518, section 3.4: ES512 is ECDSA with the curve P-521. go-jose does not sign such a
	// SET, so it is signed by hand
	payload, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES512","typ":"secevent+jwt","kid":"ec"}`)) + "." +
		base64.RawURLEncoding.EncodeToString(payload)
	digest := sha512.Sum512([]byte(input))
	r, sValue, err := ecdsa.Sign(rand.Reader, p384, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	signature := append(r.FillBytes(make([]byte, 48)), sValue.FillBytes(make([]byte, 48))...)
	labelledES512 := input + "." + base64.RawURLEncoding.EncodeToString(signature)
	// a key of the curve P-384 is one for ES384 only: there is no key for this SET
	if _, err := verifier(t, transmitter).Verify(ctx, labelledES512); code(t, err) != receiver.InvalidKey {
		t.Fatalf("a key of the curve P-384 verifies for ES384 only: %v", err)
	}
	if _, err := verifier(t, transmitter).Verify(ctx, signEC(t, p384, jose.ES384, claims)); err != nil {
		t.Fatal(err)
	}
}

func TestRejectsSETWithAJTITheStoresCannotKeep(t *testing.T) {
	transmitter := ssftest.New()
	claims := transmitter.SetClaims("CaepSessionRevoked", alice(transmitter))
	claims["jti"] = strings.Repeat("a", receiver.MaxJTILength)
	if _, err := verifier(t, transmitter).Verify(ctx, transmitter.SignSET(claims)); err != nil {
		t.Fatal(err)
	}
	claims["jti"] = strings.Repeat("a", receiver.MaxJTILength+1)
	_, err := verifier(t, transmitter).Verify(ctx, transmitter.SignSET(claims))
	if code(t, err) != receiver.InvalidRequest || !strings.Contains(err.Error(), "255") {
		t.Fatal(err)
	}
}

// notUnicode is the claims as JSON text in which the placeholder is an escaped surrogate without
// its pair, which no JSON writer produces (RFC 8259, section 8.2).
func notUnicode(t *testing.T, claims ssf.Claims) string {
	t.Helper()
	text, err := json.Marshal(claims)
	if err != nil || !strings.Contains(string(text), "PLACEHOLDER") {
		t.Fatalf("no placeholder in %s: %v", text, err)
	}
	return strings.ReplaceAll(string(text), "PLACEHOLDER", `\uD800`)
}

func TestRejectsTextThatIsNotUnicodeWhereverItIs(t *testing.T) {
	transmitter := ssftest.New()
	v := verifier(t, transmitter)
	sets := map[string]ssf.Claims{}
	jti := transmitter.SetClaims("CaepSessionRevoked", alice(transmitter))
	jti["jti"] = "PLACEHOLDER"
	sets["the jti"] = jti
	// in a claim the verifier does not read
	txn := transmitter.SetClaims("CaepSessionRevoked", alice(transmitter))
	txn["txn"] = "txn-PLACEHOLDER"
	sets["a claim the verifier does not read"] = txn
	// inside an event, as a value and as the name of a member
	sets["a value of an event"] = transmitter.SetClaimsWithPayload("CaepSessionRevoked", alice(transmitter),
		ssf.Claims{"reason_admin": ssf.Claims{"en": []any{"PLACEHOLDER"}}})
	sets["the name of a member of an event"] = transmitter.SetClaimsWithPayload("CaepSessionRevoked", alice(transmitter), ssf.Claims{"PLACEHOLDER": 1})
	for where, claims := range sets {
		_, err := v.Verify(ctx, transmitter.SignSETJSON(notUnicode(t, claims)))
		if err == nil || code(t, err) != receiver.InvalidRequest || !strings.Contains(err.Error(), "Unicode") {
			t.Fatalf("%s: %v", where, err)
		}
	}
}

func TestRejectsJTIThatHoldsNUL(t *testing.T) {
	transmitter := ssftest.New()
	// Unicode and valid in JSON as \u0000, but PostgreSQL keeps it in no text column
	claims := transmitter.SetClaims("CaepSessionRevoked", alice(transmitter))
	claims["jti"] = "order-\x00-1"
	_, err := verifier(t, transmitter).Verify(ctx, transmitter.SignSET(claims))
	if err == nil || code(t, err) != receiver.InvalidRequest || !strings.Contains(err.Error(), "U+0000") {
		t.Fatal(err)
	}
}

func TestRejectsSETWithAnEventThatHasNoType(t *testing.T) {
	transmitter := ssftest.New()
	// RFC 8417, section 2.2: the name of a member of events is a URI. An empty one next to a
	// real event must not get as far as the handlers
	for _, name := range []string{"", "  "} {
		claims := transmitter.SetClaims("CaepSessionRevoked", alice(transmitter))
		ssf.ObjectMember(claims, "events")[name] = ssf.Claims{}
		_, err := verifier(t, transmitter).Verify(ctx, transmitter.SignSET(claims))
		if err == nil || code(t, err) != receiver.InvalidRequest || !strings.Contains(err.Error(), "event type") {
			t.Fatalf("%q: %v", name, err)
		}
	}
}

func TestAcceptsEscapedSurrogatesThatAreAPair(t *testing.T) {
	transmitter := ssftest.New()
	claims := transmitter.SetClaims("CaepSessionRevoked", alice(transmitter))
	claims["txn"] = "PLACEHOLDER"
	text, _ := json.Marshal(claims)
	token, err := verifier(t, transmitter).Verify(ctx, transmitter.SignSETJSON(strings.ReplaceAll(string(text), "PLACEHOLDER", `\uD83D\uDE00`)))
	if err != nil || token.Txn() != "\U0001F600" {
		t.Fatalf("%v %v", token, err)
	}
}

func TestKnowsItsIssuerOnly(t *testing.T) {
	transmitter := ssftest.New()
	v := verifier(t, transmitter)
	if !v.KnowsIssuer(transmitter.Issuer()) || v.KnowsIssuer("https://other.example") || v.KnowsIssuer("") {
		t.Fatal("its issuer only")
	}
	routing := receiver.NewIssuerRoutingVerifier(map[string]receiver.Verifier{transmitter.Issuer(): v})
	if !routing.KnowsIssuer(transmitter.Issuer()) || routing.KnowsIssuer("https://other.example") || routing.KnowsIssuer("") {
		t.Fatal("the issuers it routes to")
	}
}

// A transport of the application that fails says whatever it says. That is a JWK Set that
// could not be had, which says nothing about the SET, however often it is tried, and what it
// says is no part of what the receiver logs.
func TestJWKSTransportFailureIsReportedAsUnavailableWithoutItsWords(t *testing.T) {
	transmitter := ssftest.New()
	failing := &http.Client{Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		return nil, errors.New("GET failed for " + r.URL.String())
	})}
	location, _ := url.Parse(jwksURL(t, transmitter).String() + "?key=receiver-secret")
	v, err := receiver.NewJWTVerifier(transmitter.Issuer(), receiver.NewHTTPJWKSetSource(failing, location), options())
	if err != nil {
		t.Fatal(err)
	}
	var logged strings.Builder
	handler := receiver.NewPushHandler(receiver.NewProcessor(v, receiver.NewInMemoryJTIDedupStore(10, 0, nil), receiver.ProcessorOptions{
		Log: slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelDebug}))}), "")
	set := []byte(transmitter.Set("CaepSessionRevoked", alice(transmitter)))
	for attempt := 0; attempt < 5; attempt++ {
		if status := handler.Handle(ctx, "", set).Status; status != 503 {
			t.Fatalf("attempt %d: %d", attempt, status)
		}
	}
	if _, err := v.Verify(ctx, string(set)); !receiver.IsTransmitterUnavailable(err) || strings.Contains(err.Error(), "receiver-secret") ||
		strings.Contains(err.Error(), "transmitter.example") {
		t.Fatalf("%v", err)
	}
	if strings.Contains(logged.String(), "receiver-secret") || !strings.Contains(logged.String(), "could not retrieve the keys to verify the SET") {
		t.Fatal(logged.String())
	}
}

// A transmitter changes its key while its JWK Set cannot be read. A SET of the new key cannot
// be verified for now, which says nothing about the SET (503). A SET of the key that is still
// kept is verified meanwhile, and that says nothing about the JWK Set either: the SET of the
// new key is not to be refused for good (400) when it comes again.
func TestSETOfAKeptKeyDoesNotEndAnOutageOfTheJWKSet(t *testing.T) {
	transmitter := ssftest.New()
	clock := newTestClock()
	keys := receiver.NewHTTPJWKSetSource(transmitter.Client, jwksURL(t, transmitter))
	keys.Clock = clock.Now
	v, err := receiver.NewJWTVerifier(transmitter.Issuer(), keys, options())
	if err != nil {
		t.Fatal(err)
	}
	handler := receiver.NewPushHandler(receiver.NewProcessor(v, receiver.NewInMemoryJTIDedupStore(10, 0, nil), receiver.ProcessorOptions{}), "")
	rotated := ssftest.GenerateKey(2048, "rotated")
	ofKeptKey := func() []byte { return []byte(transmitter.Set("CaepSessionRevoked", alice(transmitter))) }
	ofNewKey := func() []byte {
		return []byte(ssftest.Sign(rotated, ssftest.SecEventJWTType, transmitter.SetClaims("CaepSessionRevoked", alice(transmitter))))
	}
	first := handler.Handle(ctx, "", ofKeptKey()).Status
	// the keys are read again for a key that is not known once the rate limit allows it
	clock.Advance(31 * time.Second)
	transmitter.RemoveDocument("/realms/test/protocol/openid-connect/certs")
	statuses := []int{first, handler.Handle(ctx, "", ofNewKey()).Status, handler.Handle(ctx, "", ofKeptKey()).Status, handler.Handle(ctx, "", ofNewKey()).Status}
	if !reflect.DeepEqual(statuses, []int{202, 503, 202, 503}) {
		t.Fatalf("%v", statuses)
	}
}

// The other way round: the JWK Set was read and does not have the key. That is the SET's
// fault, also when the keys are not read again that soon.
func TestSETOfAKeyThatIsNotInAJWKSetThatWasReadIsRefused(t *testing.T) {
	transmitter := ssftest.New()
	handler := receiver.NewPushHandler(receiver.NewProcessor(verifier(t, transmitter), receiver.NewInMemoryJTIDedupStore(10, 0, nil), receiver.ProcessorOptions{}), "")
	unknown := ssftest.GenerateKey(2048, "unknown")
	for attempt := 0; attempt < 3; attempt++ {
		set := ssftest.Sign(unknown, ssftest.SecEventJWTType, transmitter.SetClaims("CaepSessionRevoked", alice(transmitter)))
		if status := handler.Handle(ctx, "", []byte(set)).Status; status != 400 {
			t.Fatalf("attempt %d: %d", attempt, status)
		}
	}
}
