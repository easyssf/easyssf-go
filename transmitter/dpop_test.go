package transmitter_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/easyssf/easyssf-go/transmitter"
)

// NimbusSsfDpopProofVerifierTests

const proofURL = "https://transmitter.example/streams"

var (
	proofKey      = ecKey()
	otherProofKey = ecKey()
	proofCounter  atomic.Int64
)

type proofs struct {
	t        *testing.T
	clock    *testClock
	store    *transmitter.InMemoryDPoPProofStore
	verifier *transmitter.JWTDPoPProofVerifier
	token    *transmitter.AccessToken
}

func newProofs(t *testing.T) *proofs {
	t.Helper()
	clock := newTestClock()
	store := transmitter.NewInMemoryDPoPProofStore(clock.Now, 3)
	verifier, err := transmitter.NewJWTDPoPProofVerifier(store, clock.Now, 60*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return &proofs{t: t, clock: clock, store: store, verifier: verifier,
		token: &transmitter.AccessToken{Value: "the-access-token", ClientID: "ssf-client", Scopes: []string{"ssf.manage"}, OfTheClient: true}}
}

func (p *proofs) accepted(proof string) bool {
	return p.verifier.Verify(context.Background(), proof, "POST", proofURL, p.token) != nil
}

func (p *proofs) claims() map[string]any {
	return map[string]any{"jti": fmt.Sprintf("proof-%d", proofCounter.Add(1)), "htm": "POST", "htu": proofURL, "iat": p.clock.Now().Unix()}
}

// proof is a proof signed with a key that names a key, which is the same one unless the test
// says so.
func (p *proofs) proof(algorithm jose.SignatureAlgorithm, key, named, typ any, change func(claims map[string]any)) string {
	p.t.Helper()
	claims := p.claims()
	if change != nil {
		change(claims)
	}
	header := map[jose.HeaderKey]any{jose.HeaderType: typ}
	if named != nil {
		header["jwk"] = jose.JSONWebKey{Key: named}
	}
	return signedJWT(p.t, algorithm, key, header, claims)
}

func (p *proofs) of(key *ecdsa.PrivateKey, change func(claims map[string]any)) string {
	p.t.Helper()
	return p.proof(jose.ES256, key, &key.PublicKey, "dpop+jwt", change)
}

func (p *proofs) assertNothingRemembered() {
	p.t.Helper()
	if p.store.Size() != 0 {
		p.t.Fatalf("%d proofs are remembered", p.store.Size())
	}
}

func encodedSegment(text string) string { return base64.RawURLEncoding.EncodeToString([]byte(text)) }

func TestWhatIsNoProofIsRefused(t *testing.T) {
	p := newProofs(t)
	for _, proof := range []string{"", "not-a-jwt", "a.b.c", strings.Repeat("x", 20_000),
		// RFC 9449, section 4.3, check 4: another kind of JWT
		p.proof(jose.ES256, proofKey, &proofKey.PublicKey, "JWT", nil), p.proof(jose.ES256, proofKey, &proofKey.PublicKey, nil, nil)} {
		if p.accepted(proof) {
			t.Fatalf("%.40q is accepted", proof)
		}
	}
	p.assertNothingRemembered()
}

func TestProofThatIsNotSignedWithTheKeyItNamesIsRefused(t *testing.T) {
	p := newProofs(t)
	if p.accepted(p.proof(jose.ES256, otherProofKey, &proofKey.PublicKey, "dpop+jwt", nil)) {
		t.Fatal("a proof signed with another key is accepted")
	}
	// the claims of another proof under this signature
	parts := strings.Split(p.of(proofKey, nil), ".")
	other := strings.Split(p.of(proofKey, func(claims map[string]any) { claims["htm"] = "DELETE" }), ".")
	if p.accepted(parts[0] + "." + other[1] + "." + parts[2]) {
		t.Fatal("a proof with other claims than the signed ones is accepted")
	}
	p.assertNothingRemembered()
}

func TestProofWithoutAPublicAsymmetricKeyIsRefused(t *testing.T) {
	p := newProofs(t)
	// check 5: no symmetric algorithm, and none; put together by hand
	secret := make([]byte, 32)
	claims, _ := json.Marshal(p.claims())
	payload := encodedSegment(string(claims))
	symmetric := encodedSegment(`{"alg":"HS256","typ":"dpop+jwt","jwk":{"kty":"oct","k":"`+base64.RawURLEncoding.EncodeToString(secret)+`"}}`) + "." + payload
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(symmetric))
	if p.accepted(symmetric + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))) {
		t.Fatal("a proof with a symmetric signature is accepted")
	}
	if p.accepted(encodedSegment(`{"alg":"none","typ":"dpop+jwt"}`) + "." + payload + ".") {
		t.Fatal("a proof without a signature is accepted")
	}
	// check 7: the private key has no place in a proof, though its signature is good
	private, _ := json.Marshal(jose.JSONWebKey{Key: proofKey})
	withPrivateKey := encodedSegment(`{"alg":"ES256","typ":"dpop+jwt","jwk":`+string(private)+`}`) + "." + payload
	digest := sha256.Sum256([]byte(withPrivateKey))
	r, s, err := ecdsa.Sign(rand.Reader, proofKey, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	if p.accepted(withPrivateKey + "." + base64.RawURLEncoding.EncodeToString(signature)) {
		t.Fatal("a proof with a private key is accepted")
	}
	// no key at all
	if p.accepted(p.proof(jose.ES256, proofKey, nil, "dpop+jwt", nil)) {
		t.Fatal("a proof without a key is accepted")
	}
	// an RSA key that is too short to sign anything today
	weak, err := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // the key that is refused
	if err != nil {
		t.Fatal(err)
	}
	if p.accepted(p.proof(jose.RS256, weak, &weak.PublicKey, "dpop+jwt", nil)) {
		t.Fatal("a proof of a weak key is accepted")
	}
	p.assertNothingRemembered()
}

func TestProofForAnotherRequestIsRefused(t *testing.T) {
	p := newProofs(t)
	// check 8 and 9
	for claim, values := range map[string][]any{"htm": {"GET", "post"},
		"htu": {"https://transmitter.example/status", "https://other.example/streams", "http://transmitter.example/streams", "/streams"}} {
		for _, value := range values {
			if p.accepted(p.of(proofKey, func(claims map[string]any) { claims[claim] = value })) {
				t.Fatalf("%s = %v is accepted", claim, value)
			}
		}
	}
	// check 3: what a proof has to have
	for _, claim := range []string{"jti", "htm", "htu", "iat"} {
		if p.accepted(p.of(proofKey, func(claims map[string]any) { claims[claim] = nil })) {
			t.Fatalf("a proof without %s is accepted", claim)
		}
	}
	p.assertNothingRemembered()
}

func TestProofThatIsTooOldOrFromTheFutureIsRefused(t *testing.T) {
	p := newProofs(t)
	// check 11
	for seconds, accepted := range map[int]bool{-61: false, 61: false, -59: true, 59: true} {
		made := p.clock.Now().Add(time.Duration(seconds) * time.Second).Unix()
		if p.accepted(p.of(proofKey, func(claims map[string]any) { claims["iat"] = made })) != accepted {
			t.Fatalf("made %d seconds from now: accepted = %v", seconds, !accepted)
		}
	}
}

func TestProofIsGoodOnce(t *testing.T) {
	p := newProofs(t)
	proof := p.of(proofKey, nil)
	if !p.accepted(proof) {
		t.Fatal("a good proof is refused")
	}
	// RFC 9449, section 11.1
	if p.accepted(proof) {
		t.Fatal("a proof is accepted twice")
	}
	// also when it is too old to be remembered: it is too old to be accepted then
	p.clock.Advance(120 * time.Second)
	if p.accepted(proof) {
		t.Fatal("a proof is accepted again once it is forgotten")
	}
	// the same jti of another key is another proof
	same := func(claims map[string]any) { claims["jti"] = "the-same-jti" }
	if !p.accepted(p.of(proofKey, same)) || !p.accepted(p.of(otherProofKey, same)) || p.accepted(p.of(proofKey, same)) {
		t.Fatal("a proof is known by its jti and its key")
	}
}

func TestStoreThatIsFullRefusesRatherThanForgets(t *testing.T) {
	p := newProofs(t)
	for range 3 {
		if !p.accepted(p.of(proofKey, nil)) {
			t.Fatal("a good proof is refused")
		}
	}
	if p.accepted(p.of(proofKey, nil)) {
		t.Fatal("a proof is accepted that cannot be remembered")
	}
	// room again once the proofs before are too old to be used
	p.clock.Advance(62 * time.Second)
	if !p.accepted(p.of(proofKey, nil)) || p.store.Size() != 1 {
		t.Fatalf("%d proofs are remembered", p.store.Size())
	}
}

func jktOf(t *testing.T, key *ecdsa.PrivateKey) string {
	t.Helper()
	thumbprint, err := (&jose.JSONWebKey{Key: &key.PublicKey}).Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(thumbprint)
}

// Anybody can make a proof of a key of their own. Where the token says which key it is bound
// to, such a proof is not even remembered, so that the memory of proofs is filled by the
// holders of tokens only.
func TestProofOfAKeyTheTokenIsNotBoundToIsNotRemembered(t *testing.T) {
	p := newProofs(t)
	p.token.Confirmation = map[string]any{"jkt": jktOf(t, proofKey)}
	for range 5 {
		if p.accepted(p.of(otherProofKey, nil)) {
			t.Fatal("a proof of another key is accepted")
		}
	}
	p.assertNothingRemembered()
	if !p.accepted(p.of(proofKey, nil)) {
		t.Fatal("the proof of the key of the token is refused")
	}
}

func TestURLIsComparedAsItIsNormalized(t *testing.T) {
	p := newProofs(t)
	// RFC 3986, section 6.2: scheme and host whatever their case, the default port. RFC
	// 9449, section 4.2: without query and fragment
	for _, htu := range []string{"HTTPS://Transmitter.Example:443/streams", proofURL, proofURL + "?a=b", proofURL + "#top"} {
		p.clock.Advance(62 * time.Second)
		if !p.accepted(p.of(proofKey, func(claims map[string]any) { claims["htu"] = htu })) {
			t.Fatalf("%s is refused", htu)
		}
	}
	// the path is case-sensitive, and another port is another place
	for _, htu := range []string{"https://transmitter.example/Streams", "https://transmitter.example:8443/streams"} {
		if p.accepted(p.of(proofKey, func(claims map[string]any) { claims["htu"] = htu })) {
			t.Fatalf("%s is accepted", htu)
		}
	}
}

func TestProofOfAnRSAKeyIsAcceptedAndReturnedWithItsKeyAndClaims(t *testing.T) {
	p := newProofs(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	proof := p.proof(jose.PS256, key, &key.PublicKey, "dpop+jwt", func(claims map[string]any) { claims["ath"] = "hash" })
	verified := p.verifier.Verify(context.Background(), proof, "POST", proofURL, p.token)
	if verified == nil {
		t.Fatal("the proof of an RSA key is refused")
	}
	if public, ok := verified.JWK.Key.(*rsa.PublicKey); !ok || !public.Equal(&key.PublicKey) {
		t.Fatalf("jwk = %v", verified.JWK.Key)
	}
	if verified.Claims["ath"] != "hash" || verified.Claims["htm"] != "POST" {
		t.Fatalf("claims = %v", verified.Claims)
	}
}

// boundTokens is a source of tokens that are bound to the key of the test.
func boundTokens(t *testing.T) transmitter.AccessTokenSource {
	jkt := jktOf(t, proofKey)
	return tokenSourceFunc(func(_ context.Context, token string, _ transmitter.AuthenticationRequest) (*transmitter.AccessToken, error) {
		return &transmitter.AccessToken{Value: token, ClientID: "ssf-client", Scopes: []string{"ssf.manage"}, OfTheClient: true,
			Confirmation: map[string]any{"jkt": jkt}}, nil
	})
}

type tokenSourceFunc func(ctx context.Context, token string, request transmitter.AuthenticationRequest) (*transmitter.AccessToken, error)

func (f tokenSourceFunc) AccessToken(ctx context.Context, token string, request transmitter.AuthenticationRequest) (*transmitter.AccessToken, error) {
	return f(ctx, token, request)
}

// The whole of it: a token that is bound to a key is accepted with a proof of that key for
// this token and this request, and with nothing less (RFC 9449, section 7.1).
func TestTokenBoundToAKeyIsAcceptedWithAProofOfThatKeyForThatToken(t *testing.T) {
	p := newProofs(t)
	authenticator, err := transmitter.NewAccessTokenAuthenticator(boundTokens(t), transmitter.DefaultOAuth2Settings())
	if err != nil {
		t.Fatal(err)
	}
	// every proof that is good by itself is remembered: more than the three of the other
	// tests
	authenticator.DPoP, err = transmitter.NewJWTDPoPProofVerifier(transmitter.NewInMemoryDPoPProofStore(p.clock.Now, 100), p.clock.Now, 0)
	if err != nil {
		t.Fatal(err)
	}
	ath := thumbprintOf([]byte("bound-token"))
	withToken := func(claims map[string]any) { claims["ath"] = ath }
	authenticated := func(authorization string, proofs ...string) transmitter.AuthenticationResult {
		header := http.Header{"Authorization": {authorization}}
		for _, proof := range proofs {
			header.Add("DPoP", proof)
		}
		return authenticateWith(t, authenticator, header)
	}
	// as a bearer token, without a proof, with a proof of another key, for another token,
	// for no token, and with two proofs
	for name, result := range map[string]transmitter.AuthenticationResult{
		"bearer":      authenticated("Bearer bound-token", p.of(proofKey, withToken)),
		"no proof":    authenticated("DPoP bound-token"),
		"other key":   authenticated("DPoP bound-token", p.of(otherProofKey, withToken)),
		"other token": authenticated("DPoP bound-token", p.of(proofKey, func(claims map[string]any) { claims["ath"] = "other" })),
		"no token":    authenticated("DPoP bound-token", p.of(proofKey, nil)),
		"two proofs":  authenticated("DPoP bound-token", p.of(proofKey, withToken), p.of(proofKey, withToken)),
	} {
		if result.IsAuthenticated() || !result.Refused {
			t.Fatalf("%s: %+v", name, result)
		}
	}
	proof := p.of(proofKey, withToken)
	if result := authenticated("DPoP bound-token", proof); result.Receiver != "ssf-client" {
		t.Fatalf("result = %+v", result)
	}
	// and once
	if authenticated("DPoP bound-token", proof).IsAuthenticated() {
		t.Fatal("a proof is accepted twice")
	}
}

// What else a cnf claim holds next to the thumbprint of the key: a member that is no
// confirmation method is left aside, as Keycloak adds one that names what the thumbprint is
// for; another confirmation method is a binding that is not checked here, and a claim with no
// method that is known is one as well.
func TestMembersOfTheConfirmationThatAreNoMethodAreLeftAsideAndOtherMethodsRefused(t *testing.T) {
	p := newProofs(t)
	jkt := jktOf(t, proofKey)
	ath := thumbprintOf([]byte("bound-token"))
	withToken := func(claims map[string]any) { claims["ath"] = ath }
	bound := func(confirmation map[string]any) func(authorization string, proofs ...string) bool {
		authenticator, err := transmitter.NewAccessTokenAuthenticator(tokenSourceFunc(
			func(_ context.Context, token string, _ transmitter.AuthenticationRequest) (*transmitter.AccessToken, error) {
				return &transmitter.AccessToken{Value: token, ClientID: "ssf-client", Scopes: []string{"ssf.manage"}, OfTheClient: true,
					Confirmation: confirmation}, nil
			}), transmitter.DefaultOAuth2Settings())
		if err != nil {
			t.Fatal(err)
		}
		authenticator.DPoP, err = transmitter.NewJWTDPoPProofVerifier(transmitter.NewInMemoryDPoPProofStore(p.clock.Now, 100), p.clock.Now, 60*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		return func(authorization string, proofs ...string) bool {
			header := http.Header{"Authorization": {authorization}}
			for _, proof := range proofs {
				header.Add("DPoP", proof)
			}
			return authenticateWith(t, authenticator, header).IsAuthenticated()
		}
	}
	// as Keycloak issues it
	keycloak := bound(map[string]any{"jkt": jkt, "kc-jkt-type": "DPoP"})
	if !keycloak("DPoP bound-token", p.of(proofKey, withToken)) {
		t.Fatal("a token of Keycloak with a good proof is refused")
	}
	// and held to its proof as any other
	if keycloak("Bearer bound-token") || keycloak("DPoP bound-token") || keycloak("DPoP bound-token", p.of(otherProofKey, withToken)) {
		t.Fatal("a token of Keycloak is accepted without the proof of its key")
	}
	// bound by another method as well, which nothing checks here (RFC 7800)
	for _, method := range []string{"jwk", "jwe", "kid", "jku", "osc"} {
		if bound(map[string]any{"jkt": jkt, method: "something"})("DPoP bound-token", p.of(proofKey, withToken)) {
			t.Errorf("a token bound by %s as well is accepted", method)
		}
	}
	// and bound by nothing that is known
	unknown := bound(map[string]any{"kc-jkt-type": "DPoP"})
	if unknown("DPoP bound-token", p.of(proofKey, withToken)) || unknown("Bearer bound-token") {
		t.Fatal("a token bound by nothing that is known is accepted")
	}
}

// The URL of a request is compared as it was sent: a tenant whose path has an escaped slash is
// called at a URL with %2F, and the proof names that URL.
func TestProofForAURLWithAnEscapeInItsPathFits(t *testing.T) {
	p := newProofs(t)
	authenticator, err := transmitter.NewAccessTokenAuthenticator(boundTokens(t), transmitter.DefaultOAuth2Settings())
	if err != nil {
		t.Fatal(err)
	}
	authenticator.DPoP = p.verifier
	ath := thumbprintOf([]byte("bound-token"))
	called := "https://transmitter.example/tenants/a%2Fb/streams"
	authenticated := func(htu string) bool {
		proof := p.of(proofKey, func(claims map[string]any) { claims["ath"], claims["htu"] = ath, htu })
		result, err := authenticator.Authenticate(context.Background(), transmitter.AuthenticationRequest{
			Issuer: "https://transmitter.example/tenants/a%2Fb", Method: "POST", URL: mustURL(t, called+"?a=b"),
			Header: http.Header{"Authorization": {"DPoP bound-token"}, "Dpop": {proof}}})
		if err != nil {
			t.Fatal(err)
		}
		return result.IsAuthenticated()
	}
	// not for the URL with the slash, which is another path
	if authenticated("https://transmitter.example/tenants/a/b/streams") {
		t.Fatal("a proof for another path is accepted")
	}
	if !authenticated(called) {
		t.Fatal("the proof for the URL as it was sent is refused")
	}
}
