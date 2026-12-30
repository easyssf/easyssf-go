package transmitter_test

import (
	"context"
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/transmitter"
)

// IntrospectionSsfReceiverAuthenticatorTests

const (
	introspectionEndpoint = acmeAS + "/oauth2/introspect"
	longSecret            = "a-secret-of-thirty-two-bytes-or-more"
)

// introspected is what the authorization server knows: the answer for each token.
type introspected struct {
	t        *testing.T
	tokens   map[string]ssf.Claims
	asked    []string
	clock    *testClock
	settings transmitter.OAuth2Settings
}

func newIntrospected(t *testing.T) *introspected {
	return &introspected{t: t, tokens: map[string]ssf.Claims{}, clock: newTestClock(), settings: transmitter.DefaultOAuth2Settings()}
}

// authenticator is one with the settings as they are now.
func (i *introspected) authenticator() *transmitter.AccessTokenAuthenticator {
	i.t.Helper()
	tokens, err := transmitter.NewIntrospectedTokens(acmeAS, map[string]string{"ssf-client": "acme"},
		transmitter.TokenIntrospectorFunc(func(_ context.Context, token string) (ssf.Claims, error) {
			i.asked = append(i.asked, token)
			if claims, known := i.tokens[token]; known {
				return claims, nil
			}
			// RFC 7662, section 2.2: a token that is not known is not active
			return ssf.Claims{"active": false}, nil
		}), i.settings)
	if err != nil {
		i.t.Fatal(err)
	}
	tokens.Clock = i.clock.Now
	authenticator, err := transmitter.NewAccessTokenAuthenticator(tokens, i.settings)
	if err != nil {
		i.t.Fatal(err)
	}
	return authenticator
}

// issue is the answer for an access token of a client that got it for itself, for the
// transmitter and with the scope to manage streams, changed by the test.
func (i *introspected) issue(token string, change func(claims ssf.Claims)) {
	claims := ssf.Claims{"active": true, "client_id": "ssf-client", "sub": "ssf-client", "aud": oauthTransmitter, "scope": "ssf.manage",
		"exp": i.clock.Now().Unix() + 300}
	if change != nil {
		change(claims)
	}
	i.tokens[token] = claims
}

func (i *introspected) assertRefused(token string) {
	i.t.Helper()
	assertRefusedToken(i.t, i.authenticator(), token)
}

func TestTokenTheAuthorizationServerDoesNotKnowIsRefused(t *testing.T) {
	i := newIntrospected(t)
	i.assertRefused("unknown")
	if len(i.asked) != 1 || i.asked[0] != "unknown" {
		t.Fatalf("asked %v", i.asked)
	}
}

func TestTokenThatIsNotActiveIsRefused(t *testing.T) {
	i := newIntrospected(t)
	i.issue("revoked", func(claims ssf.Claims) { claims["active"] = false })
	i.assertRefused("revoked")
	// active is a boolean, RFC 7662, section 2.2
	i.issue("odd", func(claims ssf.Claims) { claims["active"] = "true" })
	i.assertRefused("odd")
	i.issue("silent", func(claims ssf.Claims) { delete(claims, "active") })
	i.assertRefused("silent")
}

func TestTokenIsRefusedWhenTheAuthorizationServerDoesNotAnswer(t *testing.T) {
	down, err := transmitter.NewIntrospectionAuthenticator(acmeAS, map[string]string{"ssf-client": "acme"},
		transmitter.TokenIntrospectorFunc(func(context.Context, string) (ssf.Claims, error) { return nil, errors.New("connection refused") }),
		transmitter.DefaultOAuth2Settings())
	if err != nil {
		t.Fatal(err)
	}
	assertRefusedToken(t, down, "opaque")
}

func TestExpiredAndNotYetValidTokensAreRefusedWhateverActiveSays(t *testing.T) {
	i := newIntrospected(t)
	now := i.clock.Now().Unix()
	i.issue("expired", func(claims ssf.Claims) { claims["exp"] = now })
	i.assertRefused("expired")
	i.issue("early", func(claims ssf.Claims) { claims["nbf"] = now + 60 })
	i.assertRefused("early")
	i.issue("unreadable", func(claims ssf.Claims) { claims["exp"] = "tomorrow" })
	i.assertRefused("unreadable")
}

func TestIntrospectedTokenThatIsNotForTheTransmitterIsRefused(t *testing.T) {
	i := newIntrospected(t)
	i.issue("other-api", func(claims ssf.Claims) { claims["aud"] = "https://api.acme.example" })
	i.assertRefused("other-api")
	i.issue("no-audience", func(claims ssf.Claims) { delete(claims, "aud") })
	i.assertRefused("no-audience")
	// unless that audience is one the transmitter is known by
	i.settings.Audiences = []string{"https://api.acme.example"}
	if !authenticateBearer(t, i.authenticator(), "other-api").IsAuthenticated() {
		t.Fatal("a token for an audience of the transmitter is refused")
	}
}

func TestIntrospectedTokenOfAClientThatIsNoReceiverIsRefused(t *testing.T) {
	i := newIntrospected(t)
	i.issue("another", func(claims ssf.Claims) { claims["client_id"], claims["sub"] = "another-client", "another-client" })
	i.assertRefused("another")
	i.issue("nobody", func(claims ssf.Claims) { delete(claims, "client_id") })
	i.assertRefused("nobody")
}

func TestIntrospectedTokenAUserGotForTheClientIsRefusedUnlessThatIsAllowed(t *testing.T) {
	i := newIntrospected(t)
	i.issue("of-alice", func(claims ssf.Claims) { claims["sub"] = "alice" })
	i.assertRefused("of-alice")
	i.settings.ClientCredentialsOnly = false
	if receiver := authenticateBearer(t, i.authenticator(), "of-alice").Receiver; receiver != "acme" {
		t.Fatalf("receiver = %q", receiver)
	}
}

func TestResponseOfAnotherIssuerIsRefused(t *testing.T) {
	i := newIntrospected(t)
	i.issue("elsewhere", func(claims ssf.Claims) { claims["iss"] = "https://login.evil.example" })
	i.assertRefused("elsewhere")
	i.issue("here", func(claims ssf.Claims) { claims["iss"] = acmeAS })
	if !authenticateBearer(t, i.authenticator(), "here").IsAuthenticated() {
		t.Fatal("the response of the issuer is refused")
	}
}

func TestJWTOfAnotherIssuerIsNotShownToTheAuthorizationServer(t *testing.T) {
	i := newIntrospected(t)
	jwt := func(issuer string) string {
		return signedJWT(t, jose.HS256, make([]byte, 32), nil, map[string]any{"iss": issuer})
	}
	// RFC 7662, section 4
	i.assertRefused(jwt("https://login.globex.example"))
	if len(i.asked) != 0 {
		t.Fatalf("asked %v", i.asked)
	}
	// its own JWT is asked about like every token
	own := jwt(acmeAS)
	i.issue(own, nil)
	if receiver := authenticateBearer(t, i.authenticator(), own).Receiver; receiver != "acme" {
		t.Fatalf("receiver = %q", receiver)
	}
}

func TestTokenBoundToAKeyIsRefusedAsABearerToken(t *testing.T) {
	i := newIntrospected(t)
	i.issue("bound", func(claims ssf.Claims) {
		claims["cnf"] = map[string]any{"jkt": "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"}
	})
	i.assertRefused("bound")
}

func TestOpaqueTokenOfAReceiverIsAccepted(t *testing.T) {
	i := newIntrospected(t)
	i.issue("opaque", nil)
	if result := authenticateBearer(t, i.authenticator(), "opaque"); result.Receiver != "acme" || result.Access != transmitter.AccessManage {
		t.Fatalf("result = %+v", result)
	}
	// aud as an array, the scope to read, and Keycloak's way to say whose token it is
	i.issue("keycloak", func(claims ssf.Claims) {
		claims["aud"] = []any{"account", oauthTransmitter}
		claims["scope"] = "profile ssf.read"
		claims["sub"] = "6f1c0d5e-service-account"
		claims["username"] = "service-account-ssf-client"
		delete(claims, "client_id")
		claims["azp"] = "ssf-client"
	})
	i.assertRefused("keycloak")
	i.settings.ClientTokenClaims = map[string]string{"username": "service-account-{client_id:lowercase}"}
	if access := authenticateBearer(t, i.authenticator(), "keycloak").Access; access != transmitter.AccessRead {
		t.Fatalf("access = %v", access)
	}
}

func TestEveryRequestAsksUnlessAnswersAreKept(t *testing.T) {
	i := newIntrospected(t)
	authenticator := i.authenticator()
	i.issue("opaque", nil)
	authenticateBearer(t, authenticator, "opaque")
	authenticateBearer(t, authenticator, "opaque")
	if len(i.asked) != 2 {
		t.Fatalf("asked %v", i.asked)
	}
	// revoked: refused with the next request
	delete(i.tokens, "opaque")
	assertRefusedToken(t, authenticator, "opaque")
}

func TestKeptAnswerIsUsedForItsTimeAndNotBeyondTheExpiryOfTheToken(t *testing.T) {
	i := newIntrospected(t)
	i.settings.IntrospectionCacheDuration = 30 * time.Second
	authenticator := i.authenticator()
	i.issue("opaque", nil)
	i.issue("short", func(claims ssf.Claims) { claims["exp"] = i.clock.Now().Unix() + 10 })
	authenticateBearer(t, authenticator, "opaque")
	authenticateBearer(t, authenticator, "short")
	clear(i.tokens)
	i.clock.Advance(9 * time.Second)
	if !authenticateBearer(t, authenticator, "opaque").IsAuthenticated() || !authenticateBearer(t, authenticator, "short").IsAuthenticated() {
		t.Fatal("a kept answer is not used")
	}
	if len(i.asked) != 2 {
		t.Fatalf("asked %v", i.asked)
	}
	// the token expired before the answer would have
	i.clock.Advance(time.Second)
	assertRefusedToken(t, authenticator, "short")
	if !authenticateBearer(t, authenticator, "opaque").IsAuthenticated() {
		t.Fatal("a kept answer is not used for its time")
	}
	// and a revoked one is asked about again when its answer is not kept any longer
	i.clock.Advance(20 * time.Second)
	assertRefusedToken(t, authenticator, "opaque")
}

func TestRefusalIsNotKept(t *testing.T) {
	i := newIntrospected(t)
	i.settings.IntrospectionCacheDuration = 30 * time.Second
	authenticator := i.authenticator()
	assertRefusedToken(t, authenticator, "opaque")
	i.issue("opaque", nil)
	if !authenticateBearer(t, authenticator, "opaque").IsAuthenticated() {
		t.Fatal("a refusal is kept")
	}
}

func introspecting(server *authorizationServer) *authorizationServer {
	server.put(introspectionEndpoint, `{"active":true,"client_id":"ssf-client","exp":4102444800}`)
	return server
}

func introspector(t *testing.T, server *authorizationServer, secret string, options transmitter.IntrospectorOptions) *transmitter.HTTPTokenIntrospector {
	t.Helper()
	options.Client = server.client()
	introspector, err := transmitter.NewHTTPTokenIntrospector(introspectionEndpoint, "transmitter", secret, transmitter.DefaultOAuth2Settings(), options)
	if err != nil {
		t.Fatal(err)
	}
	return introspector
}

func TestFaultOfTheIntrospectionEndpointIsNoAnswer(t *testing.T) {
	server := newAuthorizationServer()
	server.answers[introspectionEndpoint] = answer{status: 401, body: `{"active":true}`}
	_, err := introspector(t, server, "wrong", transmitter.IntrospectorOptions{}).Introspect(context.Background(), "opaque")
	if err == nil || !strings.Contains(err.Error(), "401") || strings.Contains(err.Error(), "wrong") {
		t.Fatalf("err = %v", err)
	}
	server.put(introspectionEndpoint, "<html>")
	if _, err := introspector(t, server, "secret", transmitter.IntrospectorOptions{}).Introspect(context.Background(), "opaque"); err == nil {
		t.Fatal("an answer that is no JSON is an answer")
	}
}

func TestIntrospectionEndpointIsCalledWithTLSOrOnThisMachineOnly(t *testing.T) {
	defaults := transmitter.DefaultOAuth2Settings()
	for endpoint, allowed := range map[string]bool{"http://login.acme.example/introspect": false, "http://localhost:8080/introspect": true,
		introspectionEndpoint: true, "/introspect": false} {
		_, err := transmitter.NewHTTPTokenIntrospector(endpoint, "transmitter", "secret", defaults, transmitter.IntrospectorOptions{})
		if (err == nil) != allowed {
			t.Errorf("%s: %v", endpoint, err)
		}
	}
	for _, credentials := range [][2]string{{"", "secret"}, {"transmitter", " "}} {
		if _, err := transmitter.NewHTTPTokenIntrospector(introspectionEndpoint, credentials[0], credentials[1], defaults, transmitter.IntrospectorOptions{}); err == nil {
			t.Errorf("%q is a client with a secret", credentials)
		}
	}
}

func TestClientAssertionNeedsASecretThatIsLongEnoughAndAnAudience(t *testing.T) {
	defaults := transmitter.DefaultOAuth2Settings()
	// RFC 7518, section 3.2
	_, err := transmitter.NewHTTPTokenIntrospector(introspectionEndpoint, "transmitter", "short", defaults,
		transmitter.IntrospectorOptions{Authentication: transmitter.ClientSecretJWT, Audience: acmeAS})
	if err == nil || strings.Contains(err.Error(), "short") {
		t.Fatalf("err = %v", err)
	}
	if _, err := transmitter.NewHTTPTokenIntrospector(introspectionEndpoint, "transmitter", longSecret, defaults,
		transmitter.IntrospectorOptions{Authentication: transmitter.ClientSecretJWT}); err == nil {
		t.Fatal("a client assertion without an audience")
	}
	if _, err := transmitter.NewHTTPTokenIntrospector(introspectionEndpoint, "transmitter", longSecret, defaults,
		transmitter.IntrospectorOptions{Authentication: "private_key_jwt"}); err == nil {
		t.Fatal("a client authentication that is not known")
	}
	if transmitter.ClientAuthenticationNamed("private_key_jwt") != "" || transmitter.ClientAuthenticationNamed("CLIENT_SECRET_POST") != transmitter.ClientSecretPost {
		t.Fatal("the client authentication by its name")
	}
}

func TestIntrospectionEndpointIsCalledAsRFC7662HasIt(t *testing.T) {
	server := introspecting(newAuthorizationServer())
	claims, err := introspector(t, server, "s3cr&t:", transmitter.IntrospectorOptions{}).Introspect(context.Background(), "a+b/c=")
	if err != nil || claims["active"] != true || claims["client_id"] != "ssf-client" {
		t.Fatalf("claims = %v, err = %v", claims, err)
	}
	request := server.requests[0]
	if request.method != "POST" || request.url != introspectionEndpoint {
		t.Fatalf("%s %s", request.method, request.url)
	}
	// RFC 7662, section 2.1: the token as a form parameter
	if request.body != "token=a%2Bb%2Fc%3D&token_type_hint=access_token" || request.header.Get("Content-Type") != "application/x-www-form-urlencoded" {
		t.Fatalf("%s: %s", request.header.Get("Content-Type"), request.body)
	}
	// RFC 6749, section 2.3.1: identifier and secret form-encoded, then Basic
	if request.header.Get("Authorization") != "Basic "+base64.StdEncoding.EncodeToString([]byte("transmitter:s3cr%26t%3A")) {
		t.Fatal(request.header.Get("Authorization"))
	}
}

func TestClientAuthenticatesWithItsSecretInTheFormWhereThatIsItsWay(t *testing.T) {
	server := introspecting(newAuthorizationServer())
	if _, err := introspector(t, server, "s3cr&t:", transmitter.IntrospectorOptions{Authentication: transmitter.ClientSecretPost}).
		Introspect(context.Background(), "opaque"); err != nil {
		t.Fatal(err)
	}
	request := server.requests[0]
	if request.body != "token=opaque&token_type_hint=access_token&client_id=transmitter&client_secret=s3cr%26t%3A" {
		t.Fatal(request.body)
	}
	if request.header.Get("Authorization") != "" {
		t.Fatal("the secret is sent twice")
	}
}

func TestClientAuthenticatesWithAnAssertionSignedWithItsSecretWhereThatIsItsWay(t *testing.T) {
	server := introspecting(newAuthorizationServer())
	clock := newTestClock()
	introspector := introspector(t, server, longSecret, transmitter.IntrospectorOptions{Authentication: transmitter.ClientSecretJWT, Audience: acmeAS,
		Clock: clock.Now})
	for range 2 {
		if _, err := introspector.Introspect(context.Background(), "opaque"); err != nil {
			t.Fatal(err)
		}
	}
	request := server.requests[0]
	// the secret signs and is not sent
	if request.header.Get("Authorization") != "" || strings.Contains(request.body, longSecret) || strings.Contains(request.body, "client_secret=") {
		t.Fatal(request.body)
	}
	assertion := func(request sentRequest) ssf.Claims {
		form, err := url.ParseQuery(request.body)
		if err != nil {
			t.Fatal(err)
		}
		if form.Get("token") != "opaque" || form.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
			t.Fatal(request.body)
		}
		jws, err := jose.ParseSignedCompact(form.Get("client_assertion"), []jose.SignatureAlgorithm{jose.HS256})
		if err != nil {
			t.Fatal(err)
		}
		payload, err := jws.Verify([]byte(longSecret))
		if err != nil {
			t.Fatal(err)
		}
		claims, err := ssf.ParseClaims(payload)
		if err != nil {
			t.Fatal(err)
		}
		return claims
	}
	// RFC 7523, section 3
	claims := assertion(request)
	expiry, _ := ssf.Int64(claims["exp"])
	if claims["iss"] != "transmitter" || claims["sub"] != "transmitter" || claims["aud"] != acmeAS || expiry != clock.Now().Unix()+60 {
		t.Fatalf("claims = %v", claims)
	}
	// for one use
	if jti, _ := claims["jti"].(string); jti == "" || jti == assertion(server.requests[1])["jti"] {
		t.Fatalf("jti = %q", jti)
	}
}

// What comes of it: a receiver that is known by what its authorization server says of its
// token manages its streams at the endpoints of the transmitter.
func TestReceiverWithAnIntrospectedTokenManagesItsStreams(t *testing.T) {
	i := newIntrospected(t)
	i.issue("opaque", func(claims ssf.Claims) { claims["aud"] = issuer })
	i.issue("reader", func(claims ssf.Claims) { claims["aud"], claims["scope"] = issuer, "ssf.read" })
	i.issue("profile", func(claims ssf.Claims) { claims["aud"], claims["scope"] = issuer, "profile" })
	f := newFixture(t)
	endpoints, err := transmitter.NewEndpointsOf(f.transmitter, i.authenticator())
	if err != nil {
		t.Fatal(err)
	}
	call := func(method, target, authorization string, body any) response {
		return callHandler(t, endpoints, method, issuer+target, authorization, body)
	}
	created := call("POST", "/streams", "Bearer opaque", ssf.Claims{"delivery": ssf.Claims{"method": ssf.PollURI}})
	if created.status != 201 {
		t.Fatalf("%d %s", created.status, created.body)
	}
	streamID := ssf.StringMember(created.json(t), "stream_id")
	if answer := call("GET", "/streams?stream_id="+streamID, "Bearer reader", nil); answer.status != 200 {
		t.Fatalf("%d %s", answer.status, answer.body)
	}
	// reading is not managing, a token for something else is for nothing here, and a token
	// nobody knows is none
	for token, status := range map[string]int{"reader": 403, "profile": 403, "unknown": 401} {
		if answer := call("DELETE", "/streams?stream_id="+streamID, "Bearer "+token, nil); answer.status != status {
			t.Fatalf("%s: %d %s", token, answer.status, answer.body)
		}
	}
	if answer := call("DELETE", "/streams?stream_id="+streamID, "Bearer opaque", nil); answer.status != 204 {
		t.Fatalf("%d %s", answer.status, answer.body)
	}
}
