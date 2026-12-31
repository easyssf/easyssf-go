package transmitter_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/transmitter"
)

// NimbusSsfAccessTokenVerifierTests

const (
	realm     = "https://login.acme.example/realms/main"
	realmKeys = "https://login.acme.example/realms/main/keys"
)

var (
	realmKey = ecKey()
	otherKey = ecKey()
)

// authorizationServer is what the authorization server answers, by URL.
type authorizationServer struct {
	mu      sync.Mutex
	answers map[string]answer
	asked   []string
	// requests are the requests as they were sent, with their bodies
	requests []sentRequest
}

type answer struct {
	status int
	body   string
}

type sentRequest struct {
	method string
	url    string
	header http.Header
	body   string
}

func newAuthorizationServer() *authorizationServer {
	server := &authorizationServer{answers: map[string]answer{}}
	server.put(realmKeys, jwkSetOf("key-1", &realmKey.PublicKey))
	return server
}

func jwkSetOf(kid string, key *ecdsa.PublicKey) string {
	encoded, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key, KeyID: kid, Use: "sig"}}})
	if err != nil {
		panic(err)
	}
	return string(encoded)
}

func (s *authorizationServer) put(location, body string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.answers[location] = answer{status: 200, body: body}
}

func (s *authorizationServer) move(from, to string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.answers[to] = s.answers[from]
	delete(s.answers, from)
}

func (s *authorizationServer) remove(location string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.answers, location)
}

func (s *authorizationServer) askedFor() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.asked...)
}

func (s *authorizationServer) RoundTrip(request *http.Request) (*http.Response, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	body := ""
	if request.Body != nil {
		read, _ := io.ReadAll(request.Body)
		body = string(read)
	}
	s.asked = append(s.asked, request.URL.String())
	s.requests = append(s.requests, sentRequest{method: request.Method, url: request.URL.String(), header: request.Header.Clone(), body: body})
	found, ok := s.answers[request.URL.String()]
	if !ok {
		found = answer{status: 404}
	}
	return &http.Response{StatusCode: found.status, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(bytes.NewBufferString(found.body)), Request: request}, nil
}

func (s *authorizationServer) client() *http.Client { return &http.Client{Transport: s} }

func (s *authorizationServer) verifier(t *testing.T) *transmitter.JWTAccessTokenVerifier {
	t.Helper()
	verifier, err := transmitter.NewJWTAccessTokenVerifier(realm, realmKeys, s.client(), transmitter.DefaultOAuth2Settings())
	if err != nil {
		t.Fatal(err)
	}
	return verifier
}

func realmToken(t *testing.T, key *ecdsa.PrivateKey, typ any, change func(claims map[string]any)) string {
	t.Helper()
	claims := accessTokenClaims(realm)
	if change != nil {
		change(claims)
	}
	return signedJWT(t, jose.ES256, key, map[jose.HeaderKey]any{"kid": "key-1", jose.HeaderType: typ}, claims)
}

func verified(t *testing.T, verifier transmitter.AccessTokenVerifier, token string) ssf.Claims {
	t.Helper()
	claims, err := verifier.Verify(context.Background(), token)
	if err != nil {
		t.Fatal(err)
	}
	return claims
}

func metadataOf(issuer, jwksURI string) string {
	metadata := map[string]any{"issuer": issuer}
	if jwksURI != "" {
		metadata["jwks_uri"] = jwksURI
	}
	encoded, _ := json.Marshal(metadata)
	return string(encoded)
}

func TestTokenThatIsNotSignedWithAKeyOfTheIssuerIsRefused(t *testing.T) {
	verifier := newAuthorizationServer().verifier(t)
	for _, token := range []string{realmToken(t, otherKey, "at+jwt", nil), "not-a-jwt", "", "a.b.c"} {
		if verified(t, verifier, token) != nil {
			t.Fatalf("%q is accepted", token)
		}
	}
}

func TestTokenWithoutASignatureOrWithASymmetricOneIsRefused(t *testing.T) {
	verifier := newAuthorizationServer().verifier(t)
	payload, _ := json.Marshal(accessTokenClaims(realm))
	encoded := base64.RawURLEncoding.EncodeToString(payload)
	plain := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`)) + "." + encoded + "."
	if verified(t, verifier, plain) != nil {
		t.Fatal("a token without a signature is accepted")
	}
	// signed with the public key as a secret, the confusion of algorithms
	secret, err := x509.MarshalPKIXPublicKey(&realmKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	symmetric := signedJWT(t, jose.HS256, secret, map[jose.HeaderKey]any{"kid": "key-1"}, accessTokenClaims(realm))
	if verified(t, verifier, symmetric) != nil {
		t.Fatal("a token with a symmetric signature is accepted")
	}
}

func TestTokenOfAnotherIssuerIsRefused(t *testing.T) {
	verifier := newAuthorizationServer().verifier(t)
	if verified(t, verifier, realmToken(t, realmKey, "at+jwt", func(claims map[string]any) { claims["iss"] = "https://login.evil.example" })) != nil {
		t.Fatal("a token of another issuer is accepted")
	}
	if verified(t, verifier, realmToken(t, realmKey, "at+jwt", func(claims map[string]any) { claims["iss"] = nil })) != nil {
		t.Fatal("a token without an issuer is accepted")
	}
}

func TestTokenThatHasExpiredOrNeverDoesIsRefused(t *testing.T) {
	verifier := newAuthorizationServer().verifier(t)
	for name, change := range map[string]func(claims map[string]any){
		"expired":       func(claims map[string]any) { claims["exp"] = time.Now().Add(-10 * time.Minute).Unix() },
		"no expiry":     func(claims map[string]any) { claims["exp"] = nil },
		"odd expiry":    func(claims map[string]any) { claims["exp"] = "tomorrow" },
		"not yet valid": func(claims map[string]any) { claims["nbf"] = time.Now().Add(10 * time.Minute).Unix() },
	} {
		if verified(t, verifier, realmToken(t, realmKey, "at+jwt", change)) != nil {
			t.Fatalf("%s: accepted", name)
		}
	}
}

func TestJWTThatIsNoAccessTokenByItsTypeIsRefused(t *testing.T) {
	verifier := newAuthorizationServer().verifier(t)
	// RFC 9068, section 4: a JWT of another kind, a DPoP proof or a SET, is no token
	for _, typ := range []string{"dpop+jwt", "secevent+jwt"} {
		if verified(t, verifier, realmToken(t, realmKey, typ, nil)) != nil {
			t.Fatalf("%s is accepted", typ)
		}
	}
}

func TestKeysThatCannotBeReadAreNotTheFaultOfTheToken(t *testing.T) {
	server := newAuthorizationServer()
	server.answers[realmKeys] = answer{status: 503}
	verifier := server.verifier(t)
	if claims, err := verifier.Verify(context.Background(), realmToken(t, realmKey, "at+jwt", nil)); err == nil || claims != nil {
		t.Fatalf("claims = %v, err = %v", claims, err)
	}
	// nor is what is no JWK Set
	server.put(realmKeys, "<html>")
	if _, err := verifier.Verify(context.Background(), realmToken(t, realmKey, "at+jwt", nil)); err == nil {
		t.Fatal("no error for keys that are none")
	}
}

// A token that names a key nobody knows has the keys read again, once in a while only. Such
// tokens are what anybody can send: they are bad tokens, and the receivers of the issuer are
// known all the same.
func TestTokensWithKeysNobodyKnowsDoNotKeepTheReceiversOfTheirIssuerOut(t *testing.T) {
	server := newAuthorizationServer()
	verifier := server.verifier(t)
	authenticator, err := transmitter.NewIssuerAuthenticator(map[transmitter.OAuth2Client]string{{Issuer: realm, ClientID: "ssf-client"}: "acme"},
		func(context.Context, string) (transmitter.AccessTokenVerifier, error) { return verifier, nil }, transmitter.DefaultOAuth2Settings())
	if err != nil {
		t.Fatal(err)
	}
	for _, kid := range []string{"unknown-0", "unknown-1", "unknown-2"} {
		token := signedJWT(t, jose.ES256, ecKey(), map[jose.HeaderKey]any{"kid": kid, jose.HeaderType: "at+jwt"}, accessTokenClaims(realm))
		if verified(t, verifier, token) != nil {
			t.Fatalf("%s is accepted", kid)
		}
		assertRefusedToken(t, authenticator, token)
	}
	if receiver := authenticateBearer(t, authenticator, realmToken(t, realmKey, "at+jwt", nil)).Receiver; receiver != "acme" {
		t.Fatalf("receiver = %q", receiver)
	}
	// and the keys were not read for every one of them
	if asked := server.askedFor(); len(asked) >= 4 {
		t.Fatalf("asked %v", asked)
	}
}

// Authorization servers rotate their keys: a token with a key that is not among the ones that
// were read has them read again, a while after they were read.
func TestKeysAreReadAgainForAKeyThatIsNew(t *testing.T) {
	server := newAuthorizationServer()
	verifier := server.verifier(t)
	clock := newTestClock()
	verifier.Clock = clock.Now
	current := func(key *ecdsa.PrivateKey, kid string) string {
		claims := accessTokenClaims(realm)
		claims["exp"] = clock.Now().Add(5 * time.Minute).Unix()
		return signedJWT(t, jose.ES256, key, map[jose.HeaderKey]any{"kid": kid}, claims)
	}
	if verified(t, verifier, current(realmKey, "key-1")) == nil {
		t.Fatal("a good token is refused")
	}
	rotated := ecKey()
	server.put(realmKeys, jwkSetOf("key-2", &rotated.PublicKey))
	if verified(t, verifier, current(rotated, "key-2")) != nil {
		t.Fatal("the keys were read again at once")
	}
	clock.Advance(31 * time.Second)
	if verified(t, verifier, current(rotated, "key-2")) == nil {
		t.Fatal("the keys were not read again")
	}
	if verified(t, verifier, current(realmKey, "key-1")) != nil {
		t.Fatal("a key that is gone is still accepted")
	}
	if asked := server.askedFor(); len(asked) != 2 {
		t.Fatalf("asked %v", asked)
	}
}

func TestKeysAreReadFromHTTPSOrFromThisMachineOnly(t *testing.T) {
	server := newAuthorizationServer()
	defaults := transmitter.DefaultOAuth2Settings()
	if _, err := transmitter.NewJWTAccessTokenVerifier(realm, "http://login.acme.example/keys", server.client(), defaults); err == nil {
		t.Fatal("keys are read over http")
	}
	if _, err := transmitter.NewJWTAccessTokenVerifierOfIssuer(context.Background(), "http://login.acme.example", server.client(), defaults); err == nil {
		t.Fatal("metadata is read over http")
	}
	// and from where it is allowed for development
	development := transmitter.DefaultOAuth2Settings()
	development.InsecureURLPatterns = []string{"http://keycloak:8080/*"}
	if _, err := transmitter.NewJWTAccessTokenVerifier("http://keycloak:8080/realms/main", "http://keycloak:8080/realms/main/keys", server.client(), development); err != nil {
		t.Fatal(err)
	}
	if _, err := transmitter.NewJWTAccessTokenVerifier(realm, "http://login.acme.example/keys", server.client(), development); err == nil {
		t.Fatal("keys are read over http from a host that is not named")
	}
	_, err := transmitter.JWTAccessTokenVerifiers(server.client(), development, nil)(context.Background(), "http://keycloak:8080/realms/main")
	if err == nil || !strings.Contains(err.Error(), "could not be read") {
		t.Fatalf("err = %v", err)
	}
	if _, err := transmitter.NewJWTAccessTokenVerifier("http://localhost:8080/realms/main", "http://localhost:8080/realms/main/keys", server.client(), defaults); err != nil {
		t.Fatal(err)
	}
}

// RFC 8414, section 3 puts the metadata at the root of the host, which is another URL than the
// issuer: what allows the issuer for development does not allow it by that.
func TestMetadataIsReadFromURLsThatAreAllowedOnly(t *testing.T) {
	server := newAuthorizationServer()
	ctx := context.Background()
	issuer := "http://keycloak:8080/realms/main"
	realms := transmitter.DefaultOAuth2Settings()
	realms.InsecureURLPatterns = []string{"http://keycloak:8080/realms/*"}
	if _, err := transmitter.AuthorizationServerJWKSetURI(ctx, issuer, server.client(), realms); err == nil || !strings.Contains(err.Error(), "could not be read") {
		t.Fatalf("err = %v", err)
	}
	if asked := server.askedFor(); len(asked) != 1 || asked[0] != issuer+"/.well-known/openid-configuration" {
		t.Fatalf("asked %v", asked)
	}
	// nor are the keys read from wherever the metadata says
	server.put(issuer+"/.well-known/openid-configuration", metadataOf(issuer, "http://keycloak:8080/keys"))
	if _, err := transmitter.AuthorizationServerJWKSetURI(ctx, issuer, server.client(), realms); err == nil || !strings.Contains(err.Error(), "jwks_uri") {
		t.Fatalf("err = %v", err)
	}
	server.put(issuer+"/.well-known/openid-configuration", metadataOf(issuer, issuer+"/keys"))
	if keys, err := transmitter.AuthorizationServerJWKSetURI(ctx, issuer, server.client(), realms); err != nil || keys != issuer+"/keys" {
		t.Fatalf("keys = %q, err = %v", keys, err)
	}
	// an issuer without a path does not fit a pattern its metadata fits: it is the metadata
	// that is called
	host := transmitter.DefaultOAuth2Settings()
	host.InsecureURLPatterns = []string{"http://keycloak:8080/*"}
	server.put("http://keycloak:8080/.well-known/openid-configuration", metadataOf("http://keycloak:8080", "http://keycloak:8080/keys"))
	if _, err := transmitter.NewJWTAccessTokenVerifierOfIssuer(ctx, "http://keycloak:8080", server.client(), host); err != nil {
		t.Fatal(err)
	}
	for candidate, readable := range map[string]bool{"http://keycloak:8080": true, "http://other:8080": false, "not a url": false, "": false} {
		if transmitter.AuthorizationServerMetadataMayBeRead(candidate, host) != readable {
			t.Errorf("%q: may be read = %v", candidate, !readable)
		}
	}
}

// SsfOAuth2ReceiversTests: metadataDiscoveryRequiresAnIssuerWithAHost and
// metadataDiscoveryRequiresAnIssuerWithoutQueryAndFragment
func TestMetadataDiscoveryRequiresAnIssuerWithAHostAndWithoutQueryAndFragment(t *testing.T) {
	for issuer, lacks := range map[string]string{"https:/login.example/realm": "host", "https:login.example": "host", "urn:example:issuer": "https",
		"https://login.example/realm?tenant=a": "query", "https://login.example/realm#a": "fragment", "https://login.example/realm?": "query"} {
		if _, err := transmitter.CheckAuthorizationServerIssuer(issuer); err == nil || !strings.Contains(err.Error(), lacks) {
			t.Errorf("%s: %v", issuer, err)
		}
		if transmitter.AuthorizationServerMetadataMayBeRead(issuer, transmitter.DefaultOAuth2Settings()) {
			t.Errorf("%s: its metadata may be read", issuer)
		}
	}
	if _, err := transmitter.CheckAuthorizationServerIssuer(realm); err != nil {
		t.Fatal(err)
	}
}

func TestGoodTokenIsVerifiedAndItsClaimsAreReturned(t *testing.T) {
	server := newAuthorizationServer()
	verifier := server.verifier(t)
	claims := verified(t, verifier, realmToken(t, realmKey, "at+jwt", nil))
	if claims["iss"] != realm || claims["client_id"] != "ssf-client" || claims["scope"] != "ssf.manage" || claims["aud"] == nil || claims["exp"] == nil {
		t.Fatalf("claims = %v", claims)
	}
	// RFC 9068 names at+jwt; authorization servers that are older say JWT or nothing. RFC
	// 9068, section 4 has the type with its media type written out as well
	for _, typ := range []any{"JWT", nil, "application/at+jwt"} {
		if verified(t, verifier, realmToken(t, realmKey, typ, nil)) == nil {
			t.Fatalf("the type %v is refused", typ)
		}
	}
	// the keys are kept
	if asked := server.askedFor(); len(asked) != 1 || asked[0] != realmKeys {
		t.Fatalf("asked %v", asked)
	}
}

func TestKeysAreFoundThroughTheMetadataOfTheIssuer(t *testing.T) {
	server := newAuthorizationServer()
	ctx := context.Background()
	defaults := transmitter.DefaultOAuth2Settings()
	oidc := realm + "/.well-known/openid-configuration"
	oauth := "https://login.acme.example/.well-known/oauth-authorization-server/realms/main"
	ofIssuer := func() (*transmitter.JWTAccessTokenVerifier, error) {
		return transmitter.NewJWTAccessTokenVerifierOfIssuer(ctx, realm, server.client(), defaults)
	}
	// RFC 8414, section 3.3: the metadata has to be of the issuer that was asked for
	server.put(oidc, metadataOf("https://login.evil.example", realmKeys))
	// what the other side says it is is not quoted
	if _, err := ofIssuer(); err == nil || !strings.Contains(err.Error(), "is of another issuer") || strings.Contains(err.Error(), "login.evil.example") {
		t.Fatalf("err = %v", err)
	}
	server.put(oidc, metadataOf(realm, ""))
	if _, err := ofIssuer(); err == nil || !strings.Contains(err.Error(), "jwks_uri") {
		t.Fatalf("err = %v", err)
	}
	server.put(oidc, metadataOf(realm, "http://login.acme.example/keys"))
	if _, err := ofIssuer(); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("err = %v", err)
	}
	server.remove(oidc)
	if _, err := ofIssuer(); err == nil || !strings.Contains(err.Error(), "could not be read") {
		t.Fatalf("err = %v", err)
	}
	// OpenID Connect Discovery 1.0, section 4
	server.put(oidc, metadataOf(realm, realmKeys))
	token := realmToken(t, realmKey, "at+jwt", nil)
	accepts := func(verifier transmitter.AccessTokenVerifier, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		if verified(t, verifier, token) == nil {
			t.Fatal("a good token is refused")
		}
	}
	accepts(ofIssuer())
	// what an integration asks for, with a JWK Set URI or without
	accepts(transmitter.JWTAccessTokenVerifiers(server.client(), defaults, nil)(ctx, realm))
	accepts(transmitter.JWTAccessTokenVerifiers(server.client(), defaults, map[string]string{realm: " "})(ctx, realm))
	server.remove(oidc)
	accepts(transmitter.JWTAccessTokenVerifiers(server.client(), defaults, map[string]string{realm: realmKeys})(ctx, realm))
	server.put(oidc, metadataOf(realm, realmKeys))
	// and RFC 8414, section 3, where there is no such document
	server.move(oidc, oauth)
	accepts(ofIssuer())
	// or the OpenID document where RFC 8414, section 5 has an issuer with a path put it
	server.move(oauth, "https://login.acme.example/.well-known/openid-configuration/realms/main")
	accepts(ofIssuer())
}

// A transport of the application that fails says whatever it says, the URL it called for
// instance. The keys could not be read, and why is said by its type.
func TestJWKSTransportFailureKeepsTheEndpointOutOfTheMessage(t *testing.T) {
	failing := &http.Client{Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		return nil, errors.New("GET failed for " + r.URL.String())
	})}
	verifier, err := transmitter.NewJWTAccessTokenVerifier(realm, realmKeys+"?key=transmitter-secret", failing, transmitter.DefaultOAuth2Settings())
	if err != nil {
		t.Fatal(err)
	}
	_, err = verifier.Verify(context.Background(), realmToken(t, realmKey, "at+jwt", nil))
	if err == nil || err.Error() != "the keys of the issuer could not be read: no response was received: *errors.errorString" {
		t.Fatalf("%v", err)
	}
}
