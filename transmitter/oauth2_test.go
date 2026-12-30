package transmitter_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/transmitter"
)

const (
	oauthTransmitter = "https://transmitter.example"
	acmeAS           = "https://login.acme.example"
	globexAS         = "https://login.globex.example/realms/main"
)

var (
	acmeKey   = ecKey()
	globexKey = ecKey()
)

func ecKey() *ecdsa.PrivateKey {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return key
}

// signedJWT is a JWT with the given header members and claims; a nil claim is left out.
func signedJWT(t *testing.T, algorithm jose.SignatureAlgorithm, key any, header map[jose.HeaderKey]any, claims map[string]any) string {
	t.Helper()
	options := &jose.SignerOptions{}
	for name, value := range header {
		if value != nil {
			options.WithHeader(name, value)
		}
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: algorithm, Key: key}, options)
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range claims {
		if value == nil {
			delete(claims, name)
		}
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	compact, err := signed.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return compact
}

// accessTokenClaims are the claims of an access token as RFC 9068 has it, of a client that got
// it for itself, for the transmitter and with the scope to manage streams.
func accessTokenClaims(issuer string) map[string]any {
	return map[string]any{"iss": issuer, "sub": "ssf-client", "aud": oauthTransmitter, "client_id": "ssf-client", "scope": "ssf.manage",
		"iat": time.Now().Unix(), "exp": time.Now().Add(5 * time.Minute).Unix()}
}

func accessToken(t *testing.T, key *ecdsa.PrivateKey, issuer string, change func(claims map[string]any)) string {
	t.Helper()
	claims := accessTokenClaims(issuer)
	if change != nil {
		change(claims)
	}
	return signedJWT(t, jose.ES256, key, map[jose.HeaderKey]any{"kid": "key-1"}, claims)
}

// testVerifier is what a framework brings: signature, issuer and expiry.
func testVerifier(issuer string) transmitter.AccessTokenVerifier {
	return verifierFunc(func(_ context.Context, token string) (ssf.Claims, error) {
		jws, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{jose.ES256})
		if err != nil {
			return nil, nil //nolint:nilerr // no token
		}
		key := globexKey
		if issuer == acmeAS {
			key = acmeKey
		}
		payload, err := jws.Verify(&key.PublicKey)
		if err != nil {
			return nil, nil //nolint:nilerr // not signed by the issuer
		}
		claims, _ := ssf.ParseClaims(payload)
		if expiry, ok := ssf.Int64(claims["exp"]); claims["iss"] != issuer || (ok && expiry < time.Now().Unix()) {
			return nil, nil
		}
		return claims, nil
	})
}

type verifierFunc func(ctx context.Context, token string) (ssf.Claims, error)

func (f verifierFunc) Verify(ctx context.Context, token string) (ssf.Claims, error) {
	return f(ctx, token)
}

func testVerifiers(_ context.Context, issuer string) (transmitter.AccessTokenVerifier, error) {
	return testVerifier(issuer), nil
}

func issuerAuthenticator(t *testing.T, change func(settings *transmitter.OAuth2Settings)) *transmitter.AccessTokenAuthenticator {
	t.Helper()
	settings := transmitter.DefaultOAuth2Settings()
	if change != nil {
		change(&settings)
	}
	authenticator, err := transmitter.NewIssuerAuthenticator(map[transmitter.OAuth2Client]string{
		{Issuer: acmeAS, ClientID: "ssf-client"}: "acme", {Issuer: globexAS, ClientID: "ssf-client"}: "globex"}, testVerifiers, settings)
	if err != nil {
		t.Fatal(err)
	}
	return authenticator
}

func authenticateWith(t *testing.T, authenticator transmitter.ReceiverAuthenticator, header http.Header) transmitter.AuthenticationResult {
	t.Helper()
	result, err := authenticator.Authenticate(context.Background(), transmitter.AuthenticationRequest{Issuer: oauthTransmitter,
		Method: http.MethodPost, URL: mustURL(t, oauthTransmitter+"/streams?ignored=true"), Header: header})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func authenticateBearer(t *testing.T, authenticator transmitter.ReceiverAuthenticator, token string) transmitter.AuthenticationResult {
	t.Helper()
	return authenticateWith(t, authenticator, http.Header{"Authorization": {"Bearer " + token}})
}

func assertRefusedToken(t *testing.T, authenticator transmitter.ReceiverAuthenticator, token string) {
	t.Helper()
	if result := authenticateBearer(t, authenticator, token); result.IsAuthenticated() || !result.Refused {
		t.Fatalf("the token is not refused: %+v", result)
	}
}

func TestTokenOfAnIssuerNoReceiverHasIsRefused(t *testing.T) {
	authenticator := issuerAuthenticator(t, nil)
	assertRefusedToken(t, authenticator, accessToken(t, acmeKey, "https://login.evil.example", nil))
	assertRefusedToken(t, authenticator, "not-a-jwt")
	// a scheme without a token, and another scheme
	for _, authorization := range []string{"Bearer", "Bearer ", "Basic dXNlcjpwYXNz"} {
		if result := authenticateWith(t, authenticator, http.Header{"Authorization": {authorization}}); !result.Refused {
			t.Fatalf("%q is not refused", authorization)
		}
	}
	// and no credentials are none
	if result := authenticateWith(t, authenticator, http.Header{}); result.Refused || result.IsAuthenticated() {
		t.Fatalf("no credentials: %+v", result)
	}
}

func TestTokenThatIsNotSignedByItsIssuerIsRefused(t *testing.T) {
	// the issuer of acmeAS, the key of globexAS
	assertRefusedToken(t, issuerAuthenticator(t, nil), accessToken(t, globexKey, acmeAS, nil))
}

func TestExpiredTokenIsRefused(t *testing.T) {
	assertRefusedToken(t, issuerAuthenticator(t, nil), accessToken(t, acmeKey, acmeAS, func(claims map[string]any) {
		claims["exp"] = time.Now().Add(-10 * time.Minute).Unix()
	}))
}

func TestTokenThatIsNotForTheTransmitterIsRefused(t *testing.T) {
	otherAPI := accessToken(t, acmeKey, acmeAS, func(claims map[string]any) { claims["aud"] = "https://api.acme.example" })
	assertRefusedToken(t, issuerAuthenticator(t, nil), otherAPI)
	assertRefusedToken(t, issuerAuthenticator(t, nil), accessToken(t, acmeKey, acmeAS, func(claims map[string]any) { claims["aud"] = nil }))
	// unless that audience is one the transmitter is known by
	known := issuerAuthenticator(t, func(settings *transmitter.OAuth2Settings) {
		settings.Audiences = []string{"https://api.acme.example"}
	})
	if !authenticateBearer(t, known, otherAPI).IsAuthenticated() {
		t.Fatal("a token for an audience of the transmitter is refused")
	}
}

func TestTokenOfAClientThatIsNoReceiverIsRefused(t *testing.T) {
	authenticator := issuerAuthenticator(t, nil)
	assertRefusedToken(t, authenticator, accessToken(t, acmeKey, acmeAS, func(claims map[string]any) {
		claims["client_id"] = "another-client"
		claims["sub"] = "another-client"
	}))
	assertRefusedToken(t, authenticator, accessToken(t, acmeKey, acmeAS, func(claims map[string]any) { claims["client_id"] = nil }))
}

func TestTokenAUserGotForTheClientIsRefusedUnlessThatIsAllowed(t *testing.T) {
	ofAlice := accessToken(t, acmeKey, acmeAS, func(claims map[string]any) { claims["sub"] = "alice" })
	assertRefusedToken(t, issuerAuthenticator(t, nil), ofAlice)
	allowed := issuerAuthenticator(t, func(settings *transmitter.OAuth2Settings) { settings.ClientCredentialsOnly = false })
	if receiver := authenticateBearer(t, allowed, ofAlice).Receiver; receiver != "acme" {
		t.Fatalf("receiver = %q", receiver)
	}
}

func TestSameClientIdentifierAtTwoIssuersIsTwoReceivers(t *testing.T) {
	authenticator := issuerAuthenticator(t, nil)
	if receiver := authenticateBearer(t, authenticator, accessToken(t, acmeKey, acmeAS, nil)).Receiver; receiver != "acme" {
		t.Fatalf("receiver = %q", receiver)
	}
	if receiver := authenticateBearer(t, authenticator, accessToken(t, globexKey, globexAS, nil)).Receiver; receiver != "globex" {
		t.Fatalf("receiver = %q", receiver)
	}
}

func TestTokenThatShowsInAnotherWayWhoseItIsIsRefusedUnlessThatWayIsSet(t *testing.T) {
	// Keycloak: the service account of the client as the user
	keycloak := accessToken(t, globexKey, globexAS, func(claims map[string]any) {
		claims["sub"] = "6f1c0d5e-service-account"
		claims["preferred_username"] = "service-account-ssf-client"
	})
	other := accessToken(t, acmeKey, acmeAS, func(claims map[string]any) {
		claims["sub"] = "ssf-client@clients"
		claims["gty"] = "client-credentials"
	})
	assertRefusedToken(t, issuerAuthenticator(t, nil), keycloak)
	assertRefusedToken(t, issuerAuthenticator(t, nil), other)
	authenticator := issuerAuthenticator(t, func(settings *transmitter.OAuth2Settings) {
		settings.ClientTokenClaims = map[string]string{"preferred_username": "service-account-{client_id:lowercase}", "gty": "client-credentials"}
	})
	if receiver := authenticateBearer(t, authenticator, keycloak).Receiver; receiver != "globex" {
		t.Fatalf("receiver = %q", receiver)
	}
	if receiver := authenticateBearer(t, authenticator, other).Receiver; receiver != "acme" {
		t.Fatalf("receiver = %q", receiver)
	}
	// a user who is called like the client is not the client
	assertRefusedToken(t, authenticator, accessToken(t, acmeKey, acmeAS, func(claims map[string]any) {
		claims["sub"] = "alice"
		claims["preferred_username"] = "ssf-client"
	}))
	// and what is set takes the place of the default
	assertRefusedToken(t, authenticator, accessToken(t, acmeKey, acmeAS, nil))
}

func TestClientIsReadFromTheClaimsAuthorizationServersUse(t *testing.T) {
	authenticator := issuerAuthenticator(t, nil)
	// Keycloak: azp
	keycloak := accessToken(t, globexKey, globexAS, func(claims map[string]any) {
		claims["client_id"] = nil
		claims["azp"] = "ssf-client"
	})
	if receiver := authenticateBearer(t, authenticator, keycloak).Receiver; receiver != "globex" {
		t.Fatalf("receiver = %q", receiver)
	}
	// the scopes as an array in scp
	other := accessToken(t, acmeKey, acmeAS, func(claims map[string]any) {
		claims["scope"] = nil
		claims["scp"] = []string{"ssf.read"}
	})
	if access := authenticateBearer(t, authenticator, other).Access; access != transmitter.AccessRead {
		t.Fatalf("access = %v", access)
	}
	// a claim of its own
	own := issuerAuthenticator(t, func(settings *transmitter.OAuth2Settings) { settings.ClientIDClaims = []string{"cid"} })
	assertRefusedToken(t, own, keycloak)
	if receiver := authenticateBearer(t, own, accessToken(t, acmeKey, acmeAS, func(claims map[string]any) { claims["cid"] = "ssf-client" })).Receiver; receiver != "acme" {
		t.Fatalf("receiver = %q", receiver)
	}
}

func TestScopesDecideWhatTheReceiverMayDo(t *testing.T) {
	authenticator := issuerAuthenticator(t, nil)
	if access := authenticateBearer(t, authenticator, accessToken(t, acmeKey, acmeAS, nil)).Access; access != transmitter.AccessManage {
		t.Fatalf("access = %v", access)
	}
	read := accessToken(t, acmeKey, acmeAS, func(claims map[string]any) { claims["scope"] = "openid ssf.read" })
	if access := authenticateBearer(t, authenticator, read).Access; access != transmitter.AccessRead {
		t.Fatalf("access = %v", access)
	}
	// a good token that is not for stream management: known, without access
	other := authenticateBearer(t, authenticator, accessToken(t, acmeKey, acmeAS, func(claims map[string]any) { claims["scope"] = "profile" }))
	if other.Receiver != "acme" || other.Access != transmitter.AccessNone {
		t.Fatalf("result = %+v", other)
	}
	// and scopes of its own
	own := issuerAuthenticator(t, func(settings *transmitter.OAuth2Settings) {
		settings.ManageScope = "streams:write"
		settings.ReadScope = "streams:read"
	})
	if access := authenticateBearer(t, own, accessToken(t, acmeKey, acmeAS, nil)).Access; access != transmitter.AccessNone {
		t.Fatalf("access = %v", access)
	}
	if access := authenticateBearer(t, own, accessToken(t, acmeKey, acmeAS, func(claims map[string]any) { claims["scope"] = "streams:write" })).Access; access != transmitter.AccessManage {
		t.Fatalf("access = %v", access)
	}
}

// RFC 9449, section 7.1: a token that is bound to a key is good with a proof of that key only.
// An authenticator that has nothing to verify a proof with refuses it, whatever comes with it,
// and it is no bearer token either.
func TestTokenBoundToAKeyIsRefusedWhereNothingVerifiesItsProof(t *testing.T) {
	authenticator := issuerAuthenticator(t, nil)
	bound := accessToken(t, acmeKey, acmeAS, func(claims map[string]any) { claims["cnf"] = map[string]any{"jkt": "thumbprint"} })
	assertRefusedToken(t, authenticator, bound)
	result := authenticateWith(t, authenticator, http.Header{"Authorization": {"DPoP " + bound}, "Dpop": {"a.proof.nobody-verifies"}})
	if result.IsAuthenticated() || !result.Refused {
		t.Fatalf("result = %+v", result)
	}
	// and with a verifier that takes the proof, the key still has to be the token's
	authenticator.DPoP = proofVerifierFunc(func(context.Context, string, string, string, *transmitter.AccessToken) *transmitter.DPoPProof {
		return &transmitter.DPoPProof{JWK: &jose.JSONWebKey{Key: &acmeKey.PublicKey}, Claims: ssf.Claims{"ath": "not-the-hash-of-the-token"}}
	})
	result = authenticateWith(t, authenticator, http.Header{"Authorization": {"DPoP " + bound}, "Dpop": {"a.proof.of-another-key"}})
	if result.IsAuthenticated() || !result.Refused {
		t.Fatalf("result = %+v", result)
	}
	// a token that is not bound is no token for the DPoP scheme
	result = authenticateWith(t, authenticator, http.Header{"Authorization": {"DPoP " + accessToken(t, acmeKey, acmeAS, nil)}})
	if result.IsAuthenticated() || !result.Refused {
		t.Fatalf("result = %+v", result)
	}
}

type proofVerifierFunc func(ctx context.Context, proof, method, targetURI string, token *transmitter.AccessToken) *transmitter.DPoPProof

func (f proofVerifierFunc) Verify(ctx context.Context, proof, method, targetURI string, token *transmitter.AccessToken) *transmitter.DPoPProof {
	return f(ctx, proof, method, targetURI, token)
}

// RFC 8705, section 3: a token that is bound to a client certificate is good with that
// certificate in the TLS handshake only, and one that is bound in a way nobody knows is not
// good at all.
func TestTokenBoundToACertificateIsAcceptedWithThatCertificateOnly(t *testing.T) {
	authenticator := issuerAuthenticator(t, nil)
	certificate := &x509.Certificate{Raw: []byte("the certificate of the client")}
	// base64url of the SHA-256 of the certificate
	bound := accessToken(t, acmeKey, acmeAS, func(claims map[string]any) {
		claims["cnf"] = map[string]any{"x5t#S256": thumbprintOf(certificate.Raw)}
	})
	assertRefusedToken(t, authenticator, bound)
	request := transmitter.AuthenticationRequest{Issuer: oauthTransmitter, Header: http.Header{"Authorization": {"Bearer " + bound}},
		ClientCertificate: &x509.Certificate{Raw: []byte("another certificate")}}
	if result, _ := authenticator.Authenticate(context.Background(), request); result.IsAuthenticated() {
		t.Fatal("a token is accepted with a certificate it is not bound to")
	}
	request.ClientCertificate = certificate
	if result, _ := authenticator.Authenticate(context.Background(), request); result.Receiver != "acme" {
		t.Fatalf("result = %+v", result)
	}
	for _, confirmation := range []any{map[string]any{"jwk": map[string]any{}}, map[string]any{}, "odd",
		map[string]any{"x5t#S256": thumbprintOf(certificate.Raw), "kid": "a-key"}} {
		request.Header = http.Header{"Authorization": {"Bearer " + accessToken(t, acmeKey, acmeAS, func(claims map[string]any) { claims["cnf"] = confirmation })}}
		if result, _ := authenticator.Authenticate(context.Background(), request); result.IsAuthenticated() || !result.Refused {
			t.Fatalf("cnf %v: %+v", confirmation, result)
		}
	}
}

// The issuer of a token is read before anything is verified. An authorization server whose
// metadata or keys cannot be read is not asked again with every token that names it, by
// whoever sends one.
func TestIssuerThatCannotBeAskedIsNotAskedAgainForAMoment(t *testing.T) {
	var asked atomic.Int32
	var away atomic.Bool
	away.Store(true)
	clock := newTestClock()
	tokens, err := transmitter.NewIssuerTokens(map[transmitter.OAuth2Client]string{{Issuer: acmeAS, ClientID: "ssf-client"}: "acme"},
		func(_ context.Context, issuer string) (transmitter.AccessTokenVerifier, error) {
			asked.Add(1)
			if away.Load() {
				return nil, errors.New("the metadata of " + issuer + " could not be read")
			}
			return testVerifier(issuer), nil
		}, transmitter.DefaultOAuth2Settings())
	if err != nil {
		t.Fatal(err)
	}
	tokens.Clock = clock.Now
	authenticator, err := transmitter.NewAccessTokenAuthenticator(tokens, transmitter.DefaultOAuth2Settings())
	if err != nil {
		t.Fatal(err)
	}
	token := accessToken(t, acmeKey, acmeAS, nil)
	for range 5 {
		assertRefusedToken(t, authenticator, token)
	}
	if asked.Load() != 1 {
		t.Fatalf("asked %d times", asked.Load())
	}
	// a verifier that fails for a token refuses that token, and no other
	failing, err := transmitter.NewIssuerAuthenticator(map[transmitter.OAuth2Client]string{{Issuer: acmeAS, ClientID: "ssf-client"}: "acme"},
		func(_ context.Context, issuer string) (transmitter.AccessTokenVerifier, error) {
			return verifierFunc(func(ctx context.Context, bad string) (ssf.Claims, error) {
				if strings.HasSuffix(bad, "x") {
					return nil, errors.New("cannot tell")
				}
				return testVerifier(issuer).Verify(ctx, bad)
			}), nil
		}, transmitter.DefaultOAuth2Settings())
	if err != nil {
		t.Fatal(err)
	}
	assertRefusedToken(t, failing, token+"x")
	if !authenticateBearer(t, failing, token).IsAuthenticated() {
		t.Fatal("a good token is refused after one that could not be verified")
	}
	// and once it is back, after the pause
	away.Store(false)
	assertRefusedToken(t, authenticator, token)
	clock.Advance(transmitter.DefaultFailurePause)
	if !authenticateBearer(t, authenticator, token).IsAuthenticated() {
		t.Fatal("the issuer is not asked again after the pause")
	}
	if asked.Load() != 2 {
		t.Fatalf("asked %d times", asked.Load())
	}
}

// The first tokens of an issuer come at the same moment, and what verifies them cannot be
// made: it is tried once, and the requests that waited for it find the pause, not their turn
// to try.
func TestIssuerThatCannotBeAskedIsAskedOnceByRequestsThatComeTogether(t *testing.T) {
	var asked atomic.Int32
	allWait := make(chan struct{})
	authenticator, err := transmitter.NewIssuerAuthenticator(map[transmitter.OAuth2Client]string{{Issuer: acmeAS, ClientID: "ssf-client"}: "acme"},
		func(_ context.Context, issuer string) (transmitter.AccessTokenVerifier, error) {
			asked.Add(1)
			<-allWait
			return nil, errors.New("the metadata of " + issuer + " could not be read")
		}, transmitter.DefaultOAuth2Settings())
	if err != nil {
		t.Fatal(err)
	}
	token := accessToken(t, acmeKey, acmeAS, nil)
	var requests sync.WaitGroup
	var authenticated atomic.Int32
	started := make(chan struct{}, 8)
	for range 8 {
		requests.Add(1)
		go func() {
			defer requests.Done()
			started <- struct{}{}
			result, _ := authenticator.Authenticate(context.Background(), transmitter.AuthenticationRequest{Issuer: oauthTransmitter,
				Header: http.Header{"Authorization": {"Bearer " + token}}})
			if result.IsAuthenticated() {
				authenticated.Add(1)
			}
		}()
	}
	for range 8 {
		<-started
	}
	close(allWait)
	requests.Wait()
	if authenticated.Load() != 0 || asked.Load() != 1 {
		t.Fatalf("authenticated %d, asked %d times", authenticated.Load(), asked.Load())
	}
}

func TestOAuth2SettingsAllowHTTPSAndWhatIsNamedForDevelopment(t *testing.T) {
	settings := transmitter.DefaultOAuth2Settings()
	for target, allowed := range map[string]bool{"https://login.acme.example/keys": true, "http://login.acme.example/keys": false,
		"http://localhost:8080/keys": true, "http://127.0.0.1/keys": true, "ftp://login.acme.example/keys": false, "https:/keys": false} {
		if settings.AllowsURL(mustURL(t, target)) != allowed {
			t.Errorf("%s: allowed = %v", target, !allowed)
		}
	}
	settings.InsecureURLPatterns = []string{"http://keycloak:8080/*"}
	if err := settings.Validate(); err != nil {
		t.Fatal(err)
	}
	if !settings.AllowsURL(mustURL(t, "http://keycloak:8080/realms/main/keys")) || settings.AllowsURL(mustURL(t, "http://other:8080/keys")) {
		t.Fatal("the patterns for development are not applied")
	}
	// a pattern for https URLs allows nothing that is not allowed, and says a mistake
	settings.InsecureURLPatterns = []string{"https://keycloak:8443/*"}
	if settings.Validate() == nil {
		t.Fatal("a pattern for https URLs is accepted")
	}
	settings = transmitter.DefaultOAuth2Settings()
	settings.IntrospectionCacheDuration = -time.Second
	if settings.Validate() == nil {
		t.Fatal("a negative duration is accepted")
	}
}
