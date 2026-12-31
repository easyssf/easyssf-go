package transmitter

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/easyssf/easyssf-go/ssf"
)

const (
	// maxCachedIntrospections are the answers kept at most; more than that is a flood of
	// tokens, not receivers.
	maxCachedIntrospections = 10_000
	// jwtBearerAssertion is RFC 7523, section 2.2.
	jwtBearerAssertion = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" //nolint:gosec // the name of a type of assertion, no credential
	// minSecretLengthForJWT is RFC 7518, section 3.2: a key for HS256 has 256 bits or more.
	minSecretLengthForJWT = 32
)

// TokenIntrospector asks an authorization server about an access token (RFC 7662). It returns
// the members of the introspection response (RFC 7662, section 2.2), of which active says
// whether the token is good, and an error if the authorization server gave no answer that can
// be read; the token is refused then (SsfTokenIntrospector in Java).
type TokenIntrospector interface {
	Introspect(ctx context.Context, token string) (ssf.Claims, error)
}

// TokenIntrospectorFunc is a function as a TokenIntrospector.
type TokenIntrospectorFunc func(ctx context.Context, token string) (ssf.Claims, error)

// Introspect implements TokenIntrospector.
func (f TokenIntrospectorFunc) Introspect(ctx context.Context, token string) (ssf.Claims, error) {
	return f(ctx, token)
}

// IntrospectedTokens is an AccessTokenSource for the receivers that are clients of an
// authorization server that is asked about every token (RFC 7662): for tokens that are opaque,
// and for JWTs that are to be refused as soon as they are revoked
// (IntrospectionSsfReceiverAuthenticator in Java).
//
// A token is a good one if the authorization server says it is active, and for a client that
// is a receiver. What the answer says beyond that is checked as it is of a JWT: exp and nbf
// where they are there, iss where it is there, and aud, which has to name the transmitter, see
// OAuth2Settings.Audiences. A token that is a JWT of another issuer is not shown to the
// authorization server (RFC 7662, section 4). With
// OAuth2Settings.IntrospectionCacheDuration the answer for an active token is kept for that
// long.
type IntrospectedTokens struct {
	issuer       string
	receivers    map[string]string
	introspector TokenIntrospector
	settings     OAuth2Settings
	// Clock tells the time expiry is told by, time.Now if nil.
	Clock Clock
	// Log is where failures are logged; discarded if nil.
	Log *slog.Logger

	mu    sync.Mutex
	cache map[string]introspection
}

type introspection struct {
	claims ssf.Claims
	until  time.Time
}

// NewIntrospectedTokens knows the receivers by the identifier of the client each of them is at
// the authorization server with the issuer, which the introspector asks.
func NewIntrospectedTokens(issuer string, receivers map[string]string, introspector TokenIntrospector, settings OAuth2Settings) (*IntrospectedTokens, error) {
	if strings.TrimSpace(issuer) == "" {
		return nil, errors.New("issuer must not be empty")
	}
	if introspector == nil {
		return nil, errors.New("introspector must not be nil")
	}
	if settings.IntrospectionCacheDuration < 0 {
		return nil, errors.New("IntrospectionCacheDuration must not be negative")
	}
	named := make(map[string]string, len(receivers))
	for clientID, receiver := range receivers {
		if clientID == "" || receiver == "" {
			return nil, errors.New("a receiver needs a name and its client")
		}
		named[clientID] = receiver
	}
	return &IntrospectedTokens{issuer: issuer, receivers: named, introspector: introspector, settings: settings.withDefaults(),
		cache: map[string]introspection{}}, nil
}

// NewIntrospectionAuthenticator authenticates the receivers that are clients of an
// authorization server by what it says of their tokens, see IntrospectedTokens and
// AccessTokenAuthenticator.
func NewIntrospectionAuthenticator(issuer string, receivers map[string]string, introspector TokenIntrospector,
	settings OAuth2Settings) (*AccessTokenAuthenticator, error) {
	tokens, err := NewIntrospectedTokens(issuer, receivers, introspector, settings)
	if err != nil {
		return nil, err
	}
	return NewAccessTokenAuthenticator(tokens, settings)
}

// AccessToken implements AccessTokenSource.
func (s *IntrospectedTokens) AccessToken(ctx context.Context, token string, request AuthenticationRequest) (*AccessToken, error) {
	// RFC 7662, section 4: a token is shown to the authorization server that issued it only,
	// as far as that can be told
	if issuerOfJWT := unverifiedIssuer(token); issuerOfJWT != "" && issuerOfJWT != s.issuer {
		return nil, nil
	}
	claims := s.activeClaims(ctx, token)
	if claims == nil || !isForTheTransmitter(claims, request, s.settings.Audiences) {
		return nil, nil
	}
	clientID := clientIDOf(claims, s.settings.ClientIDClaims)
	// a client identifier is unique for its authorization server only: the receiver is the
	// one that was named with this client
	receiver, known := s.receivers[clientID]
	if clientID == "" || !known {
		return nil, nil
	}
	return &AccessToken{Value: token, ClientID: clientID, Receiver: receiver, Scopes: scopesOf(claims),
		OfTheClient: isOfTheClient(claims, clientID, s.settings.ClientTokenClaims), Confirmation: claims["cnf"]}, nil
}

// activeClaims is what the authorization server says of the token if it is a good one of it,
// from the answers that are kept or by asking; nil otherwise.
func (s *IntrospectedTokens) activeClaims(ctx context.Context, token string) ssf.Claims {
	now := time.Now()
	if s.Clock != nil {
		now = s.Clock()
	}
	cached := s.settings.IntrospectionCacheDuration > 0
	key := ""
	if cached {
		// not the token, which nothing here has to hold longer than its request
		digest := sha256.Sum256([]byte(token))
		key = hex.EncodeToString(digest[:])
		s.mu.Lock()
		answer, kept := s.cache[key]
		s.mu.Unlock()
		if kept && now.Before(answer.until) {
			return answer.claims
		}
	}
	claims, err := s.introspector.Introspect(ctx, token)
	if err != nil {
		orDiscard(s.Log).Warn("Could not introspect an access token", "issuer", ssf.TextForMessage(s.issuer), "error", reasonOf(err))
		return nil
	}
	if active, _ := claims["active"].(bool); claims == nil || !active {
		return nil
	}
	// RFC 7662, section 2.2: seconds since the epoch, as in a JWT. An authorization server
	// may say active and name an expiry that has passed, as its clock is another one
	expiresAt, expires := secondsOf(claims["exp"])
	if _, named := claims["exp"]; named && (!expires || !now.Before(expiresAt)) {
		return nil
	}
	if _, named := claims["nbf"]; named {
		if notBefore, ok := secondsOf(claims["nbf"]); !ok || now.Before(notBefore) {
			return nil
		}
	}
	if issuerOfResponse, named := claims["iss"]; named && issuerOfResponse != nil && issuerOfResponse != any(s.issuer) {
		return nil
	}
	if cached {
		until := now.Add(s.settings.IntrospectionCacheDuration)
		if expires && expiresAt.Before(until) {
			until = expiresAt
		}
		s.mu.Lock()
		if len(s.cache) >= maxCachedIntrospections {
			for kept, answer := range s.cache {
				if !now.Before(answer.until) {
					delete(s.cache, kept)
				}
			}
			if len(s.cache) >= maxCachedIntrospections {
				clear(s.cache)
			}
		}
		s.cache[key] = introspection{claims: claims, until: until}
		s.mu.Unlock()
	}
	return claims
}

// ClientAuthentication is how the transmitter authenticates at the introspection endpoint, as
// a client that has a secret (OpenID Connect Core 1.0, section 9). The zero value is
// ClientSecretBasic.
type ClientAuthentication string

const (
	// ClientSecretBasic sends identifier and secret in the Authorization header (RFC 6749,
	// section 2.3.1).
	ClientSecretBasic ClientAuthentication = "client_secret_basic"
	// ClientSecretPost sends identifier and secret in the form, next to the token.
	ClientSecretPost ClientAuthentication = "client_secret_post"
	// ClientSecretJWT sends a JWT the client signs with its secret (RFC 7523, section 2.2),
	// so that the secret itself is not sent.
	ClientSecretJWT ClientAuthentication = "client_secret_jwt"
)

// ClientAuthenticationNamed is the method by its name as an authorization server and a client
// registration have it, whatever its case; "" for one that is not known here.
func ClientAuthenticationNamed(name string) ClientAuthentication {
	for _, candidate := range []ClientAuthentication{ClientSecretBasic, ClientSecretPost, ClientSecretJWT} {
		if strings.EqualFold(string(candidate), name) {
			return candidate
		}
	}
	return ""
}

// IntrospectorOptions are what an HTTPTokenIntrospector can do without.
type IntrospectorOptions struct {
	// Authentication is how the transmitter authenticates, ClientSecretBasic by default.
	Authentication ClientAuthentication
	// Audience is who a client assertion is for: the authorization server, which RFC 7523,
	// section 3 leaves open how to name. Its issuer is what newer authorization servers
	// expect, the URL of its token endpoint or of this endpoint what older ones do. Needed
	// for ClientSecretJWT only.
	Audience string
	// Client sends the request, never over a redirect; a client of its own if nil.
	Client *http.Client
	// Clock dates a client assertion, time.Now if nil.
	Clock Clock
}

// HTTPTokenIntrospector is a TokenIntrospector that calls the introspection endpoint of an
// authorization server (RFC 7662, section 2.1), as a client of it that has a secret
// (HttpSsfTokenIntrospector in Java).
type HTTPTokenIntrospector struct {
	uri          string
	clientID     string
	clientSecret string
	options      IntrospectorOptions
}

// NewHTTPTokenIntrospector calls the introspection endpoint at uri as the client the
// transmitter is at the authorization server, with its secret. The token and the secret go to
// that endpoint (RFC 7662, section 4), so it has to be a URL the settings allow,
// OAuth2Settings.AllowsURL.
func NewHTTPTokenIntrospector(uri, clientID, clientSecret string, settings OAuth2Settings, options IntrospectorOptions) (*HTTPTokenIntrospector, error) {
	endpoint, err := url.Parse(uri)
	if err != nil || !settings.AllowsURL(endpoint) {
		return nil, errors.New("the introspection endpoint has to be an https URL, or an http URL of a loopback address or one that is allowed for development")
	}
	if strings.TrimSpace(clientID) == "" {
		return nil, errors.New("clientID must not be empty")
	}
	if strings.TrimSpace(clientSecret) == "" {
		return nil, errors.New("clientSecret must not be empty")
	}
	switch options.Authentication {
	case "":
		options.Authentication = ClientSecretBasic
	case ClientSecretBasic, ClientSecretPost:
	case ClientSecretJWT:
		if strings.TrimSpace(options.Audience) == "" {
			return nil, errors.New("audience must not be empty for client_secret_jwt")
		}
		if len(clientSecret) < minSecretLengthForJWT {
			return nil, errors.New("the client secret must have 32 bytes or more for client_secret_jwt")
		}
	default:
		return nil, fmt.Errorf("the client authentication %s is not known", options.Authentication)
	}
	if options.Clock == nil {
		options.Clock = time.Now
	}
	options.Client = withoutRedirects(options.Client)
	return &HTTPTokenIntrospector{uri: uri, clientID: clientID, clientSecret: clientSecret, options: options}, nil
}

// Introspect implements TokenIntrospector.
func (i *HTTPTokenIntrospector) Introspect(ctx context.Context, token string) (ssf.Claims, error) {
	form := "token=" + url.QueryEscape(token) + "&token_type_hint=access_token"
	authorization := ""
	switch i.options.Authentication {
	case ClientSecretPost:
		form += "&client_id=" + url.QueryEscape(i.clientID) + "&client_secret=" + url.QueryEscape(i.clientSecret)
	case ClientSecretJWT:
		assertion, err := i.assertion()
		if err != nil {
			return nil, said(err, "the client assertion for %s could not be signed", ssf.TextForMessage(i.uri))
		}
		form += "&client_assertion_type=" + url.QueryEscape(jwtBearerAssertion) + "&client_assertion=" + url.QueryEscape(assertion)
	default:
		// RFC 6749, section 2.3.1: identifier and secret are form encoded first
		authorization = "Basic " + base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(i.clientID)+":"+url.QueryEscape(i.clientSecret)))
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, i.uri, strings.NewReader(form))
	if err != nil {
		// what http.NewRequest says quotes the URL
		return nil, said(err, "the request to the introspection endpoint %s could not be made", ssf.TextForMessage(i.uri))
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if authorization != "" {
		request.Header.Set("Authorization", authorization)
	}
	status, body, err := readFrom(ctx, i.options.Client, request)
	if err != nil {
		return nil, said(err, "the introspection endpoint %s did not answer", ssf.TextForMessage(i.uri))
	}
	if status != http.StatusOK {
		return nil, said(nil, "the introspection endpoint %s answered with status %d", ssf.TextForMessage(i.uri), status)
	}
	claims, err := ssf.ParseClaims(body)
	if err != nil || claims == nil {
		return nil, said(nil, "the introspection endpoint %s did not answer with JSON", ssf.TextForMessage(i.uri))
	}
	return claims, nil
}

// assertion is RFC 7523, section 3: the client as issuer and subject, the authorization server
// as audience, good for a minute and for one use (jti); signed with the secret (OpenID Connect
// Core 1.0, section 9, client_secret_jwt).
func (i *HTTPTokenIntrospector) assertion() (string, error) {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: []byte(i.clientSecret)}, nil)
	if err != nil {
		return "", err
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", err
	}
	now := i.options.Clock().Unix()
	payload, err := json.Marshal(map[string]any{"iss": i.clientID, "sub": i.clientID, "aud": i.options.Audience,
		"jti": hex.EncodeToString(random[:]), "iat": now, "exp": now + 60})
	if err != nil {
		return "", err
	}
	signed, err := signer.Sign(payload)
	if err != nil {
		return "", err
	}
	return signed.CompactSerialize()
}
