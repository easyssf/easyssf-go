package transmitter

import (
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/easyssf/easyssf-go/ssf"
)

const (
	// maxAuthorizationServerResponse is how much of an answer of an authorization server is
	// read: its metadata, its keys, an introspection response.
	maxAuthorizationServerResponse = 1 << 20
	// accessTokenClockSkew is how far the clocks of the authorization server and of the
	// transmitter may differ, for exp and nbf.
	accessTokenClockSkew = 60 * time.Second
	// jwkSetLifetime is for how long the keys of an authorization server are kept.
	jwkSetLifetime = 5 * time.Minute
	// jwkSetRefreshInterval is how soon the keys are read again at the earliest, for a token
	// that names a key that is not among them.
	jwkSetRefreshInterval = 30 * time.Second
	// authorizationServerTimeout is how long one call of an authorization server may take.
	authorizationServerTimeout = 10 * time.Second
)

// withoutRedirects is the client as it calls an authorization server: what is asked of one
// place is not asked of another, which nobody checked.
func withoutRedirects(client *http.Client) *http.Client {
	copied := http.Client{}
	if client != nil {
		copied = *client
	}
	copied.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &copied
}

// readFrom reads what an authorization server has at a URL.
func readFrom(ctx context.Context, client *http.Client, request *http.Request) (int, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, authorizationServerTimeout)
	defer cancel()
	response, err := client.Do(request.WithContext(ctx))
	if err != nil {
		// by its type: the error of an http.Client quotes the URL of the request with its
		// query, and what a transport of the application says may quote it as well
		return 0, nil, ssf.RequestFailed(err)
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(response.Body, maxAuthorizationServerResponse+1))
	if err != nil {
		return 0, nil, &ssf.HTTPError{Cause: err, Message: "the answer could not be read: " + ssf.ReasonOf(err)}
	}
	if len(body) > maxAuthorizationServerResponse {
		return 0, nil, &ssf.HTTPError{Message: "the answer is too large"}
	}
	return response.StatusCode, body, nil
}

func getFrom(ctx context.Context, client *http.Client, location string) (int, []byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, location, nil)
	if err != nil {
		// what http.NewRequest says quotes the URL
		return 0, nil, said(err, "the request could not be made")
	}
	request.Header.Set("Accept", "application/json")
	return readFrom(ctx, client, request)
}

// JWTAccessTokenVerifier verifies the access tokens of an authorization server that are JWTs
// with go-jose and the keys of the issuer, read from its JWK Set URI when the first token comes
// and again when a token names a key that is not among them, as authorization servers rotate
// their keys (NimbusSsfAccessTokenVerifier in Java).
//
// A token is of the issuer if it is signed with one of its keys with an RSA or EC algorithm,
// has the type of an access token (RFC 9068, section 2.1: at+jwt; older authorization servers
// say JWT or nothing), names the issuer as iss and has an exp that is not reached.
type JWTAccessTokenVerifier struct {
	issuer    string
	jwkSetURI string
	client    *http.Client
	// Clock tells the time expiry is told by, time.Now if nil.
	Clock Clock

	mu     sync.Mutex
	keys   []jose.JSONWebKey
	readAt time.Time
}

// NewJWTAccessTokenVerifier verifies the tokens of the issuer with the keys at a JWK Set URI,
// which client reads (http.DefaultClient's transport if nil, and never over a redirect). The
// URI has to be one the settings allow, OAuth2Settings.AllowsURL.
func NewJWTAccessTokenVerifier(issuer, jwkSetURI string, client *http.Client, settings OAuth2Settings) (*JWTAccessTokenVerifier, error) {
	if strings.TrimSpace(issuer) == "" {
		return nil, errors.New("issuer must not be empty")
	}
	keys, err := url.Parse(jwkSetURI)
	if err != nil || !settings.AllowsURL(keys) {
		return nil, errors.New("jwkSetURI must be an https URL, or an http URL of a loopback address or one that is allowed for development")
	}
	return &JWTAccessTokenVerifier{issuer: issuer, jwkSetURI: jwkSetURI, client: withoutRedirects(client)}, nil
}

// NewJWTAccessTokenVerifierOfIssuer verifies the tokens of the issuer with the keys its
// metadata names (jwks_uri): OpenID Connect Discovery 1.0, section 4, or RFC 8414, section 3.
// It fails if the metadata cannot be read, is not of the issuer (RFC 8414, section 3.3) or
// names no keys.
func NewJWTAccessTokenVerifierOfIssuer(ctx context.Context, issuer string, client *http.Client, settings OAuth2Settings) (*JWTAccessTokenVerifier, error) {
	jwkSetURI, err := AuthorizationServerJWKSetURI(ctx, issuer, client, settings)
	if err != nil {
		return nil, err
	}
	return NewJWTAccessTokenVerifier(issuer, jwkSetURI, client, settings)
}

// JWTAccessTokenVerifiers makes a JWTAccessTokenVerifier for an issuer, for NewIssuerTokens:
// with the keys at the JWK Set URI jwkSetURIs has for the issuer, and with the ones its
// metadata names where there is none (SsfAccessTokenVerifierFactory.nimbus in Java).
func JWTAccessTokenVerifiers(client *http.Client, settings OAuth2Settings, jwkSetURIs map[string]string) func(ctx context.Context, issuer string) (AccessTokenVerifier, error) {
	return func(ctx context.Context, issuer string) (AccessTokenVerifier, error) {
		var verifier *JWTAccessTokenVerifier
		var err error
		if jwkSetURI := strings.TrimSpace(jwkSetURIs[issuer]); jwkSetURI != "" {
			verifier, err = NewJWTAccessTokenVerifier(issuer, jwkSetURI, client, settings)
		} else {
			verifier, err = NewJWTAccessTokenVerifierOfIssuer(ctx, issuer, client, settings)
		}
		if err != nil {
			return nil, err
		}
		return verifier, nil
	}
}

// Verify implements AccessTokenVerifier: the claims of the token as they are in its JSON, nil
// if the token is not a good one of the issuer, an error if the keys of the issuer could not
// be read.
func (v *JWTAccessTokenVerifier) Verify(ctx context.Context, token string) (ssf.Claims, error) {
	jws, err := jose.ParseSignedCompact(strings.TrimSpace(token), keyAlgorithms)
	if err != nil || len(jws.Signatures) != 1 {
		return nil, nil //nolint:nilerr // a token that is none is refused, which is no failure
	}
	header := jws.Signatures[0].Header
	// RFC 9068, section 2.1 names at+jwt; authorization servers that are older say JWT or
	// nothing
	if typ, named := header.ExtraHeaders[jose.HeaderType]; named {
		name, _ := typ.(string)
		if !strings.EqualFold(name, "at+jwt") && !strings.EqualFold(name, "application/at+jwt") && !strings.EqualFold(name, "JWT") {
			return nil, nil
		}
	}
	candidates, err := v.candidates(ctx, header)
	if err != nil {
		return nil, err
	}
	var payload []byte
	for i := range candidates {
		if verified, err := jws.Verify(&candidates[i]); err == nil {
			payload = verified
			break
		}
	}
	if payload == nil {
		return nil, nil
	}
	claims, err := ssf.ParseClaims(payload)
	if err != nil || claims == nil {
		return nil, nil //nolint:nilerr // a token whose payload is no JSON object is refused
	}
	now := time.Now()
	if v.Clock != nil {
		now = v.Clock()
	}
	issuer, _ := claims["iss"].(string)
	expiresAt, expires := secondsOf(claims["exp"])
	if issuer != v.issuer || !expires || !now.Before(expiresAt.Add(accessTokenClockSkew)) {
		return nil, nil
	}
	if _, named := claims["nbf"]; named {
		if notBefore, ok := secondsOf(claims["nbf"]); !ok || now.Add(accessTokenClockSkew).Before(notBefore) {
			return nil, nil
		}
	}
	return claims, nil
}

// candidates are the keys of the issuer the token may be signed with: the ones with its kid,
// or all that fit its algorithm where it names none. The keys are read again for a kid that is
// not among them, and not more often than every jwkSetRefreshInterval: a token with a key
// nobody knows, sent a moment after another one, is a bad token and no authorization server
// that is away.
func (v *JWTAccessTokenVerifier) candidates(ctx context.Context, header jose.Header) ([]jose.JSONWebKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	now := time.Now()
	if v.Clock != nil {
		now = v.Clock()
	}
	read := false
	if v.keys == nil || now.Sub(v.readAt) >= jwkSetLifetime {
		if err := v.read(ctx, now); err != nil {
			return nil, err
		}
		read = true
	}
	found := fitting(v.keys, header)
	if len(found) == 0 && !read && now.Sub(v.readAt) >= jwkSetRefreshInterval {
		if err := v.read(ctx, now); err != nil {
			return nil, err
		}
		found = fitting(v.keys, header)
	}
	return found, nil
}

func (v *JWTAccessTokenVerifier) read(ctx context.Context, now time.Time) error {
	status, body, err := getFrom(ctx, v.client, v.jwkSetURI)
	if err != nil {
		// the JWK Set URL is not named: it may be the one the metadata of the issuer names
		return said(err, "the keys of the issuer could not be read")
	}
	if status < 200 || status > 299 {
		return said(nil, "the keys of the issuer could not be read: the JWK Set endpoint answered with status %d", status)
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(body, &set); err != nil || set.Keys == nil {
		return said(nil, "the keys of the issuer could not be read: no JWK Set")
	}
	keys := make([]jose.JSONWebKey, 0, len(set.Keys))
	for _, raw := range set.Keys {
		// each on its own: a key of a kind that is not known here does not take the others
		// with it
		var key jose.JSONWebKey
		if err := key.UnmarshalJSON(raw); err == nil && isPublicSigningKey(&key) {
			keys = append(keys, key)
		}
	}
	v.keys = keys
	v.readAt = now
	return nil
}

func fitting(keys []jose.JSONWebKey, header jose.Header) []jose.JSONWebKey {
	var found []jose.JSONWebKey
	for _, key := range keys {
		if header.KeyID != "" && key.KeyID != header.KeyID {
			continue
		}
		if key.Use != "" && key.Use != "sig" {
			continue
		}
		if key.Algorithm != "" && key.Algorithm != header.Algorithm {
			continue
		}
		_, rsaKey := key.Key.(*rsa.PublicKey)
		if rsaKey != (strings.HasPrefix(header.Algorithm, "RS") || strings.HasPrefix(header.Algorithm, "PS")) {
			continue
		}
		found = append(found, key)
	}
	return found
}

// isPublicSigningKey reports whether a key is a public RSA or EC key.
func isPublicSigningKey(key *jose.JSONWebKey) bool {
	switch key.Key.(type) {
	case *rsa.PublicKey, *ecdsa.PublicKey:
		return true
	}
	return false
}

// secondsOf reads seconds since the epoch, as exp, nbf and iat are (RFC 7519, section 2).
func secondsOf(value any) (time.Time, bool) {
	switch number := value.(type) {
	case json.Number:
		if seconds, err := number.Int64(); err == nil {
			return time.Unix(seconds, 0), true
		}
		if seconds, err := number.Float64(); err == nil {
			return time.Unix(int64(seconds), 0), true
		}
	case float64:
		return time.Unix(int64(number), 0), true
	case int64:
		return time.Unix(number, 0), true
	case int:
		return time.Unix(int64(number), 0), true
	}
	return time.Time{}, false
}

// ---- the metadata of an authorization server

// AuthorizationServerJWKSetURI is where the keys of an authorization server are, as its
// metadata says (jwks_uri). The metadata is looked for where OpenID Connect Discovery 1.0,
// section 4 has it, then where RFC 8414, section 5 and section 3 have it. It fails if the
// metadata is at no URL that may be called, cannot be read, is not of the issuer (RFC 8414,
// section 3.3), names no keys or names them at a URL that may not be called
// (SsfAuthorizationServerMetadata in Java).
func AuthorizationServerJWKSetURI(ctx context.Context, issuer string, client *http.Client, settings OAuth2Settings) (string, error) {
	locations, err := metadataLocations(issuer)
	if err != nil {
		return "", err
	}
	if !AuthorizationServerMetadataMayBeRead(issuer, settings) {
		return "", said(nil, "issuer must be an https URL, or an http URL of a loopback address or one that is allowed for development")
	}
	client = withoutRedirects(client)
	var failures []string
	for _, location := range locations {
		// each of them: RFC 8414 puts the document at the root of the host, where a pattern
		// that allows the issuer for development may not reach
		if target, err := url.Parse(location); err != nil || !settings.AllowsURL(target) {
			failures = append(failures, ssf.TextForMessage(location)+": not https, and not allowed for development")
			continue
		}
		status, body, err := getFrom(ctx, client, location)
		if err != nil {
			failures = append(failures, ssf.TextForMessage(location)+": "+reasonOf(err))
			continue
		}
		if status < 200 || status > 299 {
			failures = append(failures, fmt.Sprintf("%s: HTTP %d", ssf.TextForMessage(location), status))
			continue
		}
		metadata, err := ssf.ParseClaims(body)
		if err != nil {
			failures = append(failures, ssf.TextForMessage(location)+": no JSON")
			continue
		}
		if named, _ := metadata["issuer"].(string); named != issuer {
			// what the other side says it is is not quoted
			return "", said(nil, "the metadata at %s is of another issuer than %s", ssf.TextForMessage(location), ssf.TextForMessage(issuer))
		}
		jwksURI, ok := metadata["jwks_uri"].(string)
		if !ok {
			return "", said(nil, "the metadata at %s names no jwks_uri", ssf.TextForMessage(location))
		}
		if keys, err := url.Parse(jwksURI); err != nil || !settings.AllowsURL(keys) {
			return "", said(nil, "the jwks_uri of the metadata at %s cannot be used: it has to be an https URL, or an http URL of a "+
				"loopback address or one that is allowed for development", ssf.TextForMessage(location))
		}
		return jwksURI, nil
	}
	return "", said(nil, "the metadata of %s could not be read: %s", ssf.TextForMessage(issuer), strings.Join(failures, "; "))
}

// AuthorizationServerMetadataMayBeRead reports whether the metadata of an issuer may be read:
// one of the URLs it is at is one the settings allow. The issuer itself is not called and not
// asked about: one without a path, http://keycloak:8080, does not fit a pattern such as
// http://keycloak:8080/*, which its metadata does.
func AuthorizationServerMetadataMayBeRead(issuer string, settings OAuth2Settings) bool {
	locations, err := metadataLocations(issuer)
	if err != nil {
		return false
	}
	for _, location := range locations {
		if target, err := url.Parse(location); err == nil && settings.AllowsURL(target) {
			return true
		}
	}
	return false
}

// CheckAuthorizationServerIssuer checks that an issuer is one whose metadata has a place: RFC
// 8414, section 2 has the issuer of an authorization server as a URL with a host and without a
// query or a fragment, and it has no user information, as nothing logs in with an issuer. https:/login.example/realm, with one slash, has no host, and the
// locations made of it would be ones of a host that is not there. Whether the metadata may be
// called is another question, see AuthorizationServerMetadataMayBeRead, which is false for
// such an issuer as well: ask this first to say what is wrong with it.
func CheckAuthorizationServerIssuer(issuer string) (*url.URL, error) {
	if strings.TrimSpace(issuer) == "" {
		return nil, said(nil, "issuer must not be empty")
	}
	parsed, err := url.Parse(issuer)
	if err != nil {
		return nil, said(nil, "the issuer %s is no URL", ssf.TextForMessage(issuer))
	}
	if !strings.EqualFold(parsed.Scheme, "https") && !strings.EqualFold(parsed.Scheme, "http") {
		return nil, said(nil, "the issuer %s is no https URL", ssf.TextForMessage(issuer))
	}
	if parsed.Hostname() == "" {
		return nil, said(nil, "the issuer %s is no URL of an authorization server: it needs a host, as in https://host/path", ssf.TextForMessage(issuer))
	}
	if parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" || strings.Contains(issuer, "#") {
		return nil, said(nil, "the issuer %s is no URL of an authorization server: it may have no query and no fragment", ssf.TextForMessage(issuer))
	}
	if ssf.HasUserInfo(parsed) {
		return nil, said(nil, "the issuer %s is no URL of an authorization server: it may have no user information", ssf.TextForMessage(issuer))
	}
	return parsed, nil
}

func metadataLocations(issuer string) ([]string, error) {
	parsed, err := CheckAuthorizationServerIssuer(issuer)
	if err != nil {
		return nil, err
	}
	base := strings.TrimSuffix(issuer, "/")
	origin := parsed.Scheme + "://" + parsed.Host
	path := strings.TrimSuffix(parsed.EscapedPath(), "/")
	// OpenID Connect Discovery 1.0, section 4; then the same document where RFC 8414, section
	// 5 has an authorization server with a path put it for clients that know it by that name;
	// then RFC 8414, section 3
	var locations []string
	for _, location := range []string{base + "/.well-known/openid-configuration", origin + "/.well-known/openid-configuration" + path,
		origin + "/.well-known/oauth-authorization-server" + path} {
		if !oneOf(locations, location) {
			locations = append(locations, location)
		}
	}
	return locations, nil
}
