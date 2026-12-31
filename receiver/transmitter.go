package receiver

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/easyssf/easyssf-go/ssf"
)

// The transmitter as the receiver sees it: its metadata, how it is reached and what its URLs
// must look like, the access token to call it with, and everything the receiver holds for it
// (a port of transmitter.rs of the Rust port and of org.easyssf.receiver.transmitter).

// WellKnownPath is where a transmitter publishes its metadata (SSF 1.0, section 7.2).
const WellKnownPath = "/.well-known/ssf-configuration"

// DefaultHTTPTimeout is how long a call to the transmitter waits for its response when nothing
// else is configured: 5 seconds, as in the Java library. A long poll waits for its hold time plus
// a margin instead.
const DefaultHTTPTimeout = 5 * time.Second

// DefaultMaxResponseSize bounds what the receiver reads from the transmitter when nothing else is
// configured: 4 MiB, as in the Java library. Metadata, JWK Sets, stream configurations and poll
// responses stay far below it, and an endpoint must not be able to exhaust the receiver's memory.
const DefaultMaxResponseSize int64 = 4 << 20

// ErrResponseTooLarge is the error of a call whose response body is larger than the configured
// maximum (easyssf.receiver.http.max-response-size). The body is not buffered and the call fails
// as if no response was received; it is not tried again, the transmitter would send the same.
var ErrResponseTooLarge = errors.New("the response of the SSF transmitter is larger than the maximum")

// URIPolicy says what the issuer of a transmitter and the endpoints it publishes must look like.
// SSF requires https and an issuer without query or fragment. Loopback addresses (localhost,
// 127.0.0.1, ::1) may use http, so that a transmitter on the developer's machine works;
// AllowInsecureHTTP extends that to every host, for test setups only: the metadata of the
// transmitter decides where keys come from, and without TLS anyone on the path can change it.
type URIPolicy struct {
	AllowInsecureHTTP bool
}

// IsInsecure reports whether the URL uses plain http.
func IsInsecure(u *url.URL) bool { return strings.EqualFold(u.Scheme, "http") }

// IsLoopback reports whether the host of the URL is a loopback address: localhost or a name
// under it (RFC 6761), an address of 127.0.0.0/8, ::1 or an IPv4-mapped one of those. A name
// that merely starts with "127." (127.attacker.example) is not: that is a host name resolved by
// DNS, which goes wherever its owner points it.
//
// It is ssf.IsLoopback, which a transmitter asks as well.
func IsLoopback(u *url.URL) bool { return ssf.IsLoopback(u) }

// CheckIssuer checks the issuer of a transmitter and returns it as a URL.
func (p URIPolicy) CheckIssuer(issuer string) (*url.URL, error) {
	u, err := parseAbsolute(issuer, "transmitter issuer")
	if err != nil {
		return nil, err
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" {
		return nil, said(nil, "transmitter issuer must not have a query or fragment")
	}
	if ssf.HasUserInfo(u) {
		// an issuer names a transmitter, it is the iss of its SETs: nothing to log in with
		return nil, said(nil, "transmitter issuer must not have user information")
	}
	return u, p.checkScheme(u, "transmitter issuer")
}

// CheckRedirect decides whether a redirect of a call to the transmitter is followed: only within
// the origin of the request that was redirected, the same scheme, host and port (credentials and
// headers must not leave the transmitter, and another port is another service), only where the
// scheme passes the policy, and at most 10 times. Every call to a transmitter applies it,
// whatever the http.Client's own CheckRedirect.
func (p URIPolicy) CheckRedirect(target *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return said(nil, "the SSF transmitter redirected more than 10 times")
	}
	original := via[0].URL
	if !SameOrigin(target.URL, original) {
		// neither URL is named: both are the transmitter's and may hold a token
		return said(nil, "the SSF transmitter redirected to another origin, which is not followed")
	}
	return p.CheckEndpoint(target.URL, "the redirect target")
}

// SameOrigin reports whether the URLs have the same scheme, host and effective port, the port
// being 443 for https and 80 for http when none is given (RFC 6454, section 4).
func SameOrigin(a, b *url.URL) bool {
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Hostname(), b.Hostname()) && effectivePort(a) == effectivePort(b)
}

func effectivePort(u *url.URL) string {
	if port := u.Port(); port != "" {
		return port
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return "443"
	case "http":
		return "80"
	}
	return ""
}

// redirecting is the client with the policy's CheckRedirect, a shallow copy so that the
// caller's client is left alone.
func (p URIPolicy) redirecting(client *http.Client) *http.Client {
	copied := *orDefault(client)
	copied.CheckRedirect = p.CheckRedirect
	return &copied
}

// CheckEndpoint checks an endpoint of the transmitter: its metadata, JWK Set, stream management
// or poll endpoint. description says what the endpoint is, for the message, which never names
// the URL: it is one of the transmitter, which may put a token into it, and the message ends up
// in logs and in the health of an application.
func (p URIPolicy) CheckEndpoint(u *url.URL, description string) error {
	if u == nil {
		return said(nil, "%s must not be nil", description)
	}
	if _, err := parseAbsolute(u.String(), description); err != nil {
		return err
	}
	if u.Fragment != "" || u.RawFragment != "" {
		return said(nil, "%s must not have a fragment", description)
	}
	if ssf.HasUserInfo(u) {
		// nothing of SSF needs it, RFC 9110, section 4.2.4 deprecates it, and a password in a
		// URL ends up where URLs do
		return said(nil, "%s must not have user information", description)
	}
	return p.checkScheme(u, description)
}

func (p URIPolicy) checkScheme(u *url.URL, description string) error {
	scheme := strings.ToLower(u.Scheme)
	if scheme == "https" || (scheme == "http" && (p.AllowInsecureHTTP || IsLoopback(u))) {
		return nil
	}
	return said(nil, "%s must use https", description)
}

func parseAbsolute(value, description string) (*url.URL, error) {
	u, err := url.Parse(value)
	if err != nil {
		// without what url.Parse says of it, which quotes the text as it is
		return nil, said(nil, "%s is not a valid URI", description)
	}
	if !u.IsAbs() || u.Host == "" {
		return nil, said(nil, "%s must be an absolute URI with a host", description)
	}
	return u, nil
}

// DeriveMetadataURLs derives the metadata locations for an issuer. SSF 1.0 (section 7.2) inserts
// /.well-known/ssf-configuration between the host and the path of the issuer. Transmitters that
// grew out of OpenID providers tend to append it to the issuer instead, so that location is used
// as a fallback.
func DeriveMetadataURLs(issuer string) ([]*url.URL, error) {
	u, err := parseAbsolute(issuer, "transmitter issuer")
	if err != nil {
		return nil, err
	}
	base := u.Scheme + "://" + u.Host
	path := strings.TrimRight(u.Path, "/")
	var urls []*url.URL
	for _, candidate := range []string{base + WellKnownPath + path, base + path + WellKnownPath} {
		if len(urls) > 0 && urls[0].String() == candidate {
			continue
		}
		parsed, err := url.Parse(candidate)
		if err != nil {
			return nil, fmt.Errorf("cannot derive the metadata location of %s: %w", issuer, err)
		}
		urls = append(urls, parsed)
	}
	return urls, nil
}

// MetadataResolver resolves the TransmitterMetadata of the transmitter. The metadata is fetched
// on first use and cached once it was retrieved successfully, so a receiver can start even when
// the transmitter is not reachable.
type MetadataResolver struct {
	// Timeout is how long a fetch waits for the response; DefaultHTTPTimeout if zero.
	Timeout time.Duration
	// MaxResponseSize is the largest metadata document read, in bytes; DefaultMaxResponseSize if
	// zero.
	MaxResponseSize int64
	// Authorizer adds what the fetch needs, for example an API key; nothing if nil.
	Authorizer Authorizer
	// Retry says how a failed fetch is tried again; not at all if zero.
	Retry RetryOptions

	issuer   string
	urls     []*url.URL
	client   *http.Client
	policy   URIPolicy
	log      *slog.Logger
	mu       sync.Mutex
	metadata *ssf.TransmitterMetadata
	warned   bool
}

// NewMetadataResolver is a resolver for the metadata of the transmitter with the given issuer,
// at metadataURL or, if nil, at the locations derived from the issuer. It fails if the issuer or
// the metadata URL is not acceptable to the policy. A nil client is http.DefaultClient.
func NewMetadataResolver(issuer string, metadataURL *url.URL, client *http.Client, policy URIPolicy, log *slog.Logger) (*MetadataResolver, error) {
	if _, err := policy.CheckIssuer(issuer); err != nil {
		return nil, err
	}
	var urls []*url.URL
	if metadataURL != nil {
		if err := policy.CheckEndpoint(metadataURL, "transmitter metadata URL"); err != nil {
			return nil, err
		}
		urls = []*url.URL{metadataURL}
	} else {
		var err error
		if urls, err = DeriveMetadataURLs(issuer); err != nil {
			return nil, err
		}
	}
	return &MetadataResolver{issuer: issuer, urls: urls, client: orDefault(client), policy: policy, log: orDiscard(log)}, nil
}

// Issuer is the issuer of the transmitter.
func (r *MetadataResolver) Issuer() string { return r.issuer }

// Policy is the URI policy the resolver checks the metadata locations, the endpoints and the
// redirects with.
func (r *MetadataResolver) Policy() URIPolicy { return r.policy }

// MetadataURLs are the locations the metadata is looked up at, in order.
func (r *MetadataResolver) MetadataURLs() []*url.URL { return r.urls }

// Resolved is the metadata if it was retrieved already, without retrieving it.
func (r *MetadataResolver) Resolved() *ssf.TransmitterMetadata {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.metadata
}

// Resolve returns the metadata, fetching it on first use. Concurrent callers wait for one fetch.
func (r *MetadataResolver) Resolve(ctx context.Context) (*ssf.TransmitterMetadata, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.metadata != nil {
		return r.metadata, nil
	}
	var failures joinedErrors
	for _, u := range r.urls {
		metadata, err := r.fetch(ctx, u)
		if err == nil {
			r.log.Info("Resolved SSF transmitter metadata", "transmitter", r.issuer, "url", ssf.URLForMessage(u))
			r.metadata = metadata
			return metadata, nil
		}
		r.log.Debug("Could not resolve SSF transmitter metadata", "url", ssf.URLForMessage(u), "error", reasonOf(err))
		failures = append(failures, said(err, "%s", ssf.URLForMessage(u)))
	}
	return nil, unavailable(failures, "could not resolve SSF transmitter metadata")
}

// joinedErrors are several errors in one line, separated by "; ", that errors.Is and errors.As
// see each of.
type joinedErrors []error

func (e joinedErrors) Error() string {
	messages := make([]string, 0, len(e))
	for _, err := range e {
		messages = append(messages, err.Error())
	}
	return strings.Join(messages, "; ")
}

func (e joinedErrors) Unwrap() []error { return e }

func (r *MetadataResolver) fetch(ctx context.Context, u *url.URL) (*ssf.TransmitterMetadata, error) {
	body, err := getJSON(WithEndpoint(ctx, EndpointMetadata), r.client, r.Authorizer, r.policy, r.Retry, r.Timeout, r.MaxResponseSize, u, "application/json")
	if err != nil {
		return nil, err
	}
	claims, err := ssf.ParseClaims(body)
	if err != nil {
		return nil, said(err, "the metadata is not JSON")
	}
	if issuer := ssf.StringMember(claims, "issuer"); issuer != r.issuer {
		// not the issuer it names, which is text of the transmitter
		return nil, said(nil, "the SSF transmitter metadata is of another issuer than the configured transmitter issuer %s", ssf.TextForMessage(r.issuer))
	}
	var jwksURI *url.URL
	if value := ssf.StringMember(claims, "jwks_uri"); value != "" {
		if jwksURI, err = url.Parse(value); err != nil {
			// without the text and what url.Parse says of it, which quotes the text
			return nil, said(nil, "jwks_uri is not a valid URL")
		}
	}
	metadata := ssf.NewTransmitterMetadata(r.issuer, jwksURI, claims)
	return metadata, r.checkEndpoints(metadata)
}

// The metadata controls where keys and stream operations come from, so its endpoints are held
// to the same standard as the issuer.
func (r *MetadataResolver) checkEndpoints(metadata *ssf.TransmitterMetadata) error {
	endpoints := []struct {
		url  *url.URL
		name string
	}{
		{metadata.JWKSURI(), "jwks_uri"},
		{metadata.ConfigurationEndpoint(), "configuration_endpoint"},
		{metadata.StatusEndpoint(), "status_endpoint"},
		{metadata.AddSubjectEndpoint(), "add_subject_endpoint"},
		{metadata.RemoveSubjectEndpoint(), "remove_subject_endpoint"},
		{metadata.VerificationEndpoint(), "verification_endpoint"},
	}
	var insecure []string
	for _, endpoint := range endpoints {
		if endpoint.url == nil {
			continue
		}
		if err := r.policy.CheckEndpoint(endpoint.url, "SSF transmitter metadata "+endpoint.name); err != nil {
			return err
		}
		if IsInsecure(endpoint.url) && !IsLoopback(endpoint.url) {
			insecure = append(insecure, endpoint.name)
		}
	}
	if len(insecure) > 0 && r.policy.AllowInsecureHTTP && !r.warned {
		r.warned = true
		r.log.Warn("The SSF transmitter publishes endpoints without TLS, accepted because insecure http is allowed. For development only",
			"transmitter", r.issuer, "endpoints", insecure)
	}
	return nil
}

// httpResponse is what a call to the transmitter answered with, whatever the status.
type httpResponse struct {
	status int
	header http.Header
	body   []byte
	// sent are the headers of the request as it was authorized
	sent http.Header
}

func (r *httpResponse) successful() bool { return r.status >= 200 && r.status < 300 }

// send performs one request, authorized by authorizer if not nil, and returns the response
// whatever its status; an error means no response was received. A body larger than
// maxResponseSize (DefaultMaxResponseSize if zero) fails the call with ErrResponseTooLarge. The
// request waits timeout (DefaultHTTPTimeout if zero) unless ctx has an earlier deadline. A
// redirect is followed only to the same host and only where policy allows, see
// URIPolicy.CheckRedirect.
func send(ctx context.Context, client *http.Client, authorizer Authorizer, policy URIPolicy, timeout time.Duration, maxResponseSize int64, method string, u *url.URL, headers map[string]string, body []byte) (*httpResponse, error) {
	if timeout <= 0 {
		timeout = DefaultHTTPTimeout
	}
	if maxResponseSize <= 0 {
		maxResponseSize = DefaultMaxResponseSize
	}
	client = policy.redirecting(client)
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	request, err := http.NewRequestWithContext(ctx, method, u.String(), reader)
	if err != nil {
		// what http.NewRequest says quotes the URL
		return nil, said(err, "the request could not be made")
	}
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	if authorizer != nil {
		if err := authorizer.Authorize(ctx, request); err != nil {
			return nil, err
		}
	}
	sent := request.Header.Clone()
	response, err := client.Do(request)
	if err != nil {
		var refused *ownError
		if errors.As(err, &refused) {
			// a redirect the policy refuses, in the words of the policy
			return nil, &ssf.HTTPError{Message: refused.message, Cause: err}
		}
		// by its type: the error of an http.Client quotes the URL of the request with its
		// query, and what a transport of the application says may quote it as well
		return nil, ssf.RequestFailed(err)
	}
	// closing the body ends a response that is cut off early
	defer response.Body.Close()
	if response.ContentLength > maxResponseSize {
		return nil, &ssf.HTTPError{Cause: ErrResponseTooLarge, Message: fmt.Sprintf("%v (%d bytes): it is %d bytes", ErrResponseTooLarge, maxResponseSize, response.ContentLength)}
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxResponseSize+1))
	if err != nil {
		return nil, &ssf.HTTPError{Cause: err, Message: "the response could not be read: " + ssf.ReasonOf(err)}
	}
	if int64(len(data)) > maxResponseSize {
		return nil, &ssf.HTTPError{Cause: ErrResponseTooLarge, Message: fmt.Sprintf("%v (%d bytes) and was cut off", ErrResponseTooLarge, maxResponseSize)}
	}
	return &httpResponse{status: response.StatusCode, header: response.Header, body: data, sent: sent}, nil
}

// getJSON performs a GET, tried again per retry, and returns the body of a 2xx response.
func getJSON(ctx context.Context, client *http.Client, authorizer Authorizer, policy URIPolicy, retry RetryOptions, timeout time.Duration, maxResponseSize int64, u *url.URL, accept string) ([]byte, error) {
	response, err := retrying(ctx, retry, func(ctx context.Context) (*httpResponse, error) {
		return send(ctx, client, authorizer, policy, timeout, maxResponseSize, http.MethodGet, u, map[string]string{"Accept": accept}, nil)
	})
	if err != nil {
		return nil, err
	}
	if !response.successful() {
		return nil, said(nil, "the transmitter answered with status %d", response.status)
	}
	return response.body, nil
}

// exchange calls an endpoint of the transmitter, authorized by authorizer, with a JSON body if
// not nil, tried again per retry, and once more when the transmitter answers 401 and the
// authorizer, told to invalidate its token, authorizes the request differently: the access token
// expired or was revoked and there is a new one. An authorizer that has no other token, a
// configured one for example, is not asked the same question twice. The response comes back
// whatever its status; an error means the request could not be authorized or no response was
// received.
func exchange(ctx context.Context, client *http.Client, authorizer Authorizer, policy URIPolicy, retry RetryOptions, timeout time.Duration, maxResponseSize int64, method string, u *url.URL, jsonBody []byte) (*httpResponse, error) {
	headers := map[string]string{"Accept": "application/json"}
	if jsonBody != nil {
		headers["Content-Type"] = "application/json"
	}
	call := func(ctx context.Context) (*httpResponse, error) {
		return send(ctx, client, authorizer, policy, timeout, maxResponseSize, method, u, headers, jsonBody)
	}
	response, err := retrying(ctx, retry, call)
	if err != nil {
		return nil, err
	}
	if response.status == http.StatusUnauthorized && invalidate(authorizer) {
		changed, err := authorizesDifferently(ctx, authorizer, timeout, method, u, headers, response.sent)
		if err != nil {
			return nil, err
		}
		if changed {
			return retrying(ctx, retry, call)
		}
	}
	return response, nil
}

// authorizesDifferently reports whether the authorizer now sends other headers than the ones a
// request was sent with: whether trying the request again asks the transmitter another question.
func authorizesDifferently(ctx context.Context, authorizer Authorizer, timeout time.Duration, method string, u *url.URL, headers map[string]string, sent http.Header) (bool, error) {
	if timeout <= 0 {
		timeout = DefaultHTTPTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	probe, err := http.NewRequestWithContext(ctx, method, u.String(), nil)
	if err != nil {
		return false, err
	}
	for name, value := range headers {
		probe.Header.Set(name, value)
	}
	if err := authorizer.Authorize(ctx, probe); err != nil {
		return false, err
	}
	return !reflect.DeepEqual(probe.Header, sent), nil
}

// TokenProvider provides the access token the receiver authenticates with when it calls the
// stream management and poll endpoints of the transmitter. Implement it to obtain the token in
// another way than the built-in ones: NoToken, FixedToken and ClientCredentialsTokenProvider.
// A provider that also implements TokenInvalidator is told when the transmitter rejected the
// token.
type TokenProvider interface {
	// AccessToken is the token to send as bearer token, "" to call the transmitter without
	// authentication. A TransmitterUnavailableError says the token could not be obtained.
	AccessToken(ctx context.Context) (string, error)
}

// TokenInvalidator is implemented by a TokenProvider that caches tokens: Invalidate is called
// when the transmitter rejected the access token (HTTP 401), so that the next AccessToken is a
// new one.
type TokenInvalidator interface {
	Invalidate()
}

// FixedToken is a TokenProvider that always sends the same token, for transmitters that hand out
// long-lived tokens.
type FixedToken string

// AccessToken implements TokenProvider.
func (t FixedToken) AccessToken(context.Context) (string, error) { return string(t), nil }

// NoToken is a TokenProvider for transmitters whose endpoints need no authentication.
type NoToken struct{}

// AccessToken implements TokenProvider.
func (NoToken) AccessToken(context.Context) (string, error) { return "", nil }

// ClientCredentialsOptions say how a ClientCredentialsTokenProvider obtains tokens. Start from
// DefaultClientCredentialsOptions.
type ClientCredentialsOptions struct {
	// Scopes are the scopes to request, none by default.
	Scopes []string
	// AuthenticateWithRequestBody sends the client credentials in the request body
	// (client_secret_post) instead of with HTTP basic authentication (client_secret_basic,
	// RFC 6749, section 2.3.1). Without effect on a client that authenticates with its
	// certificate (NewTLSClientAuthTokenProvider) or with a JWT (NewPrivateKeyJWTTokenProvider,
	// NewClientAssertionTokenProvider).
	AuthenticateWithRequestBody bool
	// ClientAssertionAlgorithm is the JWS algorithm of the client assertion of
	// NewPrivateKeyJWTTokenProvider, when the default for the key does not suit the
	// authorization server: RS256, RS384, RS512, PS256, PS384 or PS512 for an RSA key.
	ClientAssertionAlgorithm jose.SignatureAlgorithm
	// ClientAssertionAudience is the aud of the client assertion of
	// NewPrivateKeyJWTTokenProvider, for an authorization server that expects its issuer
	// identifier there instead of the token endpoint; the token endpoint if "". Without effect
	// on an assertion the client is given (NewClientAssertionTokenProvider).
	ClientAssertionAudience string
	// ClientAssertionCertificate makes the client assertion of NewPrivateKeyJWTTokenProvider
	// name the certificate of its key, for an authorization server that has a certificate
	// registered for the client and finds it by its thumbprint instead of a kid: the assertion
	// carries the x5t#S256 header, the SHA-256 thumbprint of the DER encoding of the certificate
	// (RFC 7515, section 4.1.8). Microsoft Entra ID requires it ("Microsoft identity platform
	// certificate credentials", which also asks for the algorithm PS256, see
	// ClientAssertionAlgorithm). The kid is sent as well if one is given. A certificate that is
	// not the one of the private key is refused. nil names none.
	ClientAssertionCertificate *x509.Certificate
	// ExpirySafetyWindow is how long before its expiry a token is renewed, 30 seconds by
	// default; never more than a quarter of the token's lifetime.
	ExpirySafetyWindow time.Duration
	// AdditionalParameters are form parameters to send with the token request in addition to
	// the grant, for extensions of the token endpoint; grant_type and scope are not replaced.
	AdditionalParameters map[string]string
	// Policy decides which redirects of the token endpoint are followed; the strict one (https,
	// or http on loopback) by default.
	Policy URIPolicy
	// Timeout is how long the token request waits; DefaultHTTPTimeout if zero.
	Timeout time.Duration
	// MaxResponseSize is the largest token response read, in bytes; DefaultMaxResponseSize if
	// zero.
	MaxResponseSize int64
	// Clock is the clock the expiry is measured by.
	Clock Clock
	// Log is where the provider warns about a key that is being deprecated; discarded if nil.
	Log *slog.Logger
}

// DefaultClientCredentialsOptions are the defaults: basic authentication, a 30 second safety
// window.
func DefaultClientCredentialsOptions() ClientCredentialsOptions {
	return ClientCredentialsOptions{ExpirySafetyWindow: 30 * time.Second, Clock: SystemClock}
}

// ClientCredentialsTokenProvider is a TokenProvider that obtains access tokens with the OAuth2
// client credentials grant (RFC 6749, section 4.4) and caches them until shortly before they
// expire.
//
// The client authenticates with its secret (client_secret_basic, or client_secret_post with
// ClientCredentialsOptions.AuthenticateWithRequestBody), or with its TLS client certificate, see
// NewTLSClientAuthTokenProvider, or with a JWT it signs with its private key, see
// NewPrivateKeyJWTTokenProvider, or with a JWT of the platform it runs on, see
// NewClientAssertionTokenProvider.
type ClientCredentialsTokenProvider struct {
	client          *http.Client
	tokenURL        *url.URL
	clientID        string
	clientSecret    string
	options         ClientCredentialsOptions
	authentication  clientAuthentication
	assertionSigner jose.Signer
	assertions      ClientAssertionProvider
	mu              sync.Mutex
	cached          string
	expiresAt       time.Time
}

// NewClientCredentialsTokenProvider is a provider that requests tokens at tokenURL for a client
// that authenticates with its secret. A nil client is http.DefaultClient.
func NewClientCredentialsTokenProvider(client *http.Client, tokenURL *url.URL, clientID, clientSecret string, options ClientCredentialsOptions) *ClientCredentialsTokenProvider {
	if options.Clock == nil {
		options.Clock = SystemClock
	}
	return &ClientCredentialsTokenProvider{client: orDefault(client), tokenURL: tokenURL, clientID: clientID, clientSecret: clientSecret, options: options}
}

// AccessToken implements TokenProvider.
func (p *ClientCredentialsTokenProvider) AccessToken(ctx context.Context) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cached != "" && p.options.Clock().Before(p.expiresAt) {
		return p.cached, nil
	}
	token, expiresAt, err := p.requestToken(ctx)
	if err != nil {
		return "", err
	}
	p.cached, p.expiresAt = token, expiresAt
	return token, nil
}

// Invalidate implements TokenInvalidator: the next AccessToken requests a new token.
func (p *ClientCredentialsTokenProvider) Invalidate() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.cached = ""
}

func (p *ClientCredentialsTokenProvider) requestToken(ctx context.Context) (string, time.Time, error) {
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	if len(p.options.Scopes) > 0 {
		form.Set("scope", strings.Join(p.options.Scopes, " "))
	}
	for name, value := range p.options.AdditionalParameters {
		if name != "grant_type" && name != "scope" {
			form.Set(name, value)
		}
	}
	headers := map[string]string{"Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded"}
	switch {
	case p.authentication == authenticateWithPrivateKeyJWT || p.authentication == authenticateWithClientAssertion:
		var assertion string
		var err error
		if p.authentication == authenticateWithClientAssertion {
			assertion, err = p.providedClientAssertion(ctx)
		} else {
			assertion, err = p.signedClientAssertion()
		}
		if err != nil {
			return "", time.Time{}, err
		}
		// RFC 7523, section 2.2; client_id is not needed, but some servers ask for it
		if p.clientID != "" {
			form.Set("client_id", p.clientID)
		}
		form.Set("client_assertion_type", clientAssertionType)
		form.Set("client_assertion", assertion)
	case p.authentication == authenticateWithTLS:
		// RFC 8705, section 2: the certificate authenticates, client_id tells whose
		form.Set("client_id", p.clientID)
	case p.options.AuthenticateWithRequestBody:
		form.Set("client_id", p.clientID)
		form.Set("client_secret", p.clientSecret)
	default:
		// RFC 6749, section 2.3.1: client identifier and secret are form-urlencoded before they
		// are joined, the authorization server decodes them
		headers["Authorization"] = "Basic " + base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(p.clientID)+":"+url.QueryEscape(p.clientSecret)))
	}
	response, err := send(WithEndpoint(ctx, EndpointToken), p.client, nil, p.options.Policy, p.options.Timeout, p.options.MaxResponseSize, http.MethodPost, p.tokenURL, headers, []byte(form.Encode()))
	if err != nil {
		return "", time.Time{}, unavailable(err, "could not obtain an access token for the SSF transmitter from %s", ssf.URLForMessage(p.tokenURL))
	}
	if !response.successful() {
		return "", time.Time{}, unavailable(nil, "could not obtain an access token for the SSF transmitter from %s: the token endpoint answered with status %d", ssf.URLForMessage(p.tokenURL), response.status)
	}
	var body struct {
		AccessToken string      `json:"access_token"`
		ExpiresIn   json.Number `json:"expires_in"`
	}
	if err := json.Unmarshal(response.body, &body); err != nil {
		return "", time.Time{}, unavailable(err, "could not obtain an access token for the SSF transmitter from %s", ssf.URLForMessage(p.tokenURL))
	}
	if strings.TrimSpace(body.AccessToken) == "" {
		return "", time.Time{}, unavailable(nil, "the token response of %s has no access_token", ssf.URLForMessage(p.tokenURL))
	}
	expiresIn := int64(60)
	if n, err := body.ExpiresIn.Int64(); err == nil && n > 0 {
		expiresIn = n
	} else if f, err := body.ExpiresIn.Float64(); err == nil && f > 0 {
		expiresIn = int64(f)
	}
	// renew ahead of the expiry, but still use a short-lived token for most of its lifetime
	window := p.options.ExpirySafetyWindow
	if quarter := time.Duration(expiresIn/4) * time.Second; window > quarter {
		window = quarter
	}
	return body.AccessToken, p.options.Clock().Add(time.Duration(expiresIn) * time.Second).Add(-window), nil
}

// Transmitter is one transmitter as the receiver holds it: its settings, how its SETs are
// verified, how it is called, the stream of the receiver at it, and the background work for it.
// Receiver.New builds one per configured transmitter; WithTransmitterCustomizer replaces parts
// before the receiver is assembled, and an application that assembles a receiver by hand fills
// one in directly.
type Transmitter struct {
	// Name is the name of the transmitter, DefaultTransmitterName for an unnamed one.
	Name string
	// Issuer is the issuer of the transmitter, the iss of its SETs.
	Issuer string
	// Config are the settings the transmitter was built from, zero if it was not.
	Config TransmitterConfig
	// Metadata resolves the metadata of the transmitter.
	Metadata *MetadataResolver
	// Keys supplies the JWK Set the SETs are verified against.
	Keys JWKSetSource
	// Verifier verifies the SETs of the transmitter.
	Verifier Verifier
	// Tokens authenticates the receiver at the transmitter; nil if the transmitter is not
	// called.
	Tokens TokenProvider
	// Authorizer is what the calls to the transmitter go through: the bearer token of Tokens
	// and the configured headers.
	Authorizer Authorizer
	// StreamClient calls the stream management API; nil if the transmitter is not called.
	StreamClient *StreamClient
	// Stream holds the stream of the receiver at the transmitter once it is known.
	Stream *ReceiverStream
	// Verification validates verification events of the transmitter; one that checks the
	// identifier of Stream by default.
	Verification *StreamVerification
	// Registrar looks the stream up or registers it; nil if the stream is neither looked up
	// nor managed.
	Registrar *StreamRegistrar
	// Poller polls the transmitter; nil with push delivery.
	Poller *Poller
	// AutoStartPolling says whether Start starts the Poller; poll.auto-startup.
	AutoStartPolling bool
	// PushAuthorizationHeader is the Authorization header the transmitter has to send to the
	// push endpoint, "" if none is expected.
	PushAuthorizationHeader string
	// SubjectIssuers are the issuers the transmitter is responsible for besides its own; its
	// events take effect on the users, sessions and tokens of its own issuer and these only,
	// see Context.SubjectIssuers. An identity provider is responsible for its own users; a
	// transmitter that is a service of its own, next to the identity provider that issues the
	// tokens, is given the issuer of that.
	SubjectIssuers []string

	// wakesPoller records that Start made the registrar wake the poller, so that it is done once
	wakesPoller bool
}

// String is the name and issuer.
func (t *Transmitter) String() string { return fmt.Sprintf("%s (%s)", t.Name, t.Issuer) }

// Start starts the background work: looking up or registering the stream, and polling. The
// first poll follows the registration at once: the registrar wakes the poller.
//
// Start and Stop are not safe for concurrent use with each other; Receiver serializes them.
func (t *Transmitter) Start(ctx context.Context) {
	if t.Registrar != nil {
		if t.Poller != nil && !t.wakesPoller {
			// once: Start after Stop, or after the context of the first Start ended, must not
			// add a listener each time
			t.wakesPoller = true
			poller := t.Poller
			t.Registrar.AddListener(func(*ssf.StreamConfiguration) { poller.WakeUp() })
		}
		t.Registrar.Start(ctx)
	}
	if t.Poller != nil && t.AutoStartPolling {
		t.Poller.Start(ctx)
	}
}

// Stop stops the background work and sends the acknowledgements the poller owes.
func (t *Transmitter) Stop(ctx context.Context) {
	if t.Poller != nil {
		t.Poller.Stop(ctx)
	}
	if t.Registrar != nil {
		t.Registrar.Stop(ctx)
	}
}

// CriticalSubjectMembers are the critical_subject_members the transmitter declares in its
// metadata, empty if none or the metadata is not resolved yet: a SET of the transmitter was
// verified with its keys before, so the metadata is the resolved one.
func (t *Transmitter) CriticalSubjectMembers() []string {
	if t.Metadata == nil {
		return nil
	}
	if metadata := t.Metadata.Resolved(); metadata != nil {
		return metadata.CriticalSubjectMembers()
	}
	return nil
}

func orDefault(client *http.Client) *http.Client {
	if client == nil {
		return http.DefaultClient
	}
	return client
}

func orDiscard(log *slog.Logger) *slog.Logger {
	if log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return log
}
