package receiver_test

// SsfTransmittersTests and SsfTransmitterTests of the Java library.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"github.com/go-jose/go-jose/v4"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/easyssf/easyssf-go/receiver"
	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/ssftest"
)

func TestInsertsWellKnownPathBetweenHostAndIssuerPath(t *testing.T) {
	urls, err := receiver.DeriveMetadataURLs("https://idp.example/realms/demo/")
	if err != nil || len(urls) != 2 || urls[0].String() != "https://idp.example/.well-known/ssf-configuration/realms/demo" ||
		urls[1].String() != "https://idp.example/realms/demo/.well-known/ssf-configuration" {
		t.Fatalf("%v %v", urls, err)
	}
	urls, _ = receiver.DeriveMetadataURLs("https://idp.example")
	if len(urls) != 1 || urls[0].String() != "https://idp.example/.well-known/ssf-configuration" {
		t.Fatalf("%v", urls)
	}
	for _, relative := range []string{"/realms/demo", "idp.example"} {
		if _, err := receiver.DeriveMetadataURLs(relative); err == nil {
			t.Fatal(relative)
		}
	}
}

func TestRejectedURLsKeepTheirSecretsOutOfMessages(t *testing.T) {
	policy := receiver.URIPolicy{}
	for _, endpoint := range []string{"/poll?token=example-secret", "https:///poll?token=example-secret"} {
		parsed, err := url.Parse(endpoint)
		if err != nil {
			t.Fatal(err)
		}
		if err := policy.CheckEndpoint(parsed, "poll"); err == nil || !strings.Contains(err.Error(), "absolute URI") || strings.Contains(err.Error(), "example-secret") {
			t.Fatalf("%s: %v", endpoint, err)
		}
	}
	for _, endpoint := range []string{"http://idp.example/poll?token=example-secret", "https://user:example-secret@idp.example/poll#part"} {
		parsed, _ := url.Parse(endpoint)
		// the URL is not named at all: it is one of the transmitter
		if err := policy.CheckEndpoint(parsed, "poll"); err == nil || strings.Contains(err.Error(), "idp.example") || strings.Contains(err.Error(), "example-secret") {
			t.Fatalf("%s: %v", endpoint, err)
		}
	}
	if err := policy.CheckEndpoint(nil, "poll"); err == nil || err.Error() != "poll must not be nil" {
		t.Fatal(err)
	}
}

// Nothing of SSF logs in with a password in a URL: an issuer and an endpoint of a transmitter
// with user information are refused, with any policy.
func TestIssuerAndEndpointWithUserInformationAreRefused(t *testing.T) {
	for _, policy := range []receiver.URIPolicy{{}, {AllowInsecureHTTP: true}} {
		if _, err := policy.CheckIssuer("https://user:pw0rd@idp.example/issuer"); err == nil || err.Error() != "transmitter issuer must not have user information" {
			t.Fatal(err)
		}
		endpoint, _ := url.Parse("https://user:pw0rd@idp.example/poll")
		if err := policy.CheckEndpoint(endpoint, "the poll endpoint"); err == nil || err.Error() != "the poll endpoint must not have user information" {
			t.Fatal(err)
		}
	}
}

func TestRejectedIssuerDoesNotDiscloseItsQuery(t *testing.T) {
	for _, issuer := range []string{"https://idp.example/issuer?token=example-secret", "https://idp example/issuer?token=example-secret"} {
		if _, err := (receiver.URIPolicy{}).CheckIssuer(issuer); err == nil || strings.Contains(err.Error(), "example-secret") {
			t.Fatalf("%s: %v", issuer, err)
		}
	}
	if _, err := (receiver.URIPolicy{}).CheckIssuer("https://idp.example/issuer?token=example-secret"); !strings.Contains(err.Error(), "query or fragment") {
		t.Fatal(err)
	}
}

func TestMetadataFailureDoesNotDiscloseTheQuery(t *testing.T) {
	for name, transport := range map[string]roundTripperFunc{
		"answered": func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusServiceUnavailable, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
		},
		// an error that quotes the URL itself, as a transport of the application may
		"not answered": func(r *http.Request) (*http.Response, error) { return nil, errors.New("no route to " + r.URL.String()) },
	} {
		location, _ := url.Parse("https://idp.example/metadata?token=example-secret")
		var logged strings.Builder
		resolver, err := receiver.NewMetadataResolver("https://idp.example", location, &http.Client{Transport: transport}, receiver.URIPolicy{},
			slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelDebug})))
		if err != nil {
			t.Fatal(err)
		}
		_, err = resolver.Resolve(ctx)
		if !receiver.IsTransmitterUnavailable(err) || !strings.Contains(err.Error(), "https://idp.example/metadata") || strings.Contains(err.Error(), "example-secret") {
			t.Fatalf("%s: %v", name, err)
		}
		if strings.Contains(logged.String(), "example-secret") || !strings.Contains(logged.String(), "idp.example/metadata") {
			t.Fatalf("%s: %s", name, logged.String())
		}
	}
}

// The message of a token request that failed is what a poll that needed the token fails with,
// and what the health of an application shows.
func TestFailedTokenRequestDoesNotNameTheQueryOfTheTokenEndpoint(t *testing.T) {
	answers := []string{"", "{}"}
	statuses := []int{http.StatusServiceUnavailable, http.StatusOK}
	call := 0
	client := &http.Client{Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		defer func() { call++ }()
		if call >= len(answers) {
			return nil, errors.New("refused")
		}
		return &http.Response{StatusCode: statuses[call], Header: http.Header{}, Body: io.NopCloser(strings.NewReader(answers[call])), Request: r}, nil
	})}
	withKey, _ := url.Parse("https://user:pw0rd@auth.example/token?key=token-secret")
	provider := receiver.NewClientCredentialsTokenProvider(client, withKey, "receiver", "secret", receiver.DefaultClientCredentialsOptions())
	for range 3 {
		_, err := provider.AccessToken(ctx)
		if !receiver.IsTransmitterUnavailable(err) || !strings.Contains(err.Error(), "https://auth.example/token") || strings.Contains(err.Error(), "token-secret") ||
			strings.Contains(err.Error(), "pw0rd") {
			t.Fatalf("%v", err)
		}
	}
}

func TestURIPolicyRequiresHTTPSExceptOnLoopback(t *testing.T) {
	policy := receiver.URIPolicy{}
	if u, err := policy.CheckIssuer("https://idp.example/realms/demo"); err != nil || u.Path != "/realms/demo" {
		t.Fatal(err)
	}
	if _, err := policy.CheckIssuer("http://idp.example/realms/demo"); err == nil || !strings.Contains(err.Error(), "must use https") {
		t.Fatalf("%v", err)
	}
	for _, issuer := range []string{"http://localhost:8080/realms/demo", "http://LocalHost/x", "http://127.0.0.1:8080/x", "http://127.255.255.254/x",
		"http://[::1]:8080/x", "http://[0:0:0:0:0:0:0:1]/x", "http://[::ffff:127.0.0.1]/x", "http://app.localhost/x"} {
		if _, err := policy.CheckIssuer(issuer); err != nil {
			t.Fatal(issuer)
		}
	}
	// a host name that starts with 127. is resolved by DNS and goes wherever its owner points it
	for _, issuer := range []string{"http://127.attacker.example/x", "http://127.0.0.1.attacker.example/x", "http://127.1/x", "http://127/x",
		"http://localhost.attacker.example/x", "http://[::2]/x", "http://[::ffff:10.0.0.1]/x", "http://10.0.0.1/x"} {
		if _, err := policy.CheckIssuer(issuer); err == nil || !strings.Contains(err.Error(), "must use https") {
			t.Fatalf("%s: %v", issuer, err)
		}
	}
	insecure := receiver.URIPolicy{AllowInsecureHTTP: true}
	if _, err := insecure.CheckIssuer("http://idp.example/realms/demo"); err != nil {
		t.Fatal(err)
	}
	if _, err := insecure.CheckIssuer("ftp://idp.example/realms/demo"); err == nil {
		t.Fatal("ftp")
	}
	for _, bad := range []string{"https://idp.example/x?y=1", "https://idp.example/x#frag", "https://", "mailto:alice@example.com", "not a uri"} {
		if _, err := policy.CheckIssuer(bad); err == nil {
			t.Fatal(bad)
		}
	}
	// endpoints follow the same rules but may have a query
	endpoint := func(raw string) *url.URL { u, _ := url.Parse(raw); return u }
	if err := policy.CheckEndpoint(endpoint("https://idp.example/jwks?x=1"), "The JWK Set URL"); err != nil {
		t.Fatal(err)
	}
	if err := policy.CheckEndpoint(endpoint("https://idp.example/jwks#f"), "The JWK Set URL"); err == nil || !strings.Contains(err.Error(), "fragment") {
		t.Fatalf("%v", err)
	}
	if err := policy.CheckEndpoint(endpoint("http://idp.example/jwks"), "The JWK Set URL"); err == nil {
		t.Fatal("http")
	}
	if err := policy.CheckEndpoint(endpoint("http://localhost/jwks"), "The JWK Set URL"); err != nil {
		t.Fatal(err)
	}
}

func transmitterNamed(t *testing.T, name string, test *ssftest.TestTransmitter, header string) *receiver.Transmitter {
	t.Helper()
	return &receiver.Transmitter{Name: name, Issuer: test.Issuer(), Metadata: metadataResolver(t, test), Verifier: verifier(t, test), PushAuthorizationHeader: header}
}

func two(t *testing.T) (*ssftest.TestTransmitter, *ssftest.TestTransmitter, *receiver.Receiver) {
	t.Helper()
	first := ssftest.WithMetadata(ssftest.MetadataSSF, "first.example")
	second := ssftest.WithMetadata(ssftest.MetadataSSF, "second.example")
	config := receiver.DefaultConfig()
	config.TransmitterIssuer = first.Issuer()
	config.ExpectedAudience = ssftest.Audience
	config.Push.ExpectedAuthHeader = "Bearer first"
	other := receiver.DefaultTransmitterConfig()
	other.TransmitterIssuer = second.Issuer()
	other.ExpectedAudience = ssftest.Audience
	config.Transmitters = map[string]receiver.TransmitterConfig{"second": other}
	rcv, err := receiver.New(config, receiver.WithHTTPClient(ssftest.ClientFor(first, second)))
	if err != nil {
		t.Fatal(err)
	}
	return first, second, rcv
}

func TestVerifiesSetsOfEveryTransmitterByIssuer(t *testing.T) {
	first, second, rcv := two(t)
	r := &recorder{}
	rcv.Processor().AddHandler(r)
	push := rcv.PushHandler()
	set := []byte(first.Set("CaepSessionRevoked", alice(first)))
	if push.Handle(ctx, "", set).Status != 401 || push.Handle(ctx, "Bearer first", set).Status != 202 {
		t.Fatal("first")
	}
	set = []byte(second.Set("CaepSessionRevoked", ssf.IssSub(second.Issuer(), "bob")))
	if push.Handle(ctx, "", set).Status != 202 {
		t.Fatal("the second expects no header")
	}
	if r.count.Load() != 2 {
		t.Fatal("both handled")
	}
	claims := first.SetClaims("CaepSessionRevoked", alice(first))
	claims["iss"] = "https://unknown.example"
	if response := push.Handle(ctx, "", []byte(first.SignSET(claims))); response.Status != 400 || errorCode(t, response) != "invalid_issuer" {
		t.Fatalf("%+v", response)
	}
}

func TestLooksUpTransmittersByNameAndIssuer(t *testing.T) {
	first, second, rcv := two(t)
	if rcv.Transmitter("second").Issuer != second.Issuer() || rcv.TransmitterByIssuer(first.Issuer()).Name != "default" || rcv.Transmitter("third") != nil {
		t.Fatal("lookup")
	}
	if rcv.NameOf(second.Issuer()) != "second" || rcv.NameOf("https://unknown.example") != "https://unknown.example" {
		t.Fatal("name_of")
	}
	if rcv.TransmitterByIssuer(first.Issuer()).PushAuthorizationHeader != "Bearer first" || rcv.TransmitterByIssuer(second.Issuer()).PushAuthorizationHeader != "" {
		t.Fatal("headers")
	}
	if len(rcv.TransmitterByIssuer(first.Issuer()).CriticalSubjectMembers()) != 0 {
		t.Fatal("metadata not resolved yet")
	}
	if len(rcv.Transmitters()) != 2 || rcv.Transmitters()[0].Name != "default" || rcv.Transmitters()[0].String() != "default ("+first.Issuer()+")" {
		t.Fatal("default first")
	}
}

func TestRejectsDuplicateIssuers(t *testing.T) {
	test := ssftest.New()
	config := receiver.DefaultConfig()
	config.TransmitterIssuer = test.Issuer()
	config.ExpectedAudience = ssftest.Audience
	same := receiver.DefaultTransmitterConfig()
	same.TransmitterIssuer = test.Issuer()
	same.ExpectedAudience = ssftest.Audience
	config.Transmitters = map[string]receiver.TransmitterConfig{"y": same}
	if err := config.Validate(); err == nil || !strings.Contains(err.Error(), "same issuer") {
		t.Fatalf("%v", err)
	}
	config.Transmitters = map[string]receiver.TransmitterConfig{"default": same}
	if err := config.Validate(); err == nil || !strings.Contains(err.Error(), "transmitters.default") {
		t.Fatalf("%v", err)
	}
	// the default transmitter is not needed when others are configured
	config.TransmitterIssuer = ""
	config.Transmitters = map[string]receiver.TransmitterConfig{"okta": same}
	if err := config.Validate(); err != nil {
		t.Fatal(err)
	}
	rcv, err := receiver.New(config, receiver.WithHTTPClient(test.Client))
	if err != nil || len(rcv.Transmitters()) != 1 || rcv.Transmitters()[0].Name != "okta" {
		t.Fatalf("%v", err)
	}
}

func TestPollerFetchesAsSoonAsTheStreamIsRegistered(t *testing.T) {
	test := ssftest.New()
	resolver := metadataResolver(t, test)
	tokens := receiver.FixedToken(ssftest.AccessToken)
	client := receiver.NewStreamClient(resolver, test.Client, tokens)
	stream := receiver.NewReceiverStream()
	registrar := receiver.NewStreamRegistrarForManagedStream(client, stream, ssf.PollRequest([]string{"CaepSessionRevoked"}, ""))
	options := receiver.DefaultPollerOptions()
	options.Interval, options.EndpointRetry = time.Minute, time.Minute
	poller := receiver.NewPoller(test.Client, tokens, stream.PollEndpointURL, processor(t, test), options)
	built := transmitterNamed(t, "default", test, "")
	built.Stream, built.Registrar, built.Poller, built.AutoStartPolling = stream, registrar, poller, true
	built.Start(ctx)
	// the poller looked once without an endpoint and would wait a minute; the registration wakes it
	ssftest.Eventually(t, 5*time.Second, "a poll right after the registration", func() bool { return test.PollRequests() >= 1 })
	built.Stop(ctx)
	if built.Poller.IsRunning() || built.Registrar.IsRunning() {
		t.Fatal("stopped")
	}
}

func TestClientCredentialsTokenIsCachedUntilShortlyBeforeItExpires(t *testing.T) {
	test := ssftest.New()
	clock := newTestClock()
	tokenURL, _ := url.Parse(test.TokenURL())
	options := receiver.DefaultClientCredentialsOptions()
	options.Clock = clock.Now
	options.Scopes = []string{"ssf.read"}
	provider := receiver.NewClientCredentialsTokenProvider(test.Client, tokenURL, ssftest.ClientID, ssftest.ClientSecret, options)
	token, err := provider.AccessToken(ctx)
	if err != nil || token != ssftest.AccessToken {
		t.Fatalf("%q %v", token, err)
	}
	// the transmitter issues tokens for 300 seconds, renewed 30 seconds ahead
	clock.Advance(260 * time.Second)
	_, _ = provider.AccessToken(ctx)
	if test.TokenRequests() != 1 {
		t.Fatal("cached")
	}
	clock.Advance(20 * time.Second)
	_, _ = provider.AccessToken(ctx)
	if test.TokenRequests() != 2 {
		t.Fatal("renewed ahead of the expiry")
	}
	provider.Invalidate()
	_, _ = provider.AccessToken(ctx)
	if test.TokenRequests() != 3 {
		t.Fatal("invalidated")
	}
	// client_secret_post and wrong credentials
	options.AuthenticateWithRequestBody = true
	post := receiver.NewClientCredentialsTokenProvider(test.Client, tokenURL, ssftest.ClientID, ssftest.ClientSecret, options)
	if _, err := post.AccessToken(ctx); err != nil {
		t.Fatal(err)
	}
	wrong := receiver.NewClientCredentialsTokenProvider(test.Client, tokenURL, ssftest.ClientID, "nope", options)
	if _, err := wrong.AccessToken(ctx); !receiver.IsTransmitterUnavailable(err) {
		t.Fatalf("%v", err)
	}
}

// redirecting answers requests under /redirect/ with a 302 to the location the query names,
// relative to the transmitter's host unless absolute; everything else goes to the transmitter.
type redirecting struct {
	next http.RoundTripper
}

func (r *redirecting) RoundTrip(request *http.Request) (*http.Response, error) {
	if !strings.HasPrefix(request.URL.Path, "/redirect/") {
		return r.next.RoundTrip(request)
	}
	location := request.URL.Query().Get("to")
	header := http.Header{"Location": []string{location}}
	return &http.Response{StatusCode: http.StatusFound, Header: header, Body: io.NopCloser(strings.NewReader("")), Request: request}, nil
}

func redirectingResolver(t *testing.T, transmitter *ssftest.TestTransmitter, to string, policy receiver.URIPolicy) *receiver.MetadataResolver {
	t.Helper()
	client := &http.Client{Transport: &redirecting{next: transmitter.Client.Transport}}
	metadataURL, _ := url.Parse("https://transmitter.example/redirect/metadata?to=" + url.QueryEscape(to))
	resolver, err := receiver.NewMetadataResolver(transmitter.Issuer(), metadataURL, client, policy, nil)
	if err != nil {
		t.Fatal(err)
	}
	return resolver
}

func TestFollowsRedirectToTheSameHostOverHTTPS(t *testing.T) {
	transmitter := ssftest.New()
	resolver := redirectingResolver(t, transmitter, "https://transmitter.example/.well-known/ssf-configuration/realms/test", receiver.URIPolicy{})
	metadata, err := resolver.Resolve(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if metadata.Issuer() != transmitter.Issuer() {
		t.Fatal(metadata.Issuer())
	}
}

func TestRefusesRedirectFromHTTPSToHTTP(t *testing.T) {
	transmitter := ssftest.New()
	resolver := redirectingResolver(t, transmitter, "http://transmitter.example/.well-known/ssf-configuration/realms/test", receiver.URIPolicy{})
	if _, err := resolver.Resolve(ctx); err == nil || !strings.Contains(err.Error(), "another origin") {
		t.Fatalf("%v", err)
	}
}

func TestRedirectStaysWithinTheOrigin(t *testing.T) {
	policy := receiver.URIPolicy{AllowInsecureHTTP: true}
	for _, c := range []struct {
		from, to string
		followed bool
	}{
		{"https://transmitter.example/a", "https://transmitter.example/b", true},
		{"https://transmitter.example:443/a", "https://transmitter.example/b", true},
		{"https://transmitter.example/a", "https://transmitter.example:443/b", true},
		{"https://transmitter.example/a", "https://TRANSMITTER.example/b", true},
		{"http://transmitter.example:8080/a", "http://transmitter.example:8080/b", true},
		{"https://transmitter.example/a", "https://transmitter.example:8443/b", false},
		{"https://transmitter.example:8443/a", "https://transmitter.example/b", false},
		{"https://transmitter.example/a", "http://transmitter.example/b", false},
		{"http://transmitter.example/a", "https://transmitter.example/b", false},
		{"https://transmitter.example/a", "https://other.example/b", false},
		{"https://transmitter.example/a", "https://sub.transmitter.example/b", false},
	} {
		from, _ := url.Parse(c.from)
		to, _ := url.Parse(c.to)
		err := policy.CheckRedirect(&http.Request{URL: to}, []*http.Request{{URL: from}})
		if (err == nil) != c.followed {
			t.Errorf("%s -> %s: followed %v, want %v (%v)", c.from, c.to, err == nil, c.followed, err)
		}
	}
}

func TestRefusesRedirectToAnotherPortOfTheSameHost(t *testing.T) {
	transmitter := ssftest.New()
	resolver := redirectingResolver(t, transmitter, "https://transmitter.example:8443/.well-known/ssf-configuration/realms/test", receiver.URIPolicy{})
	if _, err := resolver.Resolve(ctx); err == nil || !strings.Contains(err.Error(), "another origin") {
		t.Fatalf("%v", err)
	}
}

func TestFollowsRedirectFromTheExplicitDefaultPort(t *testing.T) {
	transmitter := ssftest.New()
	client := &http.Client{Transport: &redirecting{next: transmitter.Client.Transport}}
	metadataURL, _ := url.Parse("https://transmitter.example:443/redirect/metadata?to=" + url.QueryEscape("https://transmitter.example/.well-known/ssf-configuration/realms/test"))
	resolver, err := receiver.NewMetadataResolver(transmitter.Issuer(), metadataURL, client, receiver.URIPolicy{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := resolver.Resolve(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestRefusesRedirectToAnotherHost(t *testing.T) {
	transmitter := ssftest.New()
	resolver := redirectingResolver(t, transmitter, "https://other.example/.well-known/ssf-configuration/realms/test", receiver.URIPolicy{AllowInsecureHTTP: true})
	if _, err := resolver.Resolve(ctx); err == nil || !strings.Contains(err.Error(), "another origin") {
		t.Fatalf("%v", err)
	}
}

func TestRedirectCheckIgnoresTheClientsOwnPolicy(t *testing.T) {
	transmitter := ssftest.New()
	client := &http.Client{Transport: &redirecting{next: transmitter.Client.Transport},
		CheckRedirect: func(*http.Request, []*http.Request) error { return nil }}
	metadataURL, _ := url.Parse("https://transmitter.example/redirect/metadata?to=" + url.QueryEscape("http://transmitter.example/.well-known/ssf-configuration/realms/test"))
	resolver, err := receiver.NewMetadataResolver(transmitter.Issuer(), metadataURL, client, receiver.URIPolicy{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := resolver.Resolve(ctx); err == nil || !strings.Contains(err.Error(), "another origin") {
		t.Fatalf("%v", err)
	}
	if client.CheckRedirect == nil {
		t.Fatal("the caller's client was changed")
	}
}

func TestStreamManagementCallsRefuseRedirectToHTTP(t *testing.T) {
	transmitter := ssftest.New()
	client := &http.Client{Transport: &redirecting{next: transmitter.Client.Transport}}
	// the configuration endpoint of the metadata redirects to http
	configurationEndpoint := "https://transmitter.example/redirect/streams?to=" + url.QueryEscape("http://transmitter.example/realms/test/ssf/streams")
	metadata, _ := json.Marshal(map[string]any{"issuer": transmitter.Issuer(), "jwks_uri": transmitter.JWKSURL(),
		"spec_version": string(ssf.Version1_0), "delivery_methods_supported": []string{ssf.PushURI}, "configuration_endpoint": configurationEndpoint})
	transmitter.PublishDocument("/.well-known/ssf-configuration/realms/test", string(metadata))
	resolver, _ := receiver.NewMetadataResolver(transmitter.Issuer(), nil, client, receiver.URIPolicy{}, nil)
	streams := receiver.NewStreamClient(resolver, client, receiver.FixedToken(ssftest.AccessToken))
	if _, err := streams.Streams(ctx); err == nil || !strings.Contains(err.Error(), "another origin") {
		t.Fatalf("%v", err)
	}
}

// sized answers every request with a body of the given size, with or without its
// Content-Length, and counts the requests.
type sized struct {
	size          int
	contentLength bool
	requests      atomic.Int32
}

func (s *sized) RoundTrip(r *http.Request) (*http.Response, error) {
	s.requests.Add(1)
	body := `{"issuer":"` + strings.Repeat("x", s.size-len(`{"issuer":""}`)) + `"}`
	length := int64(-1)
	if s.contentLength {
		length = int64(len(body))
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(body)), ContentLength: length, Request: r}, nil
}

func sizedResolver(t *testing.T, transport *sized, maxResponseSize int64) *receiver.MetadataResolver {
	t.Helper()
	metadataURL, _ := url.Parse("https://transmitter.example/metadata")
	resolver, err := receiver.NewMetadataResolver("https://transmitter.example", metadataURL, &http.Client{Transport: transport}, receiver.URIPolicy{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	resolver.MaxResponseSize = maxResponseSize
	resolver.Retry = receiver.RetryOptions{MaxRetries: 2, InitialBackoff: time.Millisecond}
	return resolver
}

func TestRejectsResponseLargerThanTheMaximum(t *testing.T) {
	for _, contentLength := range []bool{true, false} {
		transport := &sized{size: 101, contentLength: contentLength}
		_, err := sizedResolver(t, transport, 100).Resolve(ctx)
		if !errors.Is(err, receiver.ErrResponseTooLarge) {
			t.Fatalf("content length %v: %v", contentLength, err)
		}
		if transport.requests.Load() != 1 {
			t.Fatalf("content length %v: tried %d times, a larger response comes again", contentLength, transport.requests.Load())
		}
	}
}

func TestAcceptsResponseOfTheMaximumSize(t *testing.T) {
	for _, contentLength := range []bool{true, false} {
		_, err := sizedResolver(t, &sized{size: 100, contentLength: contentLength}, 100).Resolve(ctx)
		if errors.Is(err, receiver.ErrResponseTooLarge) {
			t.Fatalf("content length %v: %v", contentLength, err)
		}
	}
}

func TestBoundsResponsesToFourMiBByDefault(t *testing.T) {
	transport := &sized{size: int(receiver.DefaultMaxResponseSize) + 1}
	if _, err := sizedResolver(t, transport, 0).Resolve(ctx); !errors.Is(err, receiver.ErrResponseTooLarge) {
		t.Fatalf("%v", err)
	}
}

// ClientCredentialsSsfTransmitterTokenProviderTests and ClientAuthenticationEndToEndTests: client
// authentication without a secret

// tokenRequests records the form of every token request on its way to the transmitter.
type tokenRequests struct {
	mu     sync.Mutex
	forms  []url.Values
	basics []string
}

func (r *tokenRequests) client(test *ssftest.TestTransmitter) *http.Client {
	return &http.Client{Transport: roundTripperFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.String() == test.TokenURL() {
			body, _ := io.ReadAll(request.Body)
			form, _ := url.ParseQuery(string(body))
			r.mu.Lock()
			r.forms = append(r.forms, form)
			r.basics = append(r.basics, request.Header.Get("Authorization"))
			r.mu.Unlock()
			request.Body = io.NopCloser(strings.NewReader(string(body)))
		}
		return test.Client.Transport.RoundTrip(request)
	})}
}

func (r *tokenRequests) last() url.Values {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.forms[len(r.forms)-1]
}

func tokenURLOf(test *ssftest.TestTransmitter) *url.URL {
	u, _ := url.Parse(test.TokenURL())
	return u
}

func publicJWK(key any, kid string) jose.JSONWebKey {
	switch k := key.(type) {
	case *rsa.PrivateKey:
		return jose.JSONWebKey{Key: &k.PublicKey, KeyID: kid}
	case *ecdsa.PrivateKey:
		return jose.JSONWebKey{Key: &k.PublicKey, KeyID: kid}
	}
	panic("unexpected key")
}

func TestBasicCredentialsAreFormEncodedBeforeTheyAreJoined(t *testing.T) {
	test := ssftest.New()
	requests := &tokenRequests{}
	provider := receiver.NewClientCredentialsTokenProvider(requests.client(test), tokenURLOf(test), "app/1:x", "s+c%r t", receiver.DefaultClientCredentialsOptions())
	_, _ = provider.AccessToken(ctx)
	// RFC 6749, section 2.3.1
	expected := "Basic " + base64.StdEncoding.EncodeToString([]byte("app%2F1%3Ax:s%2Bc%25r+t"))
	if requests.basics[0] != expected {
		t.Fatalf("%q", requests.basics[0])
	}
}

func TestClientAuthenticatingWithItsCertificateSendsItsIDAndNoSecret(t *testing.T) {
	test := ssftest.New()
	requests := &tokenRequests{}
	provider := receiver.NewTLSClientAuthTokenProvider(requests.client(test), tokenURLOf(test), ssftest.ClientID, receiver.DefaultClientCredentialsOptions())
	// the in-process client has no handshake and so no certificate: refused, but asked properly
	if _, err := provider.AccessToken(ctx); !receiver.IsTransmitterUnavailable(err) {
		t.Fatal(err)
	}
	form := requests.last()
	if form.Get("client_id") != ssftest.ClientID || form.Has("client_secret") || form.Has("client_assertion") || requests.basics[0] != "" ||
		form.Get("grant_type") != "client_credentials" {
		t.Fatalf("%v %q", form, requests.basics[0])
	}
}

func TestPrivateKeyJWTNeedsAKeyAndAnAlgorithmThatFitsIt(t *testing.T) {
	test := ssftest.New()
	options := receiver.DefaultClientCredentialsOptions()
	newProvider := func(key any, algorithm jose.SignatureAlgorithm) error {
		options.ClientAssertionAlgorithm = algorithm
		_, err := receiver.NewPrivateKeyJWTTokenProvider(test.Client, tokenURLOf(test), ssftest.ClientID, key, "", options)
		return err
	}
	_, ed25519Key, _ := ed25519.GenerateKey(rand.Reader)
	rsaKey, p384 := ssftest.SharedKey().Key, ecKey(t, elliptic.P384())
	if newProvider(nil, "") == nil || newProvider(ed25519Key, "") == nil || newProvider("secret", "") == nil {
		t.Fatal("an RSA or EC key")
	}
	if newProvider(rsaKey, jose.ES256) == nil || newProvider(p384, jose.RS256) == nil || newProvider(p384, jose.ES256) == nil || newProvider(rsaKey, jose.HS256) == nil {
		t.Fatal("an algorithm that fits the key")
	}
	for _, algorithm := range []jose.SignatureAlgorithm{"", jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512} {
		if err := newProvider(rsaKey, algorithm); err != nil {
			t.Fatalf("%s: %v", algorithm, err)
		}
	}
	if err := newProvider(p384, jose.ES384); err != nil {
		t.Fatal(err)
	}
	if _, err := receiver.NewPrivateKeyJWTTokenProvider(test.Client, tokenURLOf(test), " ", rsaKey, "", receiver.DefaultClientCredentialsOptions()); err == nil {
		t.Fatal("a client id")
	}
}

func assertionOf(t *testing.T, form url.Values) (jose.Header, ssf.Claims) {
	t.Helper()
	if form.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
		t.Fatalf("%v", form)
	}
	jws, err := jose.ParseSignedCompact(form.Get("client_assertion"), []jose.SignatureAlgorithm{jose.RS256, jose.PS384, jose.ES256, jose.ES384, jose.ES512})
	if err != nil {
		t.Fatal(err)
	}
	return jws.Signatures[0].Header, ssftest.ClaimsOf(form.Get("client_assertion"))
}

func TestPrivateKeyJWTSendsANewSignedAssertionWithEveryTokenRequest(t *testing.T) {
	test := ssftest.New()
	key := ssftest.SharedKey().Key
	test.RequirePrivateKeyJWT(publicJWK(key, "receiver-key"))
	requests := &tokenRequests{}
	provider, err := receiver.NewPrivateKeyJWTTokenProvider(requests.client(test), tokenURLOf(test), ssftest.ClientID, key, "receiver-key", receiver.DefaultClientCredentialsOptions())
	if err != nil {
		t.Fatal(err)
	}
	if token, err := provider.AccessToken(ctx); err != nil || token != ssftest.AccessToken {
		t.Fatalf("%v %v", err, test.ClientAuthenticationFailures())
	}
	header, claims := assertionOf(t, requests.last())
	issuedAt, _ := ssf.Int64(claims["iat"])
	expiresAt, _ := ssf.Int64(claims["exp"])
	if header.Algorithm != "RS256" || header.KeyID != "receiver-key" || claims["iss"] != ssftest.ClientID || claims["sub"] != ssftest.ClientID ||
		claims["aud"] != test.TokenURL() || claims["jti"] == "" || expiresAt-issuedAt != 60 {
		t.Fatalf("%+v %v", header, claims)
	}
	// optional in RFC 7523, listed by Microsoft Entra ID: the typ header and nbf
	notBefore, _ := ssf.Int64(claims["nbf"])
	if header.ExtraHeaders[jose.HeaderType] != "JWT" || header.ExtraHeaders["x5t#S256"] != nil || notBefore != issuedAt {
		t.Fatalf("%+v %v", header, claims)
	}
	if requests.last().Get("client_id") != ssftest.ClientID || requests.last().Has("client_secret") || requests.basics[0] != "" {
		t.Fatalf("%v", requests.last())
	}
	// the transmitter takes an assertion once: the next token request carries a new one
	provider.Invalidate()
	if _, err := provider.AccessToken(ctx); err != nil {
		t.Fatalf("%v %v", err, test.ClientAuthenticationFailures())
	}
	if _, again := assertionOf(t, requests.last()); again["jti"] == claims["jti"] {
		t.Fatal("a new jti")
	}
}

func TestCertificateOfTheClientAssertionHasToBeTheOneOfTheKey(t *testing.T) {
	test := ssftest.New()
	identity, other := ssftest.NewTLSIdentity("receiver"), ssftest.NewTLSIdentity("other")
	options := receiver.DefaultClientCredentialsOptions()
	options.ClientAssertionCertificate = other.Certificate
	_, err := receiver.NewPrivateKeyJWTTokenProvider(test.Client, tokenURLOf(test), ssftest.ClientID, identity.Key, "", options)
	if err == nil || !strings.Contains(err.Error(), "CN=other") || !strings.Contains(err.Error(), "not the one of the private key") {
		t.Fatal(err)
	}
	// a certificate for a key of another type
	options.ClientAssertionCertificate = identity.Certificate
	_, err = receiver.NewPrivateKeyJWTTokenProvider(test.Client, tokenURLOf(test), ssftest.ClientID, ssftest.SharedKey().Key, "", options)
	if err == nil || !strings.Contains(err.Error(), "not the one of the private key") {
		t.Fatal(err)
	}
}

func TestPrivateKeyJWTNamesTheCertificateOfItsKeyByItsThumbprint(t *testing.T) {
	test := ssftest.New()
	identity := ssftest.NewTLSIdentity("receiver")
	test.RequirePrivateKeyJWTCertificates(identity.Certificate)
	requests := &tokenRequests{}
	options := receiver.DefaultClientCredentialsOptions()
	options.ClientAssertionCertificate = identity.Certificate
	provider, err := receiver.NewPrivateKeyJWTTokenProvider(requests.client(test), tokenURLOf(test), ssftest.ClientID, identity.Key, "key-1", options)
	if err != nil {
		t.Fatal(err)
	}
	if token, err := provider.AccessToken(ctx); err != nil || token != ssftest.AccessToken {
		t.Fatalf("%v %v", err, test.ClientAuthenticationFailures())
	}
	header, _ := assertionOf(t, requests.last())
	// RFC 7515, section 4.1.8: the SHA-256 digest of the DER encoding, base64url
	digest := sha256.Sum256(identity.Certificate.Raw)
	if header.ExtraHeaders["x5t#S256"] != base64.RawURLEncoding.EncodeToString(digest[:]) || header.ExtraHeaders[jose.HeaderType] != "JWT" ||
		header.KeyID != "key-1" || header.Algorithm != "ES256" {
		t.Fatalf("%+v", header)
	}
}

func TestAssertionThatDoesNotNameTheCertificateOfTheClientIsRefused(t *testing.T) {
	test := ssftest.New()
	identity, stranger := ssftest.NewTLSIdentity("receiver"), ssftest.NewTLSIdentity("stranger")
	test.RequirePrivateKeyJWTCertificates(identity.Certificate)
	// signed with the right key, but only a kid tells which
	withKeyID, err := receiver.NewPrivateKeyJWTTokenProvider(test.Client, tokenURLOf(test), ssftest.ClientID, identity.Key, "receiver", receiver.DefaultClientCredentialsOptions())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := withKeyID.AccessToken(ctx); !receiver.IsTransmitterUnavailable(err) {
		t.Fatal(err)
	}
	// a certificate the client has not registered, with its key
	options := receiver.DefaultClientCredentialsOptions()
	options.ClientAssertionCertificate = stranger.Certificate
	unknown, err := receiver.NewPrivateKeyJWTTokenProvider(test.Client, tokenURLOf(test), ssftest.ClientID, stranger.Key, "", options)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unknown.AccessToken(ctx); !receiver.IsTransmitterUnavailable(err) {
		t.Fatal(err)
	}
	failures := test.ClientAuthenticationFailures()
	expected := "The client assertion does not name a certificate of the client in its x5t#S256 header"
	if len(failures) != 2 || failures[0] != expected || failures[1] != expected {
		t.Fatalf("%v", failures)
	}
}

func TestPrivateKeyJWTAlgorithmFollowsTheKeyAndAudienceAndAlgorithmAreConfigurable(t *testing.T) {
	test := ssftest.New()
	for curve, algorithm := range map[elliptic.Curve]string{elliptic.P256(): "ES256", elliptic.P384(): "ES384", elliptic.P521(): "ES512"} {
		key := ecKey(t, curve)
		test.RequirePrivateKeyJWT(publicJWK(key, ""))
		requests := &tokenRequests{}
		var log bytes.Buffer
		options := receiver.DefaultClientCredentialsOptions()
		options.Log = slog.New(slog.NewTextHandler(&log, nil))
		provider, err := receiver.NewPrivateKeyJWTTokenProvider(requests.client(test), tokenURLOf(test), ssftest.ClientID, key, "", options)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := provider.AccessToken(ctx); err != nil {
			t.Fatalf("%s: %v %v", algorithm, err, test.ClientAuthenticationFailures())
		}
		if header, _ := assertionOf(t, requests.last()); header.Algorithm != algorithm || header.KeyID != "" {
			t.Fatalf("%+v", header)
		}
		// ES256 is being deprecated: used with a warning
		if warned := strings.Contains(log.String(), "256-bit elliptic curves"); warned != (algorithm == "ES256") {
			t.Fatalf("%s: %q", algorithm, log.String())
		}
	}
	key := ssftest.SharedKey().Key
	test.RequirePrivateKeyJWT(publicJWK(key, ""))
	requests := &tokenRequests{}
	options := receiver.DefaultClientCredentialsOptions()
	options.ClientAssertionAlgorithm = jose.PS384
	// an authorization server that expects its issuer as the audience
	options.ClientAssertionAudience = test.Issuer()
	provider, err := receiver.NewPrivateKeyJWTTokenProvider(requests.client(test), tokenURLOf(test), ssftest.ClientID, key, "", options)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provider.AccessToken(ctx); err != nil {
		t.Fatalf("%v %v", err, test.ClientAuthenticationFailures())
	}
	if header, claims := assertionOf(t, requests.last()); header.Algorithm != "PS384" || claims["aud"] != test.Issuer() {
		t.Fatalf("%+v %v", header, claims)
	}
}

func TestAssertionSignedWithAnotherKeyThanTheOneOfTheClientIsRefused(t *testing.T) {
	test := ssftest.New()
	test.RequirePrivateKeyJWT(publicJWK(ecKey(t, elliptic.P384()), ""))
	provider, err := receiver.NewPrivateKeyJWTTokenProvider(test.Client, tokenURLOf(test), ssftest.ClientID, ecKey(t, elliptic.P384()), "", receiver.DefaultClientCredentialsOptions())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provider.AccessToken(ctx); !receiver.IsTransmitterUnavailable(err) {
		t.Fatal(err)
	}
	// nor is a client with a secret taken where an assertion is required
	if _, err := tokenProvider(t, test).AccessToken(ctx); !receiver.IsTransmitterUnavailable(err) {
		t.Fatal(err)
	}
	failures := test.ClientAuthenticationFailures()
	if len(failures) != 2 || !strings.Contains(failures[0], "not signed with a key of the client") || !strings.Contains(failures[1], "client_assertion") {
		t.Fatalf("%q", failures)
	}
	// an assertion for another audience
	key := ecKey(t, elliptic.P384())
	test.RequirePrivateKeyJWT(publicJWK(key, ""))
	options := receiver.DefaultClientCredentialsOptions()
	options.ClientAssertionAudience = "https://another-server.example"
	elsewhere, _ := receiver.NewPrivateKeyJWTTokenProvider(test.Client, tokenURLOf(test), ssftest.ClientID, key, "", options)
	if _, err := elsewhere.AccessToken(ctx); !receiver.IsTransmitterUnavailable(err) {
		t.Fatal(err)
	}
}

func TestFailsWithoutClientAssertionAndAsksForItAgain(t *testing.T) {
	test := ssftest.New()
	platform := ssftest.GenerateKey(2048, "cluster")
	const cluster, account = "https://kubernetes.example", "system:serviceaccount:apps:receiver"
	test.RequireClientAssertion(cluster, account, platform.PublicJWK())
	var asked atomic.Int32
	var assertion atomic.Pointer[string]
	assertions := receiver.ClientAssertionProviderFunc(func(context.Context) (string, error) {
		asked.Add(1)
		if current := assertion.Load(); current != nil {
			return *current, nil
		}
		return "", errors.New("the platform has not issued the token yet")
	})
	requests := &tokenRequests{}
	provider := receiver.NewClientAssertionTokenProvider(requests.client(test), tokenURLOf(test), "", assertions, receiver.DefaultClientCredentialsOptions())
	if _, err := provider.AccessToken(ctx); !receiver.IsTransmitterUnavailable(err) || test.Requests() != 0 {
		t.Fatalf("fails like an unavailable token endpoint, without a request: %v", err)
	}
	blank := "  "
	assertion.Store(&blank)
	if _, err := provider.AccessToken(ctx); !receiver.IsTransmitterUnavailable(err) || test.Requests() != 0 {
		t.Fatal(err)
	}
	issued := test.SignClientAssertion(platform, cluster, account, time.Now().Add(time.Hour))
	assertion.Store(&issued)
	if token, err := provider.AccessToken(ctx); err != nil || token != ssftest.AccessToken || asked.Load() != 3 {
		t.Fatalf("%v %v", err, test.ClientAuthenticationFailures())
	}
	// the assertion alone tells the client: no client_id
	if form := requests.last(); form.Has("client_id") || form.Get("client_assertion") != issued {
		t.Fatalf("%v", form)
	}
	// the token of a platform is presented until the platform replaces it
	provider.Invalidate()
	if _, err := provider.AccessToken(ctx); err != nil {
		t.Fatalf("%v %v", err, test.ClientAuthenticationFailures())
	}
}

func TestClientAssertionIsReadFromTheFileForEveryTokenRequest(t *testing.T) {
	test := ssftest.New()
	platform := ssftest.GenerateKey(2048, "cluster")
	const cluster, account = "https://kubernetes.example", "system:serviceaccount:apps:receiver"
	test.RequireClientAssertion(cluster, account, platform.PublicJWK())
	file := filepath.Join(t.TempDir(), "token")
	requests := &tokenRequests{}
	provider := receiver.NewClientAssertionTokenProvider(requests.client(test), tokenURLOf(test), ssftest.ClientID, receiver.NewFileClientAssertionProvider(file), receiver.DefaultClientCredentialsOptions())
	// the file need not exist yet
	if _, err := provider.AccessToken(ctx); !receiver.IsTransmitterUnavailable(err) {
		t.Fatal(err)
	}
	// an expired token, an empty file, the token of another workload, of another platform
	other := ssftest.GenerateKey(2048, "other-cluster")
	for _, content := range []string{
		test.SignClientAssertion(platform, cluster, account, time.Now().Add(-time.Minute)),
		"\n",
		test.SignClientAssertion(platform, cluster, "system:serviceaccount:apps:other", time.Now().Add(time.Hour)),
		test.SignClientAssertion(other, cluster, account, time.Now().Add(time.Hour)),
	} {
		_ = os.WriteFile(file, []byte(content), 0o600)
		if _, err := provider.AccessToken(ctx); !receiver.IsTransmitterUnavailable(err) {
			t.Fatalf("%q: %v", content, err)
		}
	}
	// the platform replaces the token
	replaced := test.SignClientAssertion(platform, cluster, account, time.Now().Add(time.Hour))
	_ = os.WriteFile(file, []byte(replaced+"\n"), 0o600)
	if token, err := provider.AccessToken(ctx); err != nil || token != ssftest.AccessToken {
		t.Fatalf("%v %v", err, test.ClientAuthenticationFailures())
	}
	if form := requests.last(); form.Get("client_assertion") != replaced || form.Get("client_id") != ssftest.ClientID {
		t.Fatalf("%v", form)
	}
}

// mutualTLS is a transmitter that serves over TLS and requires the certificate of the receiver.
func mutualTLS(t *testing.T) (*ssftest.TestTransmitter, *ssftest.TLSServer, *ssftest.TLSIdentity) {
	t.Helper()
	test := ssftest.New()
	identity := ssftest.NewTLSIdentity("receiver")
	server := test.StartTLS(ssftest.NewTLSIdentity("transmitter", test.Host()), identity)
	t.Cleanup(server.Close)
	test.RequireClientCertificate(identity.Certificate)
	return test, server, identity
}

func TestClientWithoutCertificateGetsNoToken(t *testing.T) {
	test, server, _ := mutualTLS(t)
	provider := receiver.NewTLSClientAuthTokenProvider(server.Client(nil), tokenURLOf(test), ssftest.ClientID, receiver.DefaultClientCredentialsOptions())
	if _, err := provider.AccessToken(ctx); !receiver.IsTransmitterUnavailable(err) {
		t.Fatal(err)
	}
	if failures := test.ClientAuthenticationFailures(); len(failures) != 1 || failures[0] != "The client presented no certificate" {
		t.Fatalf("%q", failures)
	}
}

func TestClientWithACertificateTheTransmitterDoesNotTrustGetsNoToken(t *testing.T) {
	test, server, _ := mutualTLS(t)
	stranger := ssftest.NewTLSIdentity("stranger")
	provider := receiver.NewTLSClientAuthTokenProvider(server.Client(stranger), tokenURLOf(test), ssftest.ClientID, receiver.DefaultClientCredentialsOptions())
	// the handshake fails
	if _, err := provider.AccessToken(ctx); !receiver.IsTransmitterUnavailable(err) || test.TokenRequests() != 0 {
		t.Fatal(err)
	}
}

func TestAccessTokenIsOfNoUseToAClientWithoutTheCertificateItIsBoundTo(t *testing.T) {
	test, server, identity := mutualTLS(t)
	tokens := receiver.NewTLSClientAuthTokenProvider(server.Client(identity), tokenURLOf(test), ssftest.ClientID, receiver.DefaultClientCredentialsOptions())
	token, err := tokens.AccessToken(ctx)
	if err != nil {
		t.Fatalf("%v %v", err, test.ClientAuthenticationFailures())
	}
	// RFC 8705, section 3: with the token, but without the certificate
	resolver, err := receiver.NewMetadataResolver(test.Issuer(), nil, server.Client(nil), receiver.URIPolicy{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := receiver.NewStreamClient(resolver, server.Client(nil), receiver.FixedToken(token)).Streams(ctx); receiver.StreamStatusOf(err) != 401 {
		t.Fatal(err)
	}
	if _, err := receiver.NewStreamClient(resolver, server.Client(identity), receiver.FixedToken(token)).Streams(ctx); err != nil {
		t.Fatal(err)
	}
}

// receiverThatPolls is the configuration of a receiver that registers its stream and polls.
func receiverThatPolls(test *ssftest.TestTransmitter) receiver.Config {
	config := receiver.DefaultConfig()
	config.TransmitterIssuer = test.Issuer()
	config.DeliveryMethod = "poll"
	config.OAuth2.TokenURI = test.TokenURL()
	config.OAuth2.ClientID = ssftest.ClientID
	config.Stream.Management = receiver.StreamManagementReceiver
	config.Poll.Interval = receiver.D(50 * time.Millisecond)
	return config
}

// registersItsStreamAndPolls runs a receiver from the token request to an acknowledged SET.
func registersItsStreamAndPolls(t *testing.T, test *ssftest.TestTransmitter, config receiver.Config, opts ...receiver.Option) {
	t.Helper()
	r := &recorder{}
	rcv, err := receiver.New(config, append([]receiver.Option{receiver.WithHandler(r)}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	rcv.Start(ctx)
	defer rcv.Stop(ctx)
	ssftest.Eventually(t, 5*time.Second, "the stream", func() bool { return len(test.Streams()) > 0 })
	claims := test.SetClaims("CaepSessionRevoked", alice(test))
	claims["aud"] = ssf.Audiences(test.Streams()[0]["aud"])[0]
	test.QueueSet(test.SignSET(claims))
	ssftest.Eventually(t, 5*time.Second, "the acknowledged SET", func() bool { return r.count.Load() == 1 && len(test.AcknowledgedSets()) == 1 })
	if failures := test.ClientAuthenticationFailures(); len(failures) != 0 {
		t.Fatalf("%q", failures)
	}
}

func TestReceiverWithACertificateRegistersItsStreamAndPolls(t *testing.T) {
	test, server, identity := mutualTLS(t)
	config := receiverThatPolls(test)
	config.OAuth2.ClientAuthenticationMethod = "tls-client-auth"
	// the HTTP client presents the certificate, to the token endpoint and to the transmitter
	registersItsStreamAndPolls(t, test, config, receiver.WithHTTPClient(server.Client(identity)))
}

func TestReceiverWithAnRSAKeyRegistersItsStreamAndPolls(t *testing.T) {
	test := ssftest.New()
	key := ssftest.SharedKey().Key
	test.RequirePrivateKeyJWT(publicJWK(key, "receiver-key"))
	config := receiverThatPolls(test)
	config.OAuth2.ClientAuthenticationMethod = "private-key-jwt"
	// the PEM content itself
	config.OAuth2.PrivateKeyJWT.PrivateKey = string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	config.OAuth2.PrivateKeyJWT.KeyID = "receiver-key"
	config.OAuth2.PrivateKeyJWT.Algorithm = "PS256"
	registersItsStreamAndPolls(t, test, config, receiver.WithHTTPClient(test.Client))
}

func TestReceiverThatNamesItsCertificateRegistersItsStreamAndPolls(t *testing.T) {
	test := ssftest.New()
	identity, stranger := ssftest.NewTLSIdentity("receiver"), ssftest.NewTLSIdentity("stranger")
	test.RequirePrivateKeyJWTCertificates(stranger.Certificate, identity.Certificate)
	der, err := x509.MarshalPKCS8PrivateKey(identity.Key)
	if err != nil {
		t.Fatal(err)
	}
	config := receiverThatPolls(test)
	config.OAuth2.ClientAuthenticationMethod = "private-key-jwt"
	config.OAuth2.PrivateKeyJWT.PrivateKey = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	// the location of the certificate
	file := filepath.Join(t.TempDir(), "receiver.crt")
	_ = os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: identity.Certificate.Raw}), 0o600)
	config.OAuth2.PrivateKeyJWT.Certificate = file
	registersItsStreamAndPolls(t, test, config, receiver.WithHTTPClient(test.Client))
	if failures := test.ClientAuthenticationFailures(); len(failures) != 0 {
		t.Fatalf("%v", failures)
	}

	// a certificate that cannot be read, or is not the one of the key, fails the start
	config.OAuth2.PrivateKeyJWT.Certificate = "-----BEGIN CERTIFICATE-----\nnot one\n-----END CERTIFICATE-----"
	if _, err := receiver.New(config, receiver.WithHTTPClient(test.Client)); err == nil || !strings.Contains(err.Error(), "oauth2.private-key-jwt.certificate") {
		t.Fatal(err)
	}
	config.OAuth2.PrivateKeyJWT.Certificate = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: stranger.Certificate.Raw}))
	if _, err := receiver.New(config, receiver.WithHTTPClient(test.Client)); err == nil || !strings.Contains(err.Error(), "not the one of the private key") {
		t.Fatal(err)
	}
}

func TestReceiverWithAnECKeyRegistersItsStreamAndPolls(t *testing.T) {
	test := ssftest.New()
	key := ecKey(t, elliptic.P384())
	test.RequirePrivateKeyJWT(publicJWK(key, ""))
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	// the location of the key
	file := filepath.Join(t.TempDir(), "receiver.key")
	_ = os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600)
	config := receiverThatPolls(test)
	config.OAuth2.ClientAuthenticationMethod = "private_key_jwt"
	config.OAuth2.PrivateKeyJWT.PrivateKey = "file:" + file
	registersItsStreamAndPolls(t, test, config, receiver.WithHTTPClient(test.Client))
}

func TestReceiverWithAnAssertionOfThePlatformRegistersItsStreamAndPolls(t *testing.T) {
	test := ssftest.New()
	platform := ssftest.GenerateKey(2048, "cluster")
	const cluster, account = "https://kubernetes.example", "system:serviceaccount:apps:receiver"
	test.RequireClientAssertion(cluster, account, platform.PublicJWK())
	file := filepath.Join(t.TempDir(), "token")
	_ = os.WriteFile(file, []byte(test.SignClientAssertion(platform, cluster, account, time.Now().Add(time.Hour))), 0o600)
	config := receiverThatPolls(test)
	config.OAuth2.ClientAuthenticationMethod = "client-assertion"
	config.OAuth2.ClientAssertion.File = file
	registersItsStreamAndPolls(t, test, config, receiver.WithHTTPClient(test.Client))
	// or from a provider of the application, without a client id
	test.Reset()
	config.OAuth2.ClientAssertion.File, config.OAuth2.ClientID = "", ""
	if _, err := receiver.New(config, receiver.WithHTTPClient(test.Client)); err == nil || !strings.Contains(err.Error(), "oauth2.client-assertion.file") {
		t.Fatalf("neither a file nor a provider: %v", err)
	}
	provider := receiver.ClientAssertionProviderFunc(func(context.Context) (string, error) {
		return test.SignClientAssertion(platform, cluster, account, time.Now().Add(time.Hour)), nil
	})
	registersItsStreamAndPolls(t, test, config, receiver.WithHTTPClient(test.Client), receiver.WithClientAssertionProvider(provider))
}

func TestPrivateKeyThatCannotBeReadFailsTheStartWithoutShowingIt(t *testing.T) {
	test := ssftest.New()
	config := receiverThatPolls(test)
	config.OAuth2.ClientAuthenticationMethod = "private-key-jwt"
	if err := config.Validate(); err == nil || !strings.Contains(err.Error(), "oauth2.private-key-jwt.private-key") {
		t.Fatalf("the key is required: %v", err)
	}
	for _, key := range []string{
		"-----BEGIN PRIVATE KEY-----\nc2VjcmV0\n-----END PRIVATE KEY-----\n",
		"-----BEGIN ENCRYPTED PRIVATE KEY-----\nc2VjcmV0\n-----END ENCRYPTED PRIVATE KEY-----\n",
		filepath.Join(t.TempDir(), "missing.key"),
	} {
		config.OAuth2.PrivateKeyJWT.PrivateKey = key
		_, err := receiver.New(config, receiver.WithHTTPClient(test.Client))
		if err == nil || !strings.Contains(err.Error(), "oauth2.private-key-jwt.private-key") || strings.Contains(err.Error(), "c2VjcmV0") {
			t.Fatalf("%v", err)
		}
	}
	config.OAuth2.PrivateKeyJWT.Algorithm = "HS256"
	if err := config.Validate(); err == nil || !strings.Contains(err.Error(), "oauth2.private-key-jwt.algorithm") {
		t.Fatal(err)
	}
}

// SsfTransmittersTests: the issuers a transmitter is responsible for

func TestTransmitterIsResponsibleForItsOwnIssuerUnlessGivenOthers(t *testing.T) {
	first := ssftest.WithMetadata(ssftest.MetadataSSF, "first.example")
	second := ssftest.WithMetadata(ssftest.MetadataSSF, "second.example")
	config := receiver.DefaultConfig()
	config.TransmitterIssuer = first.Issuer()
	config.ExpectedAudience = ssftest.Audience
	other := receiver.DefaultTransmitterConfig()
	other.TransmitterIssuer = second.Issuer()
	other.ExpectedAudience = ssftest.Audience
	// an SSF service next to the identity provider that issues the tokens
	other.SubjectIssuers = []string{idp, " "}
	config.Transmitters = map[string]receiver.TransmitterConfig{"second": other}
	var mu sync.Mutex
	told := map[string][]string{}
	handler := receiver.HandlerFunc(func(_ context.Context, event *receiver.Context) error {
		mu.Lock()
		defer mu.Unlock()
		told[event.EventToken().Issuer()] = event.SubjectIssuers()
		return nil
	})
	rcv, err := receiver.New(config, receiver.WithHTTPClient(ssftest.ClientFor(first, second)), receiver.WithHandler(handler))
	if err != nil {
		t.Fatal(err)
	}
	if len(rcv.Transmitter("default").SubjectIssuers) != 0 || len(rcv.Transmitter("second").SubjectIssuers) != 1 {
		t.Fatalf("%v", rcv.Transmitter("second").SubjectIssuers)
	}
	// both transmitters name alice of the identity provider; only the second speaks for it
	for _, transmitter := range []*ssftest.TestTransmitter{first, second} {
		set := []byte(transmitter.Set("CaepSessionRevoked", ssf.IssSub(idp, "alice-of-"+transmitter.Host())))
		if response := rcv.PushHandler().Handle(ctx, "", set); !response.IsAccepted() {
			t.Fatalf("%+v", response)
		}
	}
	if len(told[first.Issuer()]) != 1 || told[first.Issuer()][0] != first.Issuer() ||
		len(told[second.Issuer()]) != 2 || told[second.Issuer()][0] != second.Issuer() || told[second.Issuer()][1] != idp {
		t.Fatalf("%v", told)
	}
	if revoked(t, rcv.TokenRevocationStore(), receiver.TokenClaims{Issuer: idp, Subject: "alice-of-first.example"}) ||
		!revoked(t, rcv.TokenRevocationStore(), receiver.TokenClaims{Issuer: idp, Subject: "alice-of-second.example"}) {
		t.Fatal("the tenant of the first transmitter revoked the tokens of a user of another issuer")
	}
}
