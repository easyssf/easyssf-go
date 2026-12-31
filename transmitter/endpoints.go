package transmitter

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/easyssf/easyssf-go/ssf"
)

// DefaultMaxRequestSize is the largest request body the endpoints take by default, in bytes.
const DefaultMaxRequestSize = 256 * 1024

var endpointPaths = []string{JWKSPath, ConfigurationPath, StatusPath, AddSubjectPath, RemoveSubjectPath, VerificationPath}

// EndpointRequest is a request to the endpoints of a transmitter, for whatever serves HTTP
// without net/http.
type EndpointRequest struct {
	// Method is the HTTP method.
	Method string
	// URL is the URL as the receiver called it, with scheme and host: a request goes to the
	// transmitter whose issuer its URL is below.
	URL *url.URL
	// Header are the headers of the request.
	Header http.Header
	// Body is the body of the request. Whatever serves HTTP reads one byte more than
	// Endpoints.MaxRequestSize at most and hands over what it has; the answer to a body that
	// is too large is given by the endpoints.
	Body []byte
	// ClientCertificate is the certificate the client presented in the TLS handshake, nil for
	// none.
	ClientCertificate *x509.Certificate
}

// EndpointResponse is the response of the endpoints to a request.
type EndpointResponse struct {
	// Status is the HTTP status.
	Status int
	// Header are the headers of the response.
	Header http.Header
	// Body is the body of the response, nil for none.
	Body []byte
}

// Endpoints are the HTTP endpoints of transmitters (SsfTransmitterEndpoints in Java): the
// transmitter metadata (SSF 1.0, section 7.2) and JWK Set, the stream management API (section
// 8.1) and the poll endpoints (RFC 8936). An http.Handler: mount it so that it gets every
// request below the issuers and the ones for /.well-known/ssf-configuration, or ask MayHandle
// whether a request is one for a transmitter at all. A framework that cannot wrap an
// http.Handler calls Handle and writes the response.
//
// Everything but the metadata and the JWK Set needs the receiver to authenticate. A request is
// refused in this order: not authenticated (401), may not do that (403), cannot be parsed
// (400), about a stream the receiver does not have (404).
//
//	| Endpoint, below the issuer                                    |                              |
//	| /.well-known/ssf-configuration (before the path of the issuer) | transmitter metadata         |
//	| /jwks                                                          | JWK Set                      |
//	| /streams                                                       | GET, POST, PATCH, PUT, DELETE |
//	| /status                                                        | GET, POST                    |
//	| /subjects/add, /subjects/remove                                | POST                         |
//	| /verify                                                        | POST                         |
//	| /poll/{stream_id}                                              | POST                         |
type Endpoints struct {
	transmitters  Resolver
	authenticator ReceiverAuthenticator
	// MaxRequestSize is the largest request body the endpoints take, in bytes;
	// DefaultMaxRequestSize if 0. A larger one is answered with 413 (RFC 9110, section
	// 15.5.14).
	MaxRequestSize int
	// CORSDisabled says that the metadata and the JWK Set are not to be read from a page of
	// another origin with Cross-Origin Resource Sharing (Fetch Standard, "CORS protocol"). By
	// default they are: both are public documents, and OpenID Connect Discovery 1.0, sections
	// 3 and 4, and the draft of SSF 1.1, section 7.2, recommend it, so that a client in a
	// browser can read them. They are answered with Access-Control-Allow-Origin: *, and a
	// preflight request for them is answered. The endpoints a receiver has to authenticate
	// for never permit it, whatever is set here.
	CORSDisabled bool
	// ExternalURL gives the URL of a request as the receiver called it, with scheme and host,
	// for ServeHTTP. By default the Host header and the request URI of the request: behind a
	// proxy that rewrites the host this has to read what the proxy says, from headers that
	// only it can set.
	ExternalURL func(r *http.Request) *url.URL
	// Log is where failures of stores and of the authenticator are logged; discarded if nil.
	Log *slog.Logger
}

// NewEndpoints are the endpoints of the transmitters the resolver finds: one transmitter, or
// several, one per tenant. authenticator tells which receiver is calling and what it may do.
func NewEndpoints(transmitters Resolver, authenticator ReceiverAuthenticator) (*Endpoints, error) {
	if transmitters == nil || authenticator == nil {
		return nil, errors.New("the endpoints need transmitters and an authenticator")
	}
	return &Endpoints{transmitters: transmitters, authenticator: authenticator}, nil
}

// NewEndpointsOf are the endpoints of one transmitter.
func NewEndpointsOf(transmitter *Transmitter, authenticator ReceiverAuthenticator) (*Endpoints, error) {
	transmitters, err := NewTransmitters(transmitter)
	if err != nil {
		return nil, err
	}
	return NewEndpoints(transmitters, authenticator)
}

// MetadataPath is the path of the metadata document of the transmitter with the issuer: the
// well-known path, followed by the path of the issuer (SSF 1.0, section 7.2).
func MetadataPath(issuer string) string {
	parsed, err := url.Parse(issuer)
	if err != nil {
		return WellKnownPath
	}
	return WellKnownPath + strings.TrimSuffix(parsed.EscapedPath(), "/")
}

// MayHandle reports whether a path has the shape of one of these endpoints, whatever the
// transmitters are: the well-known path of the metadata (SSF 1.0, section 7.2), a path that
// ends with one of the endpoints, or a poll endpoint with the identifier of a stream. Nothing
// is looked up; a path it accepts is one of an endpoint only if there is a transmitter with
// that issuer. path is the path of the request as it was sent, not decoded.
func MayHandle(path string) bool {
	for _, wellKnown := range []string{WellKnownPath, SSEWellKnownPath} {
		if rest, ok := strings.CutPrefix(path, wellKnown); ok {
			return rest == "" || strings.HasPrefix(rest, "/")
		}
	}
	for _, endpoint := range endpointPaths {
		if strings.HasSuffix(path, endpoint) {
			return true
		}
	}
	stream := strings.LastIndex(path, "/")
	return stream > 0 && strings.HasSuffix(path[:stream], PollPath)
}

// PermitsCrossOrigin reports whether a request from a page of another origin to the URL is
// permitted (CORSDisabled): it is the metadata or the JWK Set of a transmitter that is known.
// For whatever serves HTTP and answers preflight requests itself. called is the URL as it was
// called, with its host.
func (e *Endpoints) PermitsCrossOrigin(ctx context.Context, called *url.URL) bool {
	if e.CORSDisabled || called == nil || !MayHandle(called.EscapedPath()) {
		return false
	}
	target, err := e.resolve(ctx, called)
	if err != nil {
		orDiscard(e.Log).Error("The transmitter could not find the transmitter", "error", reasonOf(err))
		return false
	}
	return target != nil && (target.metadata || target.endpoint == JWKSPath)
}

// target is the transmitter a request is for and the endpoint below its issuer, or the
// metadata.
type target struct {
	transmitter *Transmitter
	endpoint    string
	metadata    bool
	// legacy says that the metadata is the one of the legacy profile
	legacy bool
}

// resolve finds the transmitter a request is for. The URL of an endpoint is the issuer
// followed by the path of the endpoint, and that of the metadata has the well-known path
// before the path of the issuer (SSF 1.0, section 7.2), so the issuer can be read off the URL
// and need not be searched for: one transmitter is asked for, however many there are.
func (e *Endpoints) resolve(ctx context.Context, called *url.URL) (*target, error) {
	if called == nil || called.Hostname() == "" {
		return nil, nil
	}
	path := called.EscapedPath()
	for _, wellKnown := range []string{WellKnownPath, SSEWellKnownPath} {
		issuerPath, ok := strings.CutPrefix(path, wellKnown)
		if !ok {
			continue
		}
		if issuerPath != "" && !strings.HasPrefix(issuerPath, "/") {
			return nil, nil
		}
		found, err := e.targetOf(ctx, called, issuerPath, "", true)
		if err != nil || found == nil {
			return nil, err
		}
		// the legacy metadata of a transmitter that speaks the legacy profile only
		if found.legacy = wellKnown == SSEWellKnownPath; found.legacy && !found.transmitter.settings.Speaks(ssf.ProfileSSECAEP) {
			return nil, nil
		}
		return found, nil
	}
	for _, endpoint := range endpointPaths {
		// as it was sent: the path of an issuer is compared with what is in front of the
		// endpoint without decoding it, so that two issuers that differ in how a character is
		// written stay two
		if issuerPath, ok := strings.CutSuffix(path, endpoint); ok {
			return e.targetOf(ctx, called, issuerPath, endpoint, false)
		}
	}
	// a poll endpoint: the identifier of the stream is the last segment
	stream := strings.LastIndex(path, "/")
	if stream > 0 && strings.HasSuffix(path[:stream], PollPath) {
		issuerPath := path[:stream-len(PollPath)]
		return e.targetOf(ctx, called, issuerPath, path[len(issuerPath):], false)
	}
	return nil, nil
}

// targetOf is the target at the transmitter whose issuer has the host of the request and the
// given path. A host is not case-sensitive and is tried in lower case; the port of https may
// be named in the URL or left out, and the issuer is tried without it first.
func (e *Endpoints) targetOf(ctx context.Context, called *url.URL, issuerPath, endpoint string, metadata bool) (*target, error) {
	host := strings.ToLower(called.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	transmitter, err := e.transmitterAt(ctx, "https", "443", host, called.Port(), issuerPath)
	if err == nil && transmitter == nil && ssf.IsLoopback(called) {
		// a transmitter on the machine of a developer, the one issuer without TLS
		transmitter, err = e.transmitterAt(ctx, "http", "80", host, called.Port(), issuerPath)
	}
	if err != nil || transmitter == nil {
		return nil, err
	}
	return &target{transmitter: transmitter, endpoint: endpoint, metadata: metadata}, nil
}

func (e *Endpoints) transmitterAt(ctx context.Context, scheme, defaultPort, host, port, issuerPath string) (*Transmitter, error) {
	origin := scheme + "://" + host
	if port != "" && port != defaultPort {
		return e.transmitters.Resolve(ctx, origin+":"+port+issuerPath)
	}
	transmitter, err := e.transmitters.Resolve(ctx, origin+issuerPath)
	if err != nil || transmitter != nil {
		return transmitter, err
	}
	return e.transmitters.Resolve(ctx, origin+":"+defaultPort+issuerPath)
}

func (e *Endpoints) maxRequestSize() int {
	if e.MaxRequestSize > 0 {
		return e.MaxRequestSize
	}
	return DefaultMaxRequestSize
}

// ServeHTTP implements http.Handler.
func (e *Endpoints) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	called := e.calledURL(r)
	// one byte more than the limit: enough to tell that the body is too large
	var body []byte
	if r.Body != nil {
		var err error
		if body, err = io.ReadAll(io.LimitReader(r.Body, int64(e.maxRequestSize())+1)); err != nil {
			http.Error(w, "", http.StatusBadRequest)
			return
		}
	}
	request := EndpointRequest{Method: r.Method, URL: called, Header: r.Header, Body: body}
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		request.ClientCertificate = r.TLS.PeerCertificates[0]
	}
	// a receiver that hangs up does not leave a stream half changed
	response := e.Handle(context.WithoutCancel(r.Context()), request)
	for name, values := range response.Header {
		w.Header()[name] = values
	}
	w.WriteHeader(response.Status)
	if response.Body != nil {
		_, _ = w.Write(response.Body)
	}
}

func (e *Endpoints) calledURL(r *http.Request) *url.URL {
	if e.ExternalURL != nil {
		return e.ExternalURL(r)
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	called, err := url.Parse(scheme + "://" + r.Host + r.URL.RequestURI())
	if err != nil {
		return nil
	}
	return called
}

// Handle answers a request to the endpoints.
func (e *Endpoints) Handle(ctx context.Context, request EndpointRequest) EndpointResponse {
	target, err := e.resolve(ctx, request.URL)
	if err != nil {
		return e.failed("find the transmitter", err)
	}
	if target == nil {
		return errorResponse(http.StatusNotFound, "not_found", "There is no such endpoint")
	}
	transmitter := target.transmitter
	if !target.metadata && !transmitter.settings.SubjectManagementEnabled && (target.endpoint == AddSubjectPath || target.endpoint == RemoveSubjectPath) {
		// not there, as the metadata says, whoever asks and whatever is sent: before the
		// request is looked at, as for any other path that is no endpoint
		return errorResponse(http.StatusNotFound, "not_found", "There is no such endpoint")
	}
	if len(request.Body) > e.maxRequestSize() {
		return EndpointResponse{Status: http.StatusRequestEntityTooLarge}
	}
	if target.metadata {
		return e.publicDocument(request, func() EndpointResponse {
			if target.legacy {
				return jsonResponse(http.StatusOK, transmitter.SSEMetadata())
			}
			return jsonResponse(http.StatusOK, transmitter.Metadata().Claims())
		})
	}
	endpoint := target.endpoint
	if endpoint == JWKSPath {
		return e.publicDocument(request, func() EndpointResponse {
			keys, err := transmitter.JWKSet(ctx)
			if err != nil {
				return e.failed("read the JWK Set", err)
			}
			return EndpointResponse{Status: http.StatusOK, Header: jsonHeader(), Body: keys}
		})
	}
	poll := strings.HasPrefix(endpoint, PollPath+"/")
	// RFC 6750, section 2.3: a token in the query is not looked at
	authentication, err := e.authenticator.Authenticate(ctx, AuthenticationRequest{Issuer: transmitter.Issuer(), Method: request.Method,
		URL: request.URL, Header: request.Header, ClientCertificate: request.ClientCertificate})
	if err != nil {
		return e.failed("authenticate the receiver", err)
	}
	if !authentication.IsAuthenticated() {
		// RFC 6750, section 3: a request without credentials gets a bare challenge, one with
		// credentials that are not accepted the error code invalid_token
		challenge := "Bearer"
		if authentication.Refused {
			challenge = `Bearer error="invalid_token"`
		}
		return EndpointResponse{Status: http.StatusUnauthorized, Header: http.Header{"Www-Authenticate": {challenge}}}
	}
	if !authentication.Allows(requiredAccess(endpoint, poll, request.Method)) {
		// RFC 6750, section 3.1: the credentials are good, but not for this request
		return EndpointResponse{Status: http.StatusForbidden, Header: http.Header{"Www-Authenticate": {`Bearer error="insufficient_scope"`}}}
	}
	receiver := authentication.Receiver
	var response EndpointResponse
	switch {
	case poll:
		streamID, unescapeErr := url.PathUnescape(endpoint[len(PollPath)+1:])
		if unescapeErr != nil {
			return errorResponse(http.StatusNotFound, "not_found", "There is no such stream")
		}
		response, err = e.poll(ctx, transmitter, receiver, streamID, request)
	case endpoint == ConfigurationPath:
		response, err = e.configuration(ctx, transmitter, receiver, request)
	case endpoint == StatusPath:
		response, err = e.status(ctx, transmitter, receiver, request)
	case endpoint == AddSubjectPath:
		response, err = e.subject(ctx, transmitter, receiver, request, true)
	case endpoint == RemoveSubjectPath:
		response, err = e.subject(ctx, transmitter, receiver, request, false)
	default:
		response, err = e.verification(ctx, transmitter, receiver, request)
	}
	if err == nil {
		return response
	}
	var malformed *ssf.StreamRequestError
	if errors.As(err, &malformed) {
		return errorResponse(http.StatusBadRequest, "invalid_request", malformed.Error())
	}
	refusal := RefusalOf(err)
	if refusal == nil {
		return e.failed("answer a receiver", err)
	}
	response = errorResponse(refusal.Reason.Status(), reasonCode(refusal.Reason), refusal.Message)
	if refusal.RetryAfter > 0 {
		// RFC 9110, section 10.2.3: whole seconds, and not sooner than it is true
		seconds := max(int64((refusal.RetryAfter+999*time.Millisecond)/time.Second), 1)
		response.Header.Set("Retry-After", strconv.FormatInt(seconds, 10))
	}
	return response
}

// publicDocument answers a request for the metadata or the JWK Set, which anyone may read,
// also a page of another origin unless CORSDisabled says otherwise: the response permits every
// origin, as it is the same for all and no credentials are involved, and a preflight request
// (Fetch Standard, "CORS-preflight request": OPTIONS with Origin and
// Access-Control-Request-Method) is answered for GET, with the headers it asks for.
func (e *Endpoints) publicDocument(request EndpointRequest, document func() EndpointResponse) EndpointResponse {
	read := func() EndpointResponse {
		if request.Method != http.MethodGet {
			return methodNotAllowed("GET")
		}
		return document()
	}
	if e.CORSDisabled {
		return read()
	}
	if request.Method == http.MethodOptions && request.Header.Get("Origin") != "" && request.Header.Get("Access-Control-Request-Method") != "" {
		header := http.Header{}
		header.Set("Access-Control-Allow-Origin", "*")
		header.Set("Access-Control-Allow-Methods", "GET")
		if requested := request.Header.Values("Access-Control-Request-Headers"); len(requested) > 0 {
			header.Set("Access-Control-Allow-Headers", strings.Join(requested, ", "))
			header.Set("Vary", "Access-Control-Request-Headers")
		}
		header.Set("Access-Control-Max-Age", "86400")
		return EndpointResponse{Status: http.StatusNoContent, Header: header}
	}
	response := read()
	if response.Header == nil {
		response.Header = http.Header{}
	}
	response.Header.Set("Access-Control-Allow-Origin", "*")
	return response
}

func reasonCode(reason Reason) string {
	switch reason {
	case NotFound:
		return "not_found"
	case Conflict:
		return "conflict"
	case TooManyRequests:
		return "too_many_requests"
	}
	return "invalid_request"
}

// failed answers a request the transmitter could not answer, without saying why: the cause is
// logged.
func (e *Endpoints) failed(what string, err error) EndpointResponse {
	orDiscard(e.Log).Error("The transmitter could not "+what, "error", reasonOf(err))
	return errorResponse(http.StatusInternalServerError, "server_error", "The transmitter could not answer the request")
}

// requiredAccess is what a receiver needs for a request (CAEP Interoperability Profile 1.0,
// section 2.7): reading the configuration and the status of a stream is ssf.read, everything
// that changes something is ssf.manage. The profile does not name the poll endpoint; getting
// the events of its stream is what a receiver that may read is there for.
func requiredAccess(endpoint string, poll bool, method string) ReceiverAccess {
	if poll || (method == http.MethodGet && (endpoint == ConfigurationPath || endpoint == StatusPath)) {
		return AccessRead
	}
	return AccessManage
}

func (e *Endpoints) configuration(ctx context.Context, transmitter *Transmitter, receiver string, request EndpointRequest) (EndpointResponse, error) {
	streams := transmitter.Streams()
	streamID, named := "", false
	if request.URL != nil {
		query := request.URL.Query()
		streamID, named = query.Get("stream_id"), query.Has("stream_id")
	}
	switch request.Method {
	case http.MethodGet:
		if named {
			configuration, err := streams.Stream(ctx, receiver, streamID)
			if err != nil {
				return EndpointResponse{}, err
			}
			return jsonResponse(http.StatusOK, configuration.Claims()), nil
		}
		// SSF 1.0, section 8.1.1.2: without a stream_id all streams of the receiver, an empty
		// array if it has none
		configurations, err := streams.Streams(ctx, receiver)
		if err != nil {
			return EndpointResponse{}, err
		}
		all := make([]ssf.Claims, 0, len(configurations))
		for _, configuration := range configurations {
			all = append(all, configuration.Claims())
		}
		return jsonResponse(http.StatusOK, all), nil
	case http.MethodPost:
		body, err := parseBody(request)
		if err != nil {
			return EndpointResponse{}, err
		}
		streamRequest, err := ssf.ParseStreamRequest(body)
		if err != nil {
			return EndpointResponse{}, err
		}
		configuration, err := streams.CreateStream(ctx, receiver, streamRequest)
		if err != nil {
			return EndpointResponse{}, err
		}
		return jsonResponse(http.StatusCreated, configuration.Claims()), nil
	case http.MethodPatch, http.MethodPut:
		body, err := parseBody(request)
		if err != nil {
			return EndpointResponse{}, err
		}
		// SSF 1.0, sections 8.1.1.3 and 8.1.1.4: an update or replace names its stream in the
		// body, and what the transmitter supplied may come back with it, but has to match
		streamID, err := stringOf(body, "stream_id")
		if err != nil {
			return EndpointResponse{}, err
		}
		existing, err := streams.Stream(ctx, receiver, streamID)
		if err != nil {
			return EndpointResponse{}, err
		}
		if mismatch := existing.MismatchOfTransmitterSupplied(body); mismatch != "" {
			return EndpointResponse{}, refused(InvalidRequest, "%s does not match", mismatch)
		}
		streamRequest, err := ssf.ParseStreamRequest(body)
		if err != nil {
			return EndpointResponse{}, err
		}
		var configuration *ssf.StreamConfiguration
		if request.Method == http.MethodPatch {
			configuration, err = streams.UpdateStream(ctx, receiver, streamID, streamRequest)
		} else {
			configuration, err = streams.ReplaceStream(ctx, receiver, streamID, streamRequest)
		}
		if err != nil {
			return EndpointResponse{}, err
		}
		return jsonResponse(http.StatusOK, configuration.Claims()), nil
	case http.MethodDelete:
		if err := streams.DeleteStream(ctx, receiver, streamID); err != nil {
			return EndpointResponse{}, err
		}
		return EndpointResponse{Status: http.StatusNoContent}, nil
	}
	return methodNotAllowed("GET, POST, PATCH, PUT, DELETE"), nil
}

func (e *Endpoints) status(ctx context.Context, transmitter *Transmitter, receiver string, request EndpointRequest) (EndpointResponse, error) {
	var status *ssf.StreamStatus
	switch request.Method {
	case http.MethodGet:
		streamID := ""
		if request.URL != nil {
			streamID = request.URL.Query().Get("stream_id")
		}
		var err error
		if status, err = transmitter.Streams().Status(ctx, receiver, streamID); err != nil {
			return EndpointResponse{}, err
		}
	case http.MethodPost:
		body, err := parseBody(request)
		if err != nil {
			return EndpointResponse{}, err
		}
		values := make([]string, 3)
		for index, name := range []string{"stream_id", "status", "reason"} {
			if values[index], err = stringOf(body, name); err != nil {
				return EndpointResponse{}, err
			}
		}
		if status, err = transmitter.Streams().UpdateStatus(ctx, receiver, values[0], values[1], values[2]); err != nil {
			return EndpointResponse{}, err
		}
	default:
		return methodNotAllowed("GET, POST"), nil
	}
	return jsonResponse(http.StatusOK, status.Claims()), nil
}

func (e *Endpoints) subject(ctx context.Context, transmitter *Transmitter, receiver string, request EndpointRequest, add bool) (EndpointResponse, error) {
	if request.Method != http.MethodPost {
		return methodNotAllowed("POST"), nil
	}
	body, err := parseBody(request)
	if err != nil {
		return EndpointResponse{}, err
	}
	subject, ok := body["subject"].(map[string]any)
	if !ok {
		return EndpointResponse{}, refused(InvalidRequest, "subject must be an object")
	}
	streamID, err := stringOf(body, "stream_id")
	if err != nil {
		return EndpointResponse{}, err
	}
	if add {
		// SSF 1.0, section 8.1.3.2: 200 for an added subject
		return EndpointResponse{Status: http.StatusOK}, transmitter.Streams().AddSubject(ctx, receiver, streamID, subject)
	}
	// SSF 1.0, section 8.1.3.3: 204 for a removed subject
	return EndpointResponse{Status: http.StatusNoContent}, transmitter.Streams().RemoveSubject(ctx, receiver, streamID, subject)
}

func (e *Endpoints) verification(ctx context.Context, transmitter *Transmitter, receiver string, request EndpointRequest) (EndpointResponse, error) {
	if request.Method != http.MethodPost {
		return methodNotAllowed("POST"), nil
	}
	body, err := parseBody(request)
	if err != nil {
		return EndpointResponse{}, err
	}
	streamID, err := stringOf(body, "stream_id")
	if err != nil {
		return EndpointResponse{}, err
	}
	state, err := stringOf(body, "state")
	if err != nil {
		return EndpointResponse{}, err
	}
	// SSF 1.0, section 8.1.4.2
	return EndpointResponse{Status: http.StatusNoContent}, transmitter.Streams().RequestVerification(ctx, receiver, streamID, state)
}

func (e *Endpoints) poll(ctx context.Context, transmitter *Transmitter, receiver, streamID string, request EndpointRequest) (EndpointResponse, error) {
	if request.Method != http.MethodPost {
		return methodNotAllowed("POST"), nil
	}
	body, err := parseBody(request)
	if err != nil {
		return EndpointResponse{}, err
	}
	response, err := transmitter.Polls().Poll(ctx, receiver, streamID, body)
	if err != nil {
		return EndpointResponse{}, err
	}
	return jsonResponse(http.StatusOK, response), nil
}

func parseBody(request EndpointRequest) (ssf.Claims, error) {
	if strings.TrimSpace(string(request.Body)) == "" {
		return nil, refused(InvalidRequest, "The request has no body")
	}
	body, err := ssf.ParseClaims(request.Body)
	if err != nil || body == nil {
		return nil, refused(InvalidRequest, "The request body is not a JSON object")
	}
	return body, nil
}

func stringOf(body ssf.Claims, name string) (string, error) {
	value, present := body[name]
	if !present || value == nil {
		return "", nil
	}
	text, ok := value.(string)
	if !ok {
		return "", refused(InvalidRequest, "%s must be a string", name)
	}
	return text, nil
}

func jsonHeader() http.Header { return http.Header{"Content-Type": {"application/json"}} }

func jsonResponse(status int, body any) EndpointResponse {
	encoded, err := json.Marshal(body)
	if err != nil {
		return EndpointResponse{Status: http.StatusInternalServerError}
	}
	return EndpointResponse{Status: status, Header: jsonHeader(), Body: encoded}
}

func errorResponse(status int, code, description string) EndpointResponse {
	return jsonResponse(status, map[string]string{"err": code, "description": description})
}

func methodNotAllowed(allowed string) EndpointResponse {
	return EndpointResponse{Status: http.StatusMethodNotAllowed, Header: http.Header{"Allow": {allowed}}}
}
