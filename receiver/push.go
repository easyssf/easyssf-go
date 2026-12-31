package receiver

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/easyssf/easyssf-go/ssf"
)

// Push delivery (RFC 8935): header and body in, status and body out, plus the http.Handler.

// MaxSETSize is the maximum size of a SET in bytes. An endpoint does not need to read more than
// one byte beyond it.
const MaxSETSize = 256 * 1024

const (
	// PushContentType is the content type of an error document.
	PushContentType = "application/json"
	// PushContentLanguage is the language of the description in the error document, sent as
	// Content-Language header (RFC 8935, section 2.3).
	PushContentLanguage = "en"

	authenticationFailed = "authentication_failed"
)

// PushResponse is the response to a push request (RFC 8935, section 2.2 to 2.4).
type PushResponse struct {
	// Status is the HTTP status.
	Status int
	// Body is the JSON error document, nil if the response has no body; send it with the
	// PushContentType and PushContentLanguage headers.
	Body []byte
}

// IsAccepted reports whether the SET was accepted.
func (r PushResponse) IsAccepted() bool { return r.Status == http.StatusAccepted }

func pushError(status int, code, description string) PushResponse {
	body, _ := json.Marshal(map[string]string{"err": code, "description": description})
	return PushResponse{Status: status, Body: body}
}

// ExpectedAuthorizationHeaders is the Authorization header a transmitter has to send, by the
// issuer of its SETs; "" for none.
type ExpectedAuthorizationHeaders func(issuer string) string

// PushHandler handles SETs delivered using HTTP push (RFC 8935). It is an http.Handler for the
// endpoint the transmitter posts SETs to; frameworks without http.Handler adapters call Handle
// with the Authorization header and the body and send the returned response.
//
// A SET is verified and handled before it is acknowledged with 202 Accepted. Invalid SETs are
// rejected with 400 Bad Request and an error document. When the SET could not be processed for a
// reason the transmitter is not responsible for (its keys are temporarily not retrievable, an
// event handler failed) a 5xx status asks it to deliver the SET again.
//
// The handlers run with a context that is not cancelled when the transmitter disconnects, so a
// dropped request does not cancel them; a panic becomes a 500 and the dedup store releases the
// claim after its lease.
//
// One endpoint can serve all transmitters of a receiver, as the iss of a SET tells its
// transmitter: Handle and ServeHTTP. A receiver may as well give every transmitter an endpoint of
// its own, a path with the name of the transmitter for instance: HandleFor and ForTransmitter,
// with the issuer of the transmitter the endpoint belongs to. Such an endpoint knows the
// transmitter without reading the SET, so it checks the Authorization header before it reads the
// body also where the receiver has several transmitters.
type PushHandler struct {
	processor *Processor
	fixed     string
	byIssuer  ExpectedAuthorizationHeaders
	metrics   Metrics
	log       *slog.Logger
}

// NewPushHandler is a handler that expects exactly this Authorization header, or none if "".
func NewPushHandler(processor *Processor, expectedAuthorizationHeader string) *PushHandler {
	return &PushHandler{processor: processor, fixed: strings.TrimSpace(expectedAuthorizationHeader),
		metrics: processor.metrics, log: processor.log}
}

// NewPushHandlerByIssuer is for a receiver with several transmitters: the Authorization header a
// transmitter has to send is looked up by the issuer of the SET, which is read before the SET is
// verified.
func NewPushHandlerByIssuer(processor *Processor, expected ExpectedAuthorizationHeaders) *PushHandler {
	return &PushHandler{processor: processor, byIssuer: expected, metrics: processor.metrics, log: processor.log}
}

// Processor is the processor the SETs go to.
func (h *PushHandler) Processor() *Processor { return h.processor }

// Authenticate checks the Authorization header of a push request ("" if none) before its body
// is read, so that a caller that is not the transmitter cannot make the endpoint read a body of
// up to MaxSETSize. Optional: Handle checks the header as well, and ServeHTTP calls this first.
// It returns the response to send without reading the body, or nil if the body is to be read
// and passed to Handle: the header is the expected one, none is expected, or the expected one
// depends on the issuer of the SET.
func (h *PushHandler) Authenticate(authorizationHeader string) *PushResponse {
	if h.byIssuer == nil && !authenticated(h.fixed, authorizationHeader) {
		h.metrics.SetReceived("", ssf.Push, OutcomeUnauthenticated)
		response := pushError(http.StatusUnauthorized, authenticationFailed, "The transmitter could not be authenticated")
		return &response
	}
	return nil
}

// AuthenticateFor checks the Authorization header of a push request to the endpoint of one
// transmitter, the one with the given issuer, before its body is read. It returns the response
// to send without reading the body, or nil if the body is to be read and passed to HandleFor.
func (h *PushHandler) AuthenticateFor(transmitterIssuer, authorizationHeader string) *PushResponse {
	if !authenticated(h.expected(transmitterIssuer), authorizationHeader) {
		h.metrics.SetReceived(transmitterIssuer, ssf.Push, OutcomeUnauthenticated)
		response := pushError(http.StatusUnauthorized, authenticationFailed, "The transmitter could not be authenticated")
		return &response
	}
	return nil
}

// expected is the Authorization header the transmitter with the given issuer has to send.
func (h *PushHandler) expected(issuer string) string {
	if h.byIssuer == nil {
		return h.fixed
	}
	if issuer == "" {
		return ""
	}
	return strings.TrimSpace(h.byIssuer(issuer))
}

// Handle handles a push request: the Authorization header of the request ("" if none) and the
// body, the SET in JWS compact serialization.
func (h *PushHandler) Handle(ctx context.Context, authorizationHeader string, body []byte) PushResponse {
	if unauthenticated := h.Authenticate(authorizationHeader); unauthenticated != nil {
		return *unauthenticated
	}
	if len(body) > MaxSETSize {
		return pushError(http.StatusRequestEntityTooLarge, string(InvalidRequest), "The SET is too large")
	}
	if !utf8.Valid(body) {
		return pushError(http.StatusBadRequest, string(InvalidRequest), "The SET is not UTF-8")
	}
	encodedSET := strings.TrimSpace(string(body))
	if h.byIssuer != nil {
		issuer := UnverifiedIssuer(encodedSET)
		if !authenticated(h.expected(issuer), authorizationHeader) {
			h.metrics.SetReceived(h.processor.knownIssuer(issuer), ssf.Push, OutcomeUnauthenticated)
			return pushError(http.StatusUnauthorized, authenticationFailed, "The transmitter could not be authenticated")
		}
	}
	return h.process(ctx, encodedSET)
}

// HandleFor handles a push request to the endpoint of one transmitter, the one with the given
// issuer: the header is the one of that transmitter, and the SET has to be one of that
// transmitter. A SET with the iss of another transmitter of the receiver is rejected as
// invalid_issuer although the receiver could verify it: it came to the wrong endpoint, with the
// header of another transmitter.
func (h *PushHandler) HandleFor(ctx context.Context, transmitterIssuer, authorizationHeader string, body []byte) PushResponse {
	if unauthenticated := h.AuthenticateFor(transmitterIssuer, authorizationHeader); unauthenticated != nil {
		return *unauthenticated
	}
	if len(body) > MaxSETSize {
		return pushError(http.StatusRequestEntityTooLarge, string(InvalidRequest), "The SET is too large")
	}
	if !utf8.Valid(body) {
		return pushError(http.StatusBadRequest, string(InvalidRequest), "The SET is not UTF-8")
	}
	encodedSET := strings.TrimSpace(string(body))
	issuer := UnverifiedIssuer(encodedSET)
	if issuer == "" {
		// RFC 8417 requires iss: not a SET
		h.metrics.SetReceived(transmitterIssuer, ssf.Push, OutcomeInvalid)
		return pushError(http.StatusBadRequest, string(InvalidRequest), "The SET cannot be parsed or has no issuer")
	}
	if issuer != transmitterIssuer {
		h.log.Debug("Rejecting SET at the endpoint of another transmitter", "transmitter", transmitterIssuer)
		h.metrics.SetReceived(transmitterIssuer, ssf.Push, OutcomeInvalid)
		return pushError(http.StatusBadRequest, string(InvalidIssuer), "The SET was not issued by the transmitter of this endpoint")
	}
	return h.process(ctx, encodedSET)
}

func (h *PushHandler) process(ctx context.Context, encodedSET string) PushResponse {
	_, err := h.processor.Process(ctx, encodedSET, ssf.Push)
	switch {
	case err == nil:
		return PushResponse{Status: http.StatusAccepted}
	case RejectionOf(err) != nil:
		rejected := RejectionOf(err)
		h.log.Debug("Rejecting SET", "code", string(rejected.Code), "description", rejected.Description)
		return pushError(http.StatusBadRequest, string(rejected.Code), rejected.Description)
	case IsTransmitterUnavailable(err):
		h.log.Warn("Could not verify SET, asking the transmitter to deliver it again", "error", reasonOf(err))
		return PushResponse{Status: http.StatusServiceUnavailable}
	case errors.Is(err, ErrInProgress):
		// temporary: the transmitter delivers the SET again
		return PushResponse{Status: http.StatusServiceUnavailable}
	default:
		var storeError *StoreError
		if errors.As(err, &storeError) {
			h.log.Error("The dedup store failed, asking the transmitter to deliver the SET again", "error", reasonOf(err))
		}
		// a HandlingError was logged per handler
		return PushResponse{Status: http.StatusInternalServerError}
	}
}

// ServeHTTP implements http.Handler: POST with the SET as body, application/secevent+jwt. Mount
// it at the push endpoint path (/ssf/push by default) with a POST-only route, or let it answer
// 405 to other methods itself.
func (h *PushHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.serve(w, r, "")
}

// ForTransmitter is the http.Handler of the endpoint of one transmitter, the one with the given
// issuer, see HandleFor: mount it at a path of its own, POST only.
func (h *PushHandler) ForTransmitter(transmitterIssuer string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.serve(w, r, transmitterIssuer) })
}

// serve answers a push request to the shared endpoint, or to the endpoint of the transmitter
// with the given issuer if not "".
func (h *PushHandler) serve(w http.ResponseWriter, r *http.Request, transmitterIssuer string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	authorization := r.Header.Get("Authorization")
	// before the body is read: a caller without the expected header does not make the endpoint
	// read up to MaxSETSize
	var unauthenticated *PushResponse
	if transmitterIssuer != "" {
		unauthenticated = h.AuthenticateFor(transmitterIssuer, authorization)
	} else {
		unauthenticated = h.Authenticate(authorization)
	}
	if unauthenticated != nil {
		writePushResponse(w, *unauthenticated)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxSETSize+1))
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	// detached from the request: a transmitter that disconnects does not cancel the handlers
	ctx := context.WithoutCancel(r.Context())
	if transmitterIssuer != "" {
		writePushResponse(w, h.HandleFor(ctx, transmitterIssuer, authorization, body))
	} else {
		writePushResponse(w, h.Handle(ctx, authorization, body))
	}
}

func writePushResponse(w http.ResponseWriter, response PushResponse) {
	if response.Body != nil {
		w.Header().Set("Content-Type", PushContentType)
		w.Header().Set("Content-Language", PushContentLanguage)
	}
	w.WriteHeader(response.Status)
	if response.Body != nil {
		_, _ = w.Write(response.Body)
	}
}

func authenticated(expected, given string) bool {
	if expected == "" {
		return true
	}
	return subtle.ConstantTimeCompare([]byte(expected), []byte(given)) == 1
}
