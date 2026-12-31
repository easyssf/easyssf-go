package receiver

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/easyssf/easyssf-go/ssf"
)

// Clock is the time now. Tests replace it.
type Clock func() time.Time

// SystemClock is the system clock.
func SystemClock() time.Time { return time.Now() }

// ErrorCode is one of the error codes of RFC 8935, section 2.4, and invalid_state of SSF 1.0,
// section 8.1.4.1. Decided by this package, not by the JWT library. The specification may add
// codes: do not switch over them exhaustively.
type ErrorCode string

const (
	// InvalidRequest: the SET is malformed or lacks a claim.
	InvalidRequest ErrorCode = ssf.ErrorCodeInvalidRequest
	// InvalidKey: the SET is signed with a key the receiver does not accept.
	InvalidKey ErrorCode = ssf.ErrorCodeInvalidKey
	// InvalidIssuer: the SET was issued by another transmitter.
	InvalidIssuer ErrorCode = ssf.ErrorCodeInvalidIssuer
	// InvalidAudience: the SET is not addressed to this receiver.
	InvalidAudience ErrorCode = ssf.ErrorCodeInvalidAudience
	// AuthenticationFailed: whoever delivered the SET could not be authenticated; for a SETPolicy
	// that asks more of the sender than the push endpoint does.
	AuthenticationFailed ErrorCode = ssf.ErrorCodeAuthenticationFailed
	// AccessDenied: the transmitter may not deliver this SET to the receiver; for a SETPolicy
	// that does not take an event type or a subject from a transmitter.
	AccessDenied ErrorCode = ssf.ErrorCodeAccessDenied
	// InvalidState: the state of a verification event is not the expected one.
	InvalidState ErrorCode = ssf.ErrorCodeInvalidState
)

// RejectedError says that a SET is invalid; the transmitter must not deliver it again. It
// carries the error code reported to the transmitter (RFC 8935, section 2.4).
type RejectedError struct {
	// Code is the RFC 8935 error code.
	Code ErrorCode
	// Description is for the error document and the log.
	Description string
}

func (e *RejectedError) Error() string { return fmt.Sprintf("%s (%s)", e.Description, e.Code) }

// Rejected is a rejection with an error code.
func Rejected(code ErrorCode, format string, args ...any) error {
	return &RejectedError{Code: code, Description: fmt.Sprintf(format, args...)}
}

// RejectionOf returns the rejection in err, nil if the SET was not rejected (the transmitter was
// unavailable, say).
func RejectionOf(err error) *RejectedError {
	var rejected *RejectedError
	if errors.As(err, &rejected) {
		return rejected
	}
	return nil
}

// TransmitterUnavailableError says that the transmitter's metadata or keys cannot be obtained.
// Unlike an invalid SET this is a temporary condition, the SET should be delivered again later.
type TransmitterUnavailableError struct {
	Message string
	Cause   error
	// own says that easyssf made the error and wrote its message, which then says of the cause
	// what may be said of it, see reasonOf
	own bool
}

func (e *TransmitterUnavailableError) Error() string {
	if e.Cause != nil && !e.own {
		return e.Message + ": " + e.Cause.Error()
	}
	return e.Message
}

// Unwrap is the cause.
func (e *TransmitterUnavailableError) Unwrap() error { return e.Cause }

// Unavailable is an unavailability with a message and an optional cause, for a Verifier, a
// TokenProvider or a JWKSetSource of an application. What it says are the words of the
// application: where the receiver stores or shows why something failed, the health of a poll
// for instance, such an error is named by its type, as every error that is not one of easyssf.
func Unavailable(cause error, format string, args ...any) error {
	return &TransmitterUnavailableError{Message: fmt.Sprintf(format, args...), Cause: cause}
}

// unavailable is an unavailability in the words of easyssf: its message ends with what may be
// said of the cause, the message of an error of easyssf and the type of any other.
func unavailable(cause error, format string, args ...any) error {
	return &TransmitterUnavailableError{Message: withReason(fmt.Sprintf(format, args...), cause), Cause: cause, own: true}
}

// ownError is an error easyssf made and wrote the message of, which names no URL of the other
// side and quotes no text of somebody else: what reasonOf shows.
type ownError struct {
	message string
	cause   error
}

func (e *ownError) Error() string { return e.message }

func (e *ownError) Unwrap() error { return e.cause }

// said is an error in the words of easyssf, with what may be said of its cause, if any.
func said(cause error, format string, args ...any) error {
	return &ownError{message: withReason(fmt.Sprintf(format, args...), cause), cause: cause}
}

func withReason(message string, cause error) string {
	if cause == nil {
		return message
	}
	return message + ": " + reasonOf(cause)
}

// reasonOf is what an error has to say in a message that is stored or shown: the last error of
// a poll or of a stream registration, which the health of an application shows, and a line of
// the log (SsfUris.reasonOf in Java). An error easyssf made says it with its message, which
// names no URL of the other side. Any other one is named by its type and no more: what a
// store, a handler, a token provider or an HTTP client of the application says is text of
// somebody else, which may quote a URL with a token in its query, and what such a text holds
// cannot be told for certain.
//
// Java tells by the stack trace who made an exception of easyssf; a Go error has none, so the
// errors of this package carry a mark that only this package sets. An error an application
// makes of an exported type, with Unavailable for instance, has it not.
func reasonOf(err error) string {
	switch own := err.(type) { //nolint:errorlint // the error itself: what wraps it are the words of somebody else
	case *ownError:
		return own.message
	case *TransmitterUnavailableError:
		if own.own {
			return own.Message
		}
	case *StreamError:
		if own.own {
			return own.Message
		}
	case *PollError:
		if own.own {
			return own.Message
		}
	case *IssuerMismatchError:
		return own.Error()
	case *StoreError:
		return "the dedup store failed: " + reasonOf(own.Cause)
	case joinedErrors:
		reasons := make([]string, 0, len(own))
		for _, one := range own {
			reasons = append(reasons, reasonOf(one))
		}
		return strings.Join(reasons, "; ")
	case *HandlingError:
		return fmt.Sprintf("%d handler(s) failed for the SET, the first with: %s", own.Failed, reasonOf(own.First))
	case nil:
		return "unknown"
	}
	if err == ErrInProgress || err == ErrRegistrationSuperseded || err == ErrResponseTooLarge { //nolint:errorlint // the error itself
		return err.Error()
	}
	return ssf.ReasonOf(err)
}

// IsTransmitterUnavailable reports whether err says the transmitter was unavailable.
func IsTransmitterUnavailable(err error) bool {
	var unavailable *TransmitterUnavailableError
	return errors.As(err, &unavailable)
}

// ErrInProgress says that another instance is handling the SET; leave it for redelivery.
var ErrInProgress = errors.New("the SET is being handled by another instance")

// HandlingError says that one or more handlers failed; the SET must be delivered again.
type HandlingError struct {
	// Failed is how many handlers returned an error.
	Failed int
	// First is the error of the first handler that failed.
	First error
}

func (e *HandlingError) Error() string {
	return fmt.Sprintf("%d handler(s) failed for the SET, the first with: %v", e.Failed, e.First)
}

// Unwrap is the first error.
func (e *HandlingError) Unwrap() error { return e.First }

// StoreError says that the dedup store failed.
type StoreError struct{ Cause error }

func (e *StoreError) Error() string { return "the dedup store failed: " + e.Cause.Error() }

// Unwrap is the cause.
func (e *StoreError) Unwrap() error { return e.Cause }
