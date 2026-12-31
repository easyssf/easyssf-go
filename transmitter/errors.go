package transmitter

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/easyssf/easyssf-go/ssf"
)

// Reason is why a request of a receiver is refused, with the HTTP status the stream management
// API answers with (SSF 1.0, section 8.1).
type Reason int

const (
	// InvalidRequest: the request cannot be parsed or is otherwise invalid.
	InvalidRequest Reason = iota + 1
	// NotFound: there is no such stream, or it is not a stream of this receiver.
	NotFound
	// Conflict: the receiver has a stream already (SSF 1.0, section 8.1.1.1).
	Conflict
	// TooManyRequests: the receiver asks more often than the transmitter answers (SSF 1.0,
	// section 8.1.4.2: verification requests, see min_verification_interval).
	TooManyRequests
)

// Status is the HTTP status a request that is refused for the reason is answered with.
func (r Reason) Status() int {
	switch r {
	case InvalidRequest:
		return http.StatusBadRequest
	case NotFound:
		return http.StatusNotFound
	case Conflict:
		return http.StatusConflict
	case TooManyRequests:
		return http.StatusTooManyRequests
	}
	return http.StatusInternalServerError
}

// Error says that the transmitter refuses a request of a receiver (SsfTransmitterException in
// Java). Its message is for the receiver to read: no secrets.
type Error struct {
	// Reason is why, and with it the HTTP status.
	Reason Reason
	// Message says what is wrong with the request.
	Message string
	// RetryAfter is, for TooManyRequests, after how long the request is answered again, which
	// the receiver is told (Retry-After); 0 if that is not what was wrong with it.
	RetryAfter time.Duration
}

func (e *Error) Error() string { return e.Message }

// refused is an Error with a formatted message.
func refused(reason Reason, format string, args ...any) *Error {
	return &Error{Reason: reason, Message: fmt.Sprintf(format, args...)}
}

// RefusalOf is the Error in the chain of err, nil if the transmitter did not refuse the request
// but failed on it.
func RefusalOf(err error) *Error {
	var refusal *Error
	if errors.As(err, &refusal) {
		return refusal
	}
	return nil
}

// ownError is an error the transmitter made and wrote the message of, which names no URL of
// the other side and quotes no text of somebody else: what reasonOf shows.
type ownError struct {
	message string
	cause   error
}

func (e *ownError) Error() string { return e.message }

func (e *ownError) Unwrap() error { return e.cause }

// said is an error in the words of the transmitter, with what may be said of its cause, if any.
func said(cause error, format string, args ...any) error {
	message := fmt.Sprintf(format, args...)
	if cause != nil {
		message += ": " + reasonOf(cause)
	}
	return &ownError{message: message, cause: cause}
}

// reasonOf is what an error has to say in a message that is stored or shown, the last error of
// an entry of the outbox for instance, or a line of the log (SsfUris.reasonOf in Java). An
// error the transmitter made says it with its message, and so does an *ssf.HTTPError, which is
// what an integration says something with. Any other one is named by its type and no more:
// what a store, a secret store, a delivery handler or an HTTP client of the application says
// is text of somebody else, which may quote a URL with a token in its query, the push endpoint
// of a receiver for instance.
//
// Java tells by the stack trace who made an exception of easyssf; a Go error has none, so only
// what this package marks is taken for its own. An *Error an application makes is not.
func reasonOf(err error) string {
	if own, ok := err.(*ownError); ok { //nolint:errorlint // the error itself: what wraps it are the words of somebody else
		return own.message
	}
	return ssf.ReasonOf(err)
}

// typeOf names an error by its type, whatever the type: for what the application hands in, a
// secret store or a delivery handler, which may return an error of easyssf with words of its
// own.
func typeOf(err error) string { return fmt.Sprintf("%T", err) }
