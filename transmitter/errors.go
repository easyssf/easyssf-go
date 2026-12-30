package transmitter

import (
	"errors"
	"fmt"
	"net/http"
	"time"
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
