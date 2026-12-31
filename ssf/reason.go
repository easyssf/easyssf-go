package ssf

import (
	"fmt"
	"net/url"
)

// HTTPError is a failed HTTP call as easyssf describes it: its message is written here and
// names a URL without its query, fragment and user information, which may hold a secret
// (SsfHttpException in Java). That tells it from the error of an HTTP client, whose message
// may quote the URL it called as it is, and which is therefore named by its type only where a
// message is stored or shown, see ReasonOf. It is the one type an integration is meant to say
// something with: an http.RoundTripper that has something to say returns one.
type HTTPError struct {
	// Message says what went wrong, without anything of a URL that may be a secret.
	Message string
	// Cause is what was underneath, for errors.Is and errors.As; its message is not shown with
	// this one.
	Cause error
}

func (e *HTTPError) Error() string { return e.Message }

// Unwrap is the cause.
func (e *HTTPError) Unwrap() error { return e.Cause }

// ReasonOf is what an error has to say in a message that is stored or shown, the last error of
// a poll in the health of an application for instance (SsfUris.reasonOf in Java). An
// *HTTPError says it with its message. Any other error is named by its type and no more: the
// message of an HTTP client, a parser, a store or a handler of the application is text of
// somebody else, which may quote a URL as it is, and what such a text holds cannot be told for
// certain. The packages of easyssf know their own errors besides and show the words of those.
//
// The error of an http.Client is a *url.Error, which every failed call has: it is named by the
// type of what is underneath, and as a timeout if it is one. A nil error is "unknown".
func ReasonOf(err error) string {
	if err == nil {
		return "unknown"
	}
	if said := saidBy(err); said != nil {
		return said.Message
	}
	return typeOf(err)
}

// saidBy is the *HTTPError an error is, or the one the *url.Error of an http.Client is around;
// nil for any other error, also one that wraps an *HTTPError in words of its own.
func saidBy(err error) *HTTPError {
	switch own := err.(type) { //nolint:errorlint // the error itself: what wraps it are the words of somebody else
	case *HTTPError:
		return own
	case *url.Error:
		if said, ok := own.Err.(*HTTPError); ok { //nolint:errorlint // what the envelope of the client is around
			return said
		}
	}
	return nil
}

func typeOf(err error) string {
	if failed, ok := err.(*url.Error); ok && failed.Err != nil { //nolint:errorlint // the envelope itself
		if failed.Timeout() {
			return typeOf(failed.Err) + " (timeout)"
		}
		return typeOf(failed.Err)
	}
	return fmt.Sprintf("%T", err)
}

// RequestFailed is the error of an http.Client as a message may have it: that no response was
// received, and the type of what the client said, never its words. A *url.Error quotes the URL
// of the request with its query, which may hold a token, and what a transport says underneath
// may quote it as well (SsfHttpClient.send in Java, which does that for an exception that is
// not checked; the error of a Go client always names the URL). The cause stays what it was,
// for errors.Is and errors.As. An *HTTPError of a transport is returned as it is, and so is
// nil.
func RequestFailed(err error) error {
	if err == nil {
		return nil
	}
	if said := saidBy(err); said != nil {
		return said
	}
	return &HTTPError{Message: "no response was received: " + typeOf(err), Cause: err}
}
