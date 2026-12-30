package transmitter

import (
	"context"
	"crypto"
	"crypto/subtle"
	"crypto/x509"
	"errors"
	"net/http"
	"net/url"
	"strings"
)

const crypto256 = crypto.SHA256

// ReceiverAccess is what a receiver may do at a transmitter, as the CAEP Interoperability
// Profile 1.0, section 2.7 divides it between the scopes ssf.read and ssf.manage. Each level
// includes the ones before it.
type ReceiverAccess int

const (
	// AccessNone: nothing: the receiver is known, but its credentials are for something else.
	// Its requests are answered with 403.
	AccessNone ReceiverAccess = iota
	// AccessRead: read the configuration and the status of its streams (ssf.read), and poll
	// them: getting the events of a stream changes nothing a receiver is asked about.
	AccessRead
	// AccessManage: everything: also create, change and delete streams, change their status,
	// add and remove subjects, and ask for verification (ssf.manage).
	AccessManage
)

// Allows reports whether the access is enough for what is required.
func (a ReceiverAccess) Allows(required ReceiverAccess) bool {
	return a != AccessNone && a >= required
}

// AuthenticationRequest is a request to a transmitter, as far as it tells who is calling: the
// credentials in its headers, and what credentials that are bound to their holder are checked
// against, the method and URL of the request (DPoP, RFC 9449) and the certificate of the TLS
// client (RFC 8705). SsfAuthenticationRequest in Java.
type AuthenticationRequest struct {
	// Issuer is the issuer of the transmitter that is called: credentials for one transmitter
	// are not credentials for another.
	Issuer string
	// Method is the HTTP method of the request.
	Method string
	// URL is the URL of the request as the receiver called it.
	URL *url.URL
	// Header are the headers of the request.
	Header http.Header
	// ClientCertificate is the certificate the client presented in the TLS handshake, nil if
	// it presented none or whatever serves HTTP does not know.
	ClientCertificate *x509.Certificate
}

// Authorization is the Authorization header of the request, "" if it has none.
func (r AuthenticationRequest) Authorization() string { return r.Header.Get("Authorization") }

// AuthenticationResult is what an authenticator found out about a request.
type AuthenticationResult struct {
	// Receiver is the name of the receiver, "" if the request is not authenticated. The name
	// is unique for one transmitter only.
	Receiver string
	// Refused says whether the request carried credentials that are not accepted, as opposed
	// to none.
	Refused bool
	// Access is what the receiver may do.
	Access ReceiverAccess
}

// Authenticated is the result for a receiver and what it may do. With AccessNone the receiver
// is known, but its credentials are not for the transmitter: a token without a scope of SSF,
// which is answered with 403.
func Authenticated(receiver string, access ReceiverAccess) AuthenticationResult {
	return AuthenticationResult{Receiver: receiver, Access: access}
}

// NoCredentials is the result for a request that carried no credentials.
func NoCredentials() AuthenticationResult { return AuthenticationResult{} }

// RejectedCredentials is the result for a request that carried credentials that are not
// accepted.
func RejectedCredentials() AuthenticationResult { return AuthenticationResult{Refused: true} }

// IsAuthenticated reports whether the request is one of a receiver.
func (r AuthenticationResult) IsAuthenticated() bool { return r.Receiver != "" }

// Allows reports whether the receiver may do what is required.
func (r AuthenticationResult) Allows(required ReceiverAccess) bool {
	return r.IsAuthenticated() && r.Access.Allows(required)
}

// ReceiverAuthenticator tells which receiver calls the stream management API or the poll
// endpoint of a transmitter, and what it may do there, by the credentials of the request (SSF
// 1.0, section 7.1.1 leaves the scheme to the transmitter; RFC 6750 for bearer tokens).
// SsfReceiverAuthenticator in Java. An error is a failure of the authenticator, a store that
// is away for instance, and answered with 500.
type ReceiverAuthenticator interface {
	Authenticate(ctx context.Context, request AuthenticationRequest) (AuthenticationResult, error)
}

// ReceiverAuthenticatorFunc is a function as a ReceiverAuthenticator.
type ReceiverAuthenticatorFunc func(ctx context.Context, request AuthenticationRequest) (AuthenticationResult, error)

// Authenticate implements ReceiverAuthenticator.
func (f ReceiverAuthenticatorFunc) Authenticate(ctx context.Context, request AuthenticationRequest) (AuthenticationResult, error) {
	return f(ctx, request)
}

func hasCredentials(request AuthenticationRequest) bool {
	return strings.TrimSpace(request.Authorization()) != ""
}

// AnyOf is an authenticator that asks the given ones in their order and takes the first that
// knows the receiver: one for each receiver with a token of its own, for example. Without
// any, no request is authenticated.
func AnyOf(authenticators ...ReceiverAuthenticator) ReceiverAuthenticator {
	candidates := append([]ReceiverAuthenticator(nil), authenticators...)
	return ReceiverAuthenticatorFunc(func(ctx context.Context, request AuthenticationRequest) (AuthenticationResult, error) {
		refusal := NoCredentials()
		for _, candidate := range candidates {
			result, err := candidate.Authenticate(ctx, request)
			if err != nil {
				return AuthenticationResult{}, err
			}
			if result.IsAuthenticated() {
				return result, nil
			}
			if result.Refused {
				refusal = result
			}
		}
		// credentials that were sent and that nobody accepted are refused, RFC 6750, section
		// 3.1
		if !refusal.Refused && hasCredentials(request) {
			return RejectedCredentials(), nil
		}
		return refusal, nil
	})
}

// ForIssuer is an authenticator for the receivers of one transmitter: the given one is asked
// when that transmitter is called, and at every other transmitter its receivers are unknown.
// Without it an authenticator that does not look at the issuer makes the credentials of one
// tenant credentials for all.
func ForIssuer(issuer string, authenticator ReceiverAuthenticator) ReceiverAuthenticator {
	return ReceiverAuthenticatorFunc(func(ctx context.Context, request AuthenticationRequest) (AuthenticationResult, error) {
		if request.Issuer == issuer {
			return authenticator.Authenticate(ctx, request)
		}
		if hasCredentials(request) {
			return RejectedCredentials(), nil
		}
		return NoCredentials(), nil
	})
}

// FixedTokenAuthenticator knows one receiver by one bearer token (RFC 6750, section 2.1), at
// whichever transmitter it is asked for: in an application with several transmitters bind it
// to the one it is for with ForIssuer. FixedTokenSsfReceiverAuthenticator in Java.
type FixedTokenAuthenticator struct {
	receiver string
	token    []byte
	access   ReceiverAccess
}

// NewFixedTokenAuthenticator knows the receiver by the access token, with what it may do:
// AccessManage for everything.
func NewFixedTokenAuthenticator(receiver, accessToken string, access ReceiverAccess) (*FixedTokenAuthenticator, error) {
	if strings.TrimSpace(receiver) == "" || strings.TrimSpace(accessToken) == "" {
		return nil, errors.New("receiver and accessToken must not be empty")
	}
	return &FixedTokenAuthenticator{receiver: receiver, token: []byte(accessToken), access: access}, nil
}

// Authenticate implements ReceiverAuthenticator.
func (a *FixedTokenAuthenticator) Authenticate(_ context.Context, request AuthenticationRequest) (AuthenticationResult, error) {
	header := request.Authorization()
	if strings.TrimSpace(header) == "" {
		return NoCredentials(), nil
	}
	const bearer = "Bearer "
	if len(header) < len(bearer) || !strings.EqualFold(header[:len(bearer)], bearer) {
		return RejectedCredentials(), nil
	}
	presented := []byte(strings.TrimSpace(header[len(bearer):]))
	// compared in constant time
	if subtle.ConstantTimeCompare(presented, a.token) == 1 {
		return Authenticated(a.receiver, a.access), nil
	}
	return RejectedCredentials(), nil
}
