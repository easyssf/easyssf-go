package ssf

// The names the two delivery methods are spoken with: the media type of a SET, the members of a
// poll request and response (RFC 8936), the members of an error and the error codes (RFC 8935,
// shared by RFC 8936). A receiver and a transmitter write them from here, so that both sides
// spell them the same.
const (
	// SETMediaType is the media type of a SET that is pushed (RFC 8935, section 2.1).
	SETMediaType = "application/secevent+jwt"
	// SETJWTType is the typ header of a SET (RFC 8417, section 2.3).
	SETJWTType = "secevent+jwt"

	// PollMaxEvents: member of a poll request (RFC 8936, section 2.2), how many SETs the
	// receiver takes at most; 0 to only acknowledge.
	PollMaxEvents = "maxEvents"
	// PollReturnImmediately: member of a poll request, whether the transmitter answers at once,
	// also without SETs, rather than waiting for some (long polling).
	PollReturnImmediately = "returnImmediately"
	// PollAck: member of a poll request, the jtis of the SETs the receiver acknowledges.
	PollAck = "ack"
	// PollSetErrs: member of a poll request, the SETs the receiver could not accept, an error
	// each by jti (RFC 8936, section 2.6).
	PollSetErrs = "setErrs"
	// PollSets: member of a poll response (RFC 8936, section 2.3), the SETs, each by its jti.
	PollSets = "sets"
	// PollMoreAvailable: member of a poll response, whether the transmitter has more SETs than
	// the response holds.
	PollMoreAvailable = "moreAvailable"

	// ErrorErr: member of an error, the response to a push that is refused (RFC 8935, section
	// 2.3) and an entry of setErrs: the error code, one of RFC 8935, section 2.4.
	ErrorErr = "err"
	// ErrorDescription: member of an error, what went wrong, for a person to read.
	ErrorDescription = "description"

	// ErrorCodeInvalidRequest: the request or the SET cannot be parsed or is otherwise invalid
	// (RFC 8935, section 2.4).
	ErrorCodeInvalidRequest = "invalid_request"
	// ErrorCodeInvalidKey: the key of the SET is not known, or the SET cannot be verified or
	// decrypted with it.
	ErrorCodeInvalidKey = "invalid_key"
	// ErrorCodeInvalidIssuer: the issuer of the SET is not one the receiver takes SETs from.
	ErrorCodeInvalidIssuer = "invalid_issuer"
	// ErrorCodeInvalidAudience: the SET is for another audience.
	ErrorCodeInvalidAudience = "invalid_audience"
	// ErrorCodeAuthenticationFailed: the receiver could not authenticate the transmitter.
	ErrorCodeAuthenticationFailed = "authentication_failed"
	// ErrorCodeAccessDenied: the transmitter is not allowed to deliver to the receiver.
	ErrorCodeAccessDenied = "access_denied"
)

// Profile is the version of the protocol a receiver and a transmitter speak with each other:
// what the transmitter metadata, a stream configuration and a SET look like.
type Profile int

const (
	// ProfileSSF1_0 is the OpenID Shared Signals Framework 1.0
	// (openid-sharedsignals-framework-1_0). The default.
	ProfileSSF1_0 Profile = iota
	// ProfileSSECAEP is the legacy profile of the drafts that were published as the Shared
	// Signals and Events Framework (SSE, openid-sse-framework-1_0), with CAEP events. Receivers
	// that were built against it and never moved on need it: Apple Business Manager and Apple
	// School Manager do.
	//
	// What differs from SSF 1.0: the transmitter metadata is at /.well-known/sse-configuration
	// and has neither spec_version, status_endpoint, authorization_schemes nor
	// default_subjects; the delivery methods are named by DeliveryMethod.LegacyURI; and a SET
	// has no sub_id and no txn, but a subject in each of its events.
	ProfileSSECAEP
)

// String is the name used in configuration: "SSF_1_0" or "SSE_CAEP".
func (p Profile) String() string {
	if p == ProfileSSECAEP {
		return "SSE_CAEP"
	}
	return "SSF_1_0"
}

// Version is a version of the Shared Signals Framework specification, as a transmitter names
// the one it implements in the spec_version of its metadata (SSF 1.0, section 7.1): the
// numerical portion of the name of the specification, 1_0 for the final one and 1_0-ID1 for an
// implementer's draft.
//
// The constants are the versions easyssf knows. A transmitter may name another one, so what is
// read from metadata stays a string (TransmitterMetadata.SpecVersion), and VersionFrom tells
// whether it is one of these. The version says what a transmitter claims; how a receiver and a
// transmitter talk to each other is the Profile.
type Version string

const (
	// Version1_0ID1 is the first implementer's draft, published as the Shared Signals and
	// Events Framework (SSE, openid-sse-framework-1_0-ID1). A transmitter that names no version
	// is taken to implement this one (SSF 1.0, section 7.1).
	Version1_0ID1 Version = "1_0-ID1"
	// Version1_0ID2 is the second implementer's draft (openid-sharedsignals-framework-1_0-ID2).
	Version1_0ID2 Version = "1_0-ID2"
	// Version1_0ID3 is the third implementer's draft (openid-sharedsignals-framework-1_0-ID3).
	Version1_0ID3 Version = "1_0-ID3"
	// Version1_0 is the final OpenID Shared Signals Framework 1.0.
	Version1_0 Version = "1_0"
)

// Versions are the versions easyssf knows, in the order they were published.
var Versions = []Version{Version1_0ID1, Version1_0ID2, Version1_0ID3, Version1_0}

// VersionFrom is the version a spec_version names: Version1_0ID1 for "", a transmitter that
// names none, which is what it is taken to implement then (SSF 1.0, section 7.1); "" for a
// version easyssf does not know.
func VersionFrom(specVersion string) Version {
	if specVersion == "" {
		return Version1_0ID1
	}
	for _, version := range Versions {
		if string(version) == specVersion {
			return version
		}
	}
	return ""
}

// IsDraft reports whether this is an implementer's draft and no final specification.
func (v Version) IsDraft() bool {
	return v == Version1_0ID1 || v == Version1_0ID2 || v == Version1_0ID3
}

// String is the version as it stands in spec_version, 1_0 for instance.
func (v Version) String() string { return string(v) }
