package transmitter

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/ssf/eventtypes"
)

const (
	// DefaultSubjectsAll: a stream gets the events of all subjects (default_subjects, SSF 1.0,
	// section 7.1).
	DefaultSubjectsAll = "ALL"
	// DefaultSubjectsNone: a stream gets the events of the subjects that were registered with it.
	DefaultSubjectsNone = "NONE"
	// DefaultMaxSETSize is the largest SET a transmitter makes unless its settings say otherwise,
	// in bytes: 64 KB less one, which is what the TEXT column of the outbox of the Java library
	// holds on MySQL and MariaDB, and well below what a receiver takes in a push.
	DefaultMaxSETSize = 65_535
)

// InactivityAction is what a transmitter does with a stream whose receiver went quiet. The
// specification leaves the choice to the transmitter (SSF 1.0, section 8.1.1).
type InactivityAction int

const (
	// InactivityPause: the stream is paused: its events are kept, and delivered when the
	// receiver enables it again. The receiver is told with a stream updated event.
	InactivityPause InactivityAction = iota
	// InactivityDisable: the stream is disabled: what waits is dropped and nothing is kept for
	// it. The receiver is told with a stream updated event.
	InactivityDisable
	// InactivityDelete: the stream is deleted. The receiver is not told; there is no event for
	// it.
	InactivityDelete
)

// Settings are what makes one transmitter differ from another: its issuer, the events it
// supports, the delivery methods it offers, which subjects a stream gets by default, and the
// audience of its SETs (SsfTransmitterSettings in Java). An application with tenants has one of
// these per tenant, with whatever keeps streams and delivers SETs shared between them.
//
// Both what a transmitter publishes about itself (the metadata, SSF 1.0, section 7.1) and how
// it behaves follow from these settings. Not to be confused with that metadata, which SSF calls
// the transmitter configuration, nor with the configuration of a stream.
//
// Start from NewSettings, which has the defaults; New checks them with Validate and reads them
// once, a transmitter does not change when its settings are changed afterwards.
type Settings struct {
	// Issuer is the issuer of the transmitter, an https URL without query and fragment (SSF
	// 1.0, section 7.1), http on a loopback address only; its endpoints are below it. Without a
	// slash at its end.
	Issuer string
	// EventsSupported are the event types the transmitter can send (alias or URI, or the name
	// of an event family for all its event types, see eventtypes.ResolveAll), the
	// events_supported of its streams. By default eventtypes.Deliverable: every CAEP, RISC and
	// SCIM event type easyssf has a constant for. An event type of the application, one with an
	// alias of eventtypes.RegisterAlias included, is offered when it is named here.
	EventsSupported []string
	// DeliveryMethods are the delivery methods receivers may ask for, both by default. Without
	// ssf.Poll a stream has to name its delivery.
	DeliveryMethods []ssf.DeliveryMethod
	// Profiles are the versions of the protocol the transmitter speaks, SSF 1.0 by default and
	// if empty. With ssf.ProfileSSECAEP it publishes the metadata of the drafts before SSF 1.0
	// as well (SSEWellKnownPath), and the receivers that are registered with that profile get
	// streams and SETs in the shape of the drafts; every other receiver notices nothing of it.
	Profiles []ssf.Profile
	// DefaultSubjects says which subjects a stream gets events for when none were registered
	// with it: DefaultSubjectsAll (the default) or DefaultSubjectsNone.
	DefaultSubjects string
	// AuthorizationSchemes are the spec_urns of the authorization_schemes in the metadata (SSF
	// 1.0, section 7.1.1), urn:ietf:rfc:6750 by default. The CAEP Interoperability Profile 1.0
	// (section 2.3.7) asks for urn:ietf:rfc:6749.
	AuthorizationSchemes []string
	// Audience gives the audiences of the SETs for a receiver, by its name: the aud of its
	// stream. By default the name of the receiver.
	Audience func(receiver string) []string
	// MaxPollEvents is how many SETs a poll response holds at most, 100 by default.
	MaxPollEvents int
	// MaxSETSize is how large a SET may be once it is signed (JWS compact serialization), in
	// bytes; DefaultMaxSETSize by default. An event that makes a larger one is refused when it
	// is published.
	MaxSETSize int
	// MinVerificationInterval is how long a receiver has to wait between two verification
	// requests for a stream (min_verification_interval, SSF 1.0, section 8.1.1), a minute by
	// default. A request that comes sooner is answered with 429. 0 for no limit.
	MinVerificationInterval time.Duration
	// VerifyStreamAfterCreation sends a stream a verification event when it was created,
	// without its receiver asking for one and so without a state (SSF 1.0, section 8.1.4: a
	// transmitter may send a verification event at any time). Not by default. Some receivers
	// wait for that event before they take a stream as working and never ask for one
	// themselves, Apple Business Manager among them. The event does not count for the
	// MinVerificationInterval.
	VerifyStreamAfterCreation bool
	// VerifyStreamAfterCreationDelay is how long the verification event of a stream that was
	// just created waits before it is pushed, a second and a half by default: the receiver
	// learns the identifier of its stream from the answer to its request, and a verification
	// event that arrives before that answer is one for a stream it does not know. A polled
	// stream has the event from the start; its receiver polls when it has the answer.
	VerifyStreamAfterCreationDelay time.Duration
	// StreamPerDeliveryMethod lets a receiver have a stream that is pushed to and a stream it
	// polls, with different event types, rather than one stream (SSF 1.0, section 8.1.1.1: a
	// transmitter may support several).
	StreamPerDeliveryMethod bool
	// InactivityTimeout is after how long without activity of its receiver a stream is paused,
	// disabled or deleted (inactivity_timeout, SSF 1.0, section 8.1.1), 0 for never. Activity is
	// a poll of the stream and any call of the stream management API that names it.
	InactivityTimeout time.Duration
	// InactivityAction is what becomes of a stream whose receiver was not seen for the
	// InactivityTimeout; it is paused by default.
	InactivityAction InactivityAction
	// SubjectManagementEnabled says whether receivers add subjects to their streams and remove
	// them: the Add Subject and the Remove Subject Endpoint, which SSF 1.0, section 7.1 has as
	// optional. On with NewSettings. A transmitter that delivers the events of all subjects and
	// has no use for the two leaves them out: its metadata does not name them and they are not
	// there (404). Subjects that were registered before stay in effect, and the application
	// still manages them itself (StreamService.AddSubject): with DefaultSubjectsNone it is the
	// only one that says whose events a stream gets, and a stream gets none until it does.
	SubjectManagementEnabled bool
	// InsecurePushEndpointPatterns say to which URLs the transmitter pushes without TLS. By
	// default to none: a SET is pushed over https and nothing else (RFC 8935, section 5.1), also
	// by a transmitter on the machine of a developer. The patterns are for development, where
	// the receiver is another process without a certificate: http://localhost:9001/ssf/* for
	// one, http://* for any, see MatchesPushEndpointPattern.
	InsecurePushEndpointPatterns []string
}

// NewSettings are the settings of a transmitter with the given issuer and the defaults for
// everything else. The issuer is checked by Validate.
func NewSettings(issuer string) Settings {
	return Settings{
		Issuer:                         strings.TrimSuffix(strings.TrimSpace(issuer), "/"),
		EventsSupported:                eventtypes.Deliverable(),
		DeliveryMethods:                []ssf.DeliveryMethod{ssf.Push, ssf.Poll},
		Profiles:                       []ssf.Profile{ssf.ProfileSSF1_0},
		DefaultSubjects:                DefaultSubjectsAll,
		AuthorizationSchemes:           []string{"urn:ietf:rfc:6750"},
		Audience:                       func(receiver string) []string { return []string{receiver} },
		MaxPollEvents:                  100,
		MaxSETSize:                     DefaultMaxSETSize,
		MinVerificationInterval:        time.Minute,
		VerifyStreamAfterCreationDelay: 1500 * time.Millisecond,
		InactivityAction:               InactivityPause,
		SubjectManagementEnabled:       true,
	}
}

// Validate reports everything that is wrong with the settings at once.
func (s Settings) Validate() error {
	var failures []error
	fail := func(format string, args ...any) { failures = append(failures, fmt.Errorf(format, args...)) }
	issuer, err := url.Parse(s.Issuer)
	switch {
	case strings.TrimSpace(s.Issuer) == "":
		fail("issuer must not be empty")
	case err != nil || issuer.Host == "" || (issuer.Scheme != "https" && (issuer.Scheme != "http" || !ssf.IsLoopback(issuer))):
		fail("issuer must be an https URL, or an http URL of a loopback address")
	case issuer.RawQuery != "" || issuer.ForceQuery || issuer.Fragment != "" || strings.Contains(s.Issuer, "#"):
		fail("issuer must not have a query or fragment")
	case ssf.HasUserInfo(issuer):
		// it is the iss of every SET and the address of the metadata: nothing to log in with
		fail("issuer must not have user information")
	case strings.HasSuffix(s.Issuer, "/"):
		fail("issuer must not end with a slash")
	}
	if len(s.EventsSupported) == 0 {
		fail("EventsSupported must not be empty")
	} else if _, err := eventtypes.ResolveAll(s.EventsSupported); err != nil {
		fail("EventsSupported: %v", err)
	}
	if len(s.DeliveryMethods) == 0 {
		fail("DeliveryMethods must not be empty")
	}
	for _, method := range s.DeliveryMethods {
		if method != ssf.Push && method != ssf.Poll {
			fail("DeliveryMethods must be push or poll")
		}
	}
	for _, profile := range s.Profiles {
		if profile != ssf.ProfileSSF1_0 && profile != ssf.ProfileSSECAEP {
			fail("Profiles must be SSF 1.0 or the profile of the drafts before it")
		}
	}
	if s.DefaultSubjects != DefaultSubjectsAll && s.DefaultSubjects != DefaultSubjectsNone {
		fail("DefaultSubjects must be ALL or NONE")
	}
	if len(s.AuthorizationSchemes) == 0 {
		fail("AuthorizationSchemes must not be empty")
	}
	if s.Audience == nil {
		fail("Audience must not be nil")
	}
	if s.MaxPollEvents <= 0 {
		fail("MaxPollEvents must be positive")
	}
	if s.MaxSETSize <= 0 {
		fail("MaxSETSize must be positive")
	}
	if s.MinVerificationInterval < 0 {
		fail("MinVerificationInterval must not be negative")
	}
	if s.VerifyStreamAfterCreationDelay < 0 {
		fail("VerifyStreamAfterCreationDelay must not be negative")
	}
	if s.InactivityTimeout < 0 || (s.InactivityTimeout > 0 && s.InactivityTimeout < time.Second) {
		fail("InactivityTimeout must be a second at least")
	}
	if s.InactivityAction < InactivityPause || s.InactivityAction > InactivityDelete {
		fail("InactivityAction must be pause, disable or delete")
	}
	if err := ValidatePushEndpointPatterns(s.InsecurePushEndpointPatterns); err != nil {
		failures = append(failures, err)
	} else {
		for _, pattern := range s.InsecurePushEndpointPatterns {
			if pushEndpointPatternScheme(pattern) != "http" {
				fail("A pattern for insecure push endpoints is one for http URLs: %s", ssf.TextForMessage(pattern))
			}
		}
	}
	return errors.Join(failures...)
}

// IsLocal reports whether this is a transmitter on the machine of a developer: its issuer is an
// http URL of a loopback address, which SSF 1.0, section 7.2 does not allow and nothing but a
// receiver on the same machine reaches. Where it pushes without TLS is said apart, see
// InsecurePushEndpointPatterns.
func (s Settings) IsLocal() bool {
	return len(s.Issuer) >= 5 && strings.EqualFold(s.Issuer[:5], "http:")
}

// DeliversRegisteredSubjectsOnly reports whether a stream gets the events of the subjects
// registered with it only.
func (s Settings) DeliversRegisteredSubjectsOnly() bool {
	return s.DefaultSubjects == DefaultSubjectsNone
}

// Speaks reports whether the transmitter speaks the version of the protocol: SSF 1.0 where
// Profiles names nothing.
func (s Settings) Speaks(profile ssf.Profile) bool {
	if len(s.Profiles) == 0 {
		return profile == ssf.ProfileSSF1_0
	}
	for _, spoken := range s.Profiles {
		if spoken == profile {
			return true
		}
	}
	return false
}

// Offers reports whether receivers may ask for the delivery method.
func (s Settings) Offers(method ssf.DeliveryMethod) bool {
	for _, offered := range s.DeliveryMethods {
		if offered == method {
			return true
		}
	}
	return false
}

// Supports reports whether the transmitter can send events of the type (alias or URI).
func (s Settings) Supports(eventType string) bool {
	return oneOf(listedEventTypes(s.EventsSupported), eventtypes.Resolve(eventType))
}

// listedEventTypes are the event types a setting lists, as URIs, each once: an alias, a URI,
// or the name of an event family for all its event types (eventtypes.ResolveAll). A family
// without event types, which Validate refuses, is none.
func listedEventTypes(names []string) []string {
	if uris, err := eventtypes.ResolveAll(names); err == nil {
		return uris
	}
	uris := make([]string, 0, len(names))
	for _, name := range names {
		if uri := eventtypes.Resolve(name); eventtypes.FamilyNamed(name) == 0 && !oneOf(uris, uri) {
			uris = append(uris, uri)
		}
	}
	return uris
}

// AllowsPushEndpoint reports whether the transmitter pushes to a URL: to an https URL, and to
// an http URL only if it fits one of the InsecurePushEndpointPatterns.
func (s Settings) AllowsPushEndpoint(endpoint *url.URL) bool {
	if endpoint == nil {
		return false
	}
	if strings.EqualFold(endpoint.Scheme, "https") {
		return true
	}
	return strings.EqualFold(endpoint.Scheme, "http") && MatchesPushEndpointPattern(s.InsecurePushEndpointPatterns, endpoint)
}

// normalized are the settings as a transmitter reads them: the event types as URIs, without
// duplicates, and its own copies of the lists.
func (s Settings) normalized() Settings {
	s.EventsSupported = listedEventTypes(s.EventsSupported)
	s.DeliveryMethods = append([]ssf.DeliveryMethod(nil), s.DeliveryMethods...)
	if len(s.Profiles) == 0 {
		s.Profiles = []ssf.Profile{ssf.ProfileSSF1_0}
	} else {
		s.Profiles = append([]ssf.Profile(nil), s.Profiles...)
	}
	s.AuthorizationSchemes = append([]string(nil), s.AuthorizationSchemes...)
	s.InsecurePushEndpointPatterns = append([]string(nil), s.InsecurePushEndpointPatterns...)
	return s
}

// namesAnotherPlace reports whether a path has a segment that a server or a client may read as
// another place than the path looks like (RFC 3986, section 5.2.4): . and .., wherever they
// are and also at the end, a dot that is percent-encoded, and a backslash, which some take for
// a slash, as it is or percent-encoded.
func namesAnotherPlace(path string) bool {
	lowerCase := strings.ToLower(path)
	return strings.Contains(path, "/../") || strings.HasSuffix(path, "/..") || strings.Contains(path, "/./") || strings.HasSuffix(path, "/.") ||
		strings.Contains(lowerCase, "%2e") || strings.Contains(path, "\\") || strings.Contains(lowerCase, "%5c")
}

// ValidatePushEndpointPatterns checks patterns for the URLs a transmitter may push to. The
// endpoint_url of a stream is chosen by its receiver (RFC 8935, section 2), and the transmitter
// calls it: a pattern says which URLs it is willing to call (SsfPushEndpointPatterns in Java).
//
// A pattern is one of three: a URL with scheme, host and path, which a push endpoint has to be
// exactly (https://receiver.example/ssf/push); such a URL without a query, followed by *, which
// a push endpoint has to begin with (https://receiver.example/ssf/*; scheme, host and port are
// always the ones of the pattern, there is no wildcard for a part of a host, and it is the path
// that is compared, so the query of the endpoint is whatever the receiver chose); and a scheme
// followed by ://*, for every URL of that scheme (http://*), which says nothing about where
// and is for development.
//
// A pattern that no push endpoint fits is refused: one whose path ends with a dot segment or
// has a backslash, which an endpoint must not have.
func ValidatePushEndpointPatterns(patterns []string) error {
	for _, pattern := range patterns {
		if strings.TrimSpace(pattern) == "" {
			return errors.New("a push endpoint pattern must not be empty")
		}
		if anyOfScheme(pattern) != "" {
			continue
		}
		text := strings.TrimSuffix(pattern, "*")
		parsed, err := url.Parse(text)
		if err != nil {
			return fmt.Errorf("The push endpoint pattern is no URL: %s", ssf.TextForMessage(pattern)) //nolint:staticcheck // the message of the Java library
		}
		if strings.Contains(text, "*") || parsed.Scheme == "" || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" ||
			strings.Contains(text, "#") || !strings.HasPrefix(parsed.EscapedPath(), "/") {
			return fmt.Errorf("A push endpoint pattern is a URL with scheme, host and path, with * at its end at most, or a "+ //nolint:staticcheck // the message of the Java library
				"scheme followed by ://*: %s", ssf.TextForMessage(pattern))
		}
		prefix := strings.HasSuffix(pattern, "*")
		// what a prefix is compared with is the path of an endpoint, which has no query: a
		// prefix with one would fit no endpoint
		if prefix && strings.Contains(text, "?") {
			return fmt.Errorf("A push endpoint pattern that ends with * has no query, as it is the path an endpoint has to "+ //nolint:staticcheck // the message of the Java library
				"begin with: %s", ssf.TextForMessage(pattern))
		}
		// a prefix that ends with a dot still stands for a name such as .well-known
		path := parsed.EscapedPath()
		if prefix {
			path += "x"
		}
		if namesAnotherPlace(path) {
			return fmt.Errorf("The push endpoint pattern has a path that no push endpoint may use: %s", ssf.TextForMessage(pattern)) //nolint:staticcheck // the message of the Java library
		}
	}
	return nil
}

// MatchesPushEndpointPattern reports whether the URL fits one of the patterns, which were
// validated; false for no patterns, and for a URL that names another place than it looks like.
func MatchesPushEndpointPattern(patterns []string, endpoint *url.URL) bool {
	if endpoint == nil {
		return false
	}
	path := endpoint.EscapedPath()
	// nothing that names another place than it looks like
	if endpoint.Scheme == "" || endpoint.Hostname() == "" || endpoint.User != nil || endpoint.Fragment != "" || endpoint.Opaque != "" ||
		namesAnotherPlace(path) {
		return false
	}
	pathAndQuery := path
	if endpoint.RawQuery != "" || endpoint.ForceQuery {
		pathAndQuery += "?" + endpoint.RawQuery
	}
	for _, pattern := range patterns {
		if scheme := anyOfScheme(pattern); scheme != "" {
			if strings.EqualFold(scheme, endpoint.Scheme) {
				return true
			}
			continue
		}
		prefix := strings.HasSuffix(pattern, "*")
		allowed, err := url.Parse(strings.TrimSuffix(pattern, "*"))
		if err != nil || !strings.EqualFold(allowed.Scheme, endpoint.Scheme) || !strings.EqualFold(allowed.Hostname(), endpoint.Hostname()) ||
			effectivePort(allowed) != effectivePort(endpoint) {
			continue
		}
		allowedPath := allowed.EscapedPath()
		if allowed.RawQuery != "" {
			allowedPath += "?" + allowed.RawQuery
		}
		if (prefix && strings.HasPrefix(path, allowedPath)) || (!prefix && pathAndQuery == allowedPath) {
			return true
		}
	}
	return false
}

// pushEndpointPatternScheme is the scheme of a pattern, in lower case.
func pushEndpointPatternScheme(pattern string) string {
	if scheme := anyOfScheme(pattern); scheme != "" {
		return scheme
	}
	parsed, err := url.Parse(strings.TrimSuffix(pattern, "*"))
	if err != nil {
		return ""
	}
	return strings.ToLower(parsed.Scheme)
}

// anyOfScheme is the scheme of a pattern for every URL of a scheme, "" for another pattern.
func anyOfScheme(pattern string) string {
	scheme, ok := strings.CutSuffix(pattern, "://*")
	if !ok || scheme == "" {
		return ""
	}
	for index, r := range scheme {
		letter := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
		if !letter && (index == 0 || !(r >= '0' && r <= '9' || r == '+' || r == '.' || r == '-')) {
			return ""
		}
	}
	return strings.ToLower(scheme)
}

func effectivePort(u *url.URL) string {
	if port := u.Port(); port != "" {
		return port
	}
	if strings.EqualFold(u.Scheme, "http") {
		return "80"
	}
	return "443"
}
