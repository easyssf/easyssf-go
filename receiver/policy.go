package receiver

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/ssf/eventtypes"
)

// SETPolicy is what a receiver demands of a SET beyond what makes it a valid SET of its
// transmitter: that its events are not older than their kind may be, that an event type comes
// with the members a profile requires, anything the application decides by the event type, the
// event family or the transmitter (SsfSetPolicy in Java). A JWTVerifier asks its policies once
// the signature and the claims of a SET are verified, and a SET that a policy refuses is
// answered like one that is not valid: it is not handled, not recorded as processed, and a
// transmitter that pushes it is told the error (RFC 8935, section 2.4).
//
// Check returns nil for a SET that passes and a *RejectedError, made with Rejected, for one
// that is refused, with one of the error codes of RFC 8935, section 2.4: InvalidRequest where no
// other fits, AccessDenied for an event type or a subject that is not taken from a transmitter,
// AuthenticationFailed where more is asked of the sender than the push endpoint does. Any other
// error is a failure of the policy itself and the SET is delivered again.
//
// SETMaxAgePolicy is the policy of the library for the age of a SET.
type SETPolicy interface {
	Check(ctx context.Context, token *ssf.EventToken) error
}

// SETPolicyFunc is a function as a SETPolicy.
type SETPolicyFunc func(ctx context.Context, token *ssf.EventToken) error

// Check implements SETPolicy.
func (f SETPolicyFunc) Check(ctx context.Context, token *ssf.EventToken) error {
	return f(ctx, token)
}

// ApplySETPolicies is the verifier with policies that are asked about every SET it has verified,
// in their order, after the ones the verifier has already: a SET one of them refuses is not
// returned (SsfSetPolicies.apply and SsfSetVerifier.withPolicies in Java). A *JWTVerifier is
// returned as a *JWTVerifier that has the policies in its options; any other verifier gets them
// around it, and what it says of an issuer (KnowsIssuer) is passed on. The verifier that is
// given is not changed and loses nothing it demands. Without policies it is returned as it is.
//
// receiver.New does this for the verifier each transmitter ends up with, after the customizers
// (WithTransmitterCustomizer): with the age limits of the configuration first, then the policies
// of WithSETPolicy.
func ApplySETPolicies(verifier Verifier, policies ...SETPolicy) Verifier {
	var given []SETPolicy
	for _, policy := range policies {
		if policy != nil {
			given = append(given, policy)
		}
	}
	if len(given) == 0 {
		return verifier
	}
	if jwt, ok := verifier.(*JWTVerifier); ok && jwt != nil {
		copied := *jwt
		copied.options.Policies = append(append([]SETPolicy(nil), jwt.options.Policies...), given...)
		return &copied
	}
	return &policyVerifier{verifier: verifier, policies: given}
}

// policyVerifier asks policies about what another verifier has verified.
type policyVerifier struct {
	verifier Verifier
	policies []SETPolicy
}

func (v *policyVerifier) Verify(ctx context.Context, encodedSET string) (*ssf.EventToken, error) {
	token, err := v.verifier.Verify(ctx, encodedSET)
	if err != nil {
		return nil, err
	}
	for _, policy := range v.policies {
		if err := policy.Check(ctx, token); err != nil {
			return nil, err
		}
	}
	return token, nil
}

func (v *policyVerifier) KnowsIssuer(issuer string) bool {
	knows, ok := v.verifier.(KnowsIssuer)
	return ok && knows.KnowsIssuer(issuer)
}

// SETMaxAgePolicy refuses a SET that was issued longer ago (iat) than its events may be old: by
// the event type, by the namespace its URI starts with, by the family of the event type, or for
// every event (SsfSetMaxAgePolicy in Java). What is said of an event type comes before what is
// said of a namespace, the longest first, that before its family, and that before what holds
// for all; an event nothing is said of may have any age. A namespace is how the event types of
// a profile this library has no family for are named together, those of an application as well.
// A SET with several events is held to the shortest of their ages. A SET that is too old is
// refused with invalid_request.
//
// RFC 8417 does not limit the age of a SET, and a transmitter delivers one again that could not
// be delivered, for hours or days, with the iat it had: a limit has to be longer than the
// transmitter keeps trying, or SETs are lost that way. It is for events that are worth nothing,
// or do harm, when they come late, and for profiles that demand fresh ones. The age is taken as
// it is, without a clock skew: the limit is to be chosen with room for one.
type SETMaxAgePolicy struct {
	maxAge      time.Duration
	byFamily    map[eventtypes.Family]time.Duration
	byEventType map[string]time.Duration
	// by the start of an event type URI, the longest first
	byNamespace []namespaceMaxAge
	clock       Clock
}

type namespaceMaxAge struct {
	namespace string
	maxAge    time.Duration
}

// NewSETMaxAgePolicy is a policy that holds every SET to one age: maxAge is how long ago a SET
// may have been issued. It fails if maxAge is not positive.
func NewSETMaxAgePolicy(maxAge time.Duration) (*SETMaxAgePolicy, error) {
	if maxAge <= 0 {
		return nil, errors.New("maxAge must be positive")
	}
	return NewSETMaxAgePolicyBuilder().MaxAge(maxAge).Build()
}

// MaxAgeOf is how old a SET with an event of that type (alias or URI) may be; ok is false for
// any age.
func (p *SETMaxAgePolicy) MaxAgeOf(eventType string) (maxAge time.Duration, ok bool) {
	resolved := eventtypes.Resolve(eventType)
	if ofType, ok := p.byEventType[resolved]; ok {
		return ofType, true
	}
	for _, namespace := range p.byNamespace {
		if strings.HasPrefix(resolved, namespace.namespace) {
			return namespace.maxAge, true
		}
	}
	// of the families that have a limit, the one with the longest namespace: an application
	// may have registered one inside another
	found, length := false, 0
	for family, ofFamily := range p.byFamily {
		if namespace := family.Namespace(); strings.HasPrefix(resolved, namespace) && len(namespace) > length {
			maxAge, found, length = ofFamily, true, len(namespace)
		}
	}
	if found {
		return maxAge, true
	}
	return p.maxAge, p.maxAge > 0
}

// IsEmpty reports whether nothing is said of any event, so that no SET is refused.
func (p *SETMaxAgePolicy) IsEmpty() bool {
	return p.maxAge <= 0 && len(p.byFamily) == 0 && len(p.byEventType) == 0 && len(p.byNamespace) == 0
}

// Check implements SETPolicy.
func (p *SETMaxAgePolicy) Check(_ context.Context, token *ssf.EventToken) error {
	// Go maps have no order: by name, so that of two events with the same age the same one is
	// named every time
	eventTypes := make([]string, 0, len(token.Events()))
	for eventType := range token.Events() {
		eventTypes = append(eventTypes, eventType)
	}
	sort.Strings(eventTypes)
	var shortest time.Duration
	strictest := ""
	for _, eventType := range eventTypes {
		if maxAge, ok := p.MaxAgeOf(eventType); ok && (strictest == "" || maxAge < shortest) {
			shortest, strictest = maxAge, eventType
		}
	}
	if strictest != "" && token.IssuedAt().Before(p.clock().Add(-shortest)) {
		return Rejected(InvalidRequest, "The SET was issued more than %s ago, which is how old one with the event %s may be",
			shortest, eventtypes.AliasOf(strictest))
	}
	return nil
}

// String is the policy for a log.
func (p *SETMaxAgePolicy) String() string {
	return fmt.Sprintf("SETMaxAgePolicy[maxAge=%s, byFamily=%v, byEventType=%v, byNamespace=%v]", p.maxAge, p.byFamily, p.byEventType, p.byNamespace)
}

// SETMaxAgePolicyBuilder builds a SETMaxAgePolicy.
//
//	policy, err := receiver.NewSETMaxAgePolicyBuilder().
//		MaxAge(6 * time.Hour).
//		FamilyMaxAge(eventtypes.CAEP, time.Hour).
//		EventMaxAge("CaepSessionRevoked", 5 * time.Minute).
//		Build()
type SETMaxAgePolicyBuilder struct {
	maxAge      time.Duration
	byFamily    map[eventtypes.Family]time.Duration
	byEventType map[string]time.Duration
	byNamespace map[string]time.Duration
	clock       Clock
	err         error
}

// NewSETMaxAgePolicyBuilder starts a policy that says nothing of any event yet.
func NewSETMaxAgePolicyBuilder() *SETMaxAgePolicyBuilder {
	return &SETMaxAgePolicyBuilder{byFamily: map[eventtypes.Family]time.Duration{}, byEventType: map[string]time.Duration{},
		byNamespace: map[string]time.Duration{}, clock: SystemClock}
}

func (b *SETMaxAgePolicyBuilder) fail(format string, args ...any) *SETMaxAgePolicyBuilder {
	if b.err == nil {
		b.err = fmt.Errorf(format, args...)
	}
	return b
}

// MaxAge says how old a SET may be whose events nothing else is said of, 0 for any age.
func (b *SETMaxAgePolicyBuilder) MaxAge(maxAge time.Duration) *SETMaxAgePolicyBuilder {
	if maxAge < 0 {
		return b.fail("maxAge must be positive")
	}
	b.maxAge = maxAge
	return b
}

// FamilyMaxAge says how old a SET with an event of that family may be: CAEP, RISC, SCIM, the
// events about a stream itself, or one that was registered (eventtypes.RegisterFamily).
func (b *SETMaxAgePolicyBuilder) FamilyMaxAge(family eventtypes.Family, maxAge time.Duration) *SETMaxAgePolicyBuilder {
	if family.Namespace() == "" {
		return b.fail("family must be one of the event families")
	}
	if maxAge <= 0 {
		return b.fail("maxAge must be positive")
	}
	b.byFamily[family] = maxAge
	return b
}

// EventMaxAge says how old a SET with an event of that type (alias or URI) may be. A name that
// is neither an event type URI nor an alias is refused: an alias nobody registered would be a
// limit for nothing.
func (b *SETMaxAgePolicyBuilder) EventMaxAge(eventType string, maxAge time.Duration) *SETMaxAgePolicyBuilder {
	if strings.TrimSpace(eventType) == "" {
		return b.fail("eventType must not be empty")
	}
	if maxAge <= 0 {
		return b.fail("maxAge must be positive")
	}
	resolved := eventtypes.Resolve(eventType)
	if uri, ok := eventtypes.ResolveName(resolved); !ok || uri != resolved {
		return b.fail("eventType must be an event type URI or an alias of one: %s", eventType)
	}
	b.byEventType[resolved] = maxAge
	return b
}

// uriStart is the scheme an absolute URI starts with (RFC 3986, section 3.1).
var uriStart = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*:`)

// NamespaceMaxAge says how old a SET with an event may be whose type starts with the namespace:
// the event types of a profile or of an application,
// https://schemas.openid.net/secevent/wise/event-type/ for instance. A namespace that does not
// start with the scheme of a URI, foo/ for instance, is an error of Build, as it is the start
// of no event type.
func (b *SETMaxAgePolicyBuilder) NamespaceMaxAge(namespace string, maxAge time.Duration) *SETMaxAgePolicyBuilder {
	if strings.TrimSpace(namespace) == "" {
		return b.fail("namespace must not be empty")
	}
	if maxAge <= 0 {
		return b.fail("maxAge must be positive")
	}
	// an event type is an absolute URI (RFC 8417, section 2.2), which starts with a scheme
	// (RFC 3986, section 3.1): what starts otherwise is the start of no event type, and would
	// be a limit for nothing
	if !uriStart.MatchString(namespace) {
		return b.fail("namespace must be what absolute URIs start with, a scheme at least: '%s'", namespace)
	}
	b.byNamespace[namespace] = maxAge
	return b
}

// MaxAgeOf says how old a SET may be by a name as a configuration has it: the name of a family
// (caep, risc, scim, ssf or a registered one, in upper or lower case), what the URIs of some event types
// start with if it ends with / or :, and an event type (alias or URI) otherwise. An alias is
// found whatever its case is, if only one alias is written that way, as a configuration does
// not always keep the case of a name; a name that is none of these is refused, so that a limit
// is never one for nothing.
func (b *SETMaxAgePolicyBuilder) MaxAgeOf(name string, maxAge time.Duration) *SETMaxAgePolicyBuilder {
	if strings.TrimSpace(name) == "" {
		return b.fail("name must not be empty")
	}
	if family := eventtypes.FamilyNamed(name); family != 0 {
		return b.FamilyMaxAge(family, maxAge)
	}
	if strings.HasSuffix(name, "/") || strings.HasSuffix(name, ":") {
		return b.NamespaceMaxAge(name, maxAge)
	}
	uri, ok := eventtypes.ResolveName(name)
	if !ok {
		return b.fail("'%s' is no event type: not the URI of one, no alias, no family %v "+
			"and not what URIs start with, which ends in / or :", name, eventtypes.FamilyNames())
	}
	return b.EventMaxAge(uri, maxAge)
}

// Clock tells the time, for a test that lets it pass.
func (b *SETMaxAgePolicyBuilder) Clock(clock Clock) *SETMaxAgePolicyBuilder {
	if clock == nil {
		return b.fail("clock must not be nil")
	}
	b.clock = clock
	return b
}

// Build is the policy, or the first thing a method of the builder refused.
func (b *SETMaxAgePolicyBuilder) Build() (*SETMaxAgePolicy, error) {
	if b.err != nil {
		return nil, b.err
	}
	policy := &SETMaxAgePolicy{maxAge: b.maxAge, byFamily: make(map[eventtypes.Family]time.Duration, len(b.byFamily)),
		byEventType: make(map[string]time.Duration, len(b.byEventType)), clock: b.clock}
	for family, maxAge := range b.byFamily {
		policy.byFamily[family] = maxAge
	}
	for eventType, maxAge := range b.byEventType {
		policy.byEventType[eventType] = maxAge
	}
	for namespace, maxAge := range b.byNamespace {
		policy.byNamespace = append(policy.byNamespace, namespaceMaxAge{namespace: namespace, maxAge: maxAge})
	}
	sort.Slice(policy.byNamespace, func(i, j int) bool {
		first, second := policy.byNamespace[i].namespace, policy.byNamespace[j].namespace
		if len(first) != len(second) {
			return len(first) > len(second)
		}
		return first < second
	})
	return policy, nil
}

// MustBuild is Build for arguments that are known to be right; it panics otherwise.
func (b *SETMaxAgePolicyBuilder) MustBuild() *SETMaxAgePolicy {
	policy, err := b.Build()
	if err != nil {
		panic(err)
	}
	return policy
}
