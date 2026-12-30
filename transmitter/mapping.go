package transmitter

import (
	"context"
	"errors"
	"net/url"

	"github.com/easyssf/easyssf-go/ssf"
)

// MappingContext says for whom something is mapped: the stream and its receiver, and the event
// it is about (SsfEventMappingContext in Java). A SubjectMapper and an EventMapper are handed
// one for every SET, and read from it what their answer depends on: the receiver, the OAuth
// 2.0 client it is, the event type.
//
// It also carries the subject mapper itself, as ToReceiver: whatever else in an event names a
// subject is mapped with it, and so comes out as the same identifier the receiver finds in
// sub_id. A context is made for one SET, or for one request of a receiver, and used by one
// goroutine.
type MappingContext struct {
	// Stream is the stream something is mapped for, with its configuration.
	Stream *EventStream
	// EventType is the type of the event that is mapped, as a URI; "" when a receiver names a
	// subject to add to or remove from its stream, which is about no event.
	EventType string
	// Subject is the subject of the event that is mapped, as the application published it;
	// nil outside of an event.
	Subject *ssf.Subject

	registration func(ctx context.Context) (*ReceiverRegistration, error)
	mapper       SubjectMapper
	// looked up when it is asked for first, as most mappers never ask
	looked bool
	found  *ReceiverRegistration
}

// NewMappingContext is a context for a stream. registration finds the registration of the
// receiver of the stream, nothing if nil, and mapper maps the subjects ToReceiver is asked
// for, as they are if nil.
func NewMappingContext(stream *EventStream, eventType string, subject *ssf.Subject,
	registration func(ctx context.Context) (*ReceiverRegistration, error), mapper SubjectMapper) *MappingContext {
	return &MappingContext{Stream: stream, EventType: eventType, Subject: subject, registration: registration, mapper: mapper}
}

// Receiver is the name of the receiver of the stream.
func (c *MappingContext) Receiver() string { return c.Stream.Receiver }

// ReceiverRegistration is what the transmitter knows of the receiver, with the attributes the
// application keeps with it; nil for a receiver that is not registered.
func (c *MappingContext) ReceiverRegistration(ctx context.Context) (*ReceiverRegistration, error) {
	if c.looked || c.registration == nil {
		return c.found, nil
	}
	found, err := c.registration(ctx)
	if err != nil {
		return nil, err
	}
	c.looked, c.found = true, found
	return found, nil
}

// ClientID is the OAuth 2.0 client the receiver is, "" for a receiver that is not registered
// or has no client. An identity provider that gives its clients pairwise subject identifiers
// (OpenID Connect Core 1.0, section 8.1) computes the identifier of a SET for this client, so
// that the receiver finds in its SETs the sub it finds in its ID tokens.
func (c *MappingContext) ClientID(ctx context.Context) (string, error) {
	registration, err := c.ReceiverRegistration(ctx)
	if err != nil || registration == nil {
		return "", err
	}
	return registration.ClientID, nil
}

// ToReceiver maps another subject than the one of the event for the receiver, with the subject
// mapper of the transmitter: a subject inside the payload of an event. It returns the subject
// identifier for the receiver, nil or empty if the receiver is not to hear about that subject.
func (c *MappingContext) ToReceiver(ctx context.Context, other *ssf.Subject) (ssf.Claims, error) {
	if other == nil {
		return nil, errors.New("subject must not be nil")
	}
	if c.mapper == nil {
		return other.Raw(), nil
	}
	return c.mapper.ToReceiver(ctx, c, other)
}

// SubjectMapper says how a receiver knows a subject (SsfSubjectMapper in Java). An application
// publishes an event about a subject as it knows it itself; without a mapper every receiver
// gets that subject as it is. An application whose receivers know its subjects by other
// identifiers plugs one in: pairwise identifiers, where every receiver has an identifier of
// its own for a user so that two receivers cannot tell that they hear about the same one; an
// identifier in another format for a receiver that asks for one; or nothing at all for a
// receiver that has no business with the subject.
//
// It works in both directions, and the two have to fit: ToReceiver gives the subject
// identifier of a SET for a stream, and the FromReceiver of a SubjectFromReceiverMapper takes
// a subject a receiver names when it adds or removes one (SSF 1.0, section 8.1.3) back to the
// one the application publishes, which is what the streams are asked for when an event comes.
//
// It is not asked for the events about a stream itself, the verification and the stream
// updated event, whose subject is the stream.
type SubjectMapper interface {
	// ToReceiver is the subject identifier a receiver gets for a subject of the application:
	// the sub_id of a SET (SSF 1.0, section 4.1.2), and whatever else in an event names a
	// subject and is mapped through MappingContext.ToReceiver. subject is a subject as the
	// application knows it: the one of the event, or one from its payload. It returns the
	// subject identifier for that receiver (RFC 9493, or a complex subject); nil or empty if
	// the receiver is not to hear about this subject. For the subject of an event the stream
	// gets no SET then.
	ToReceiver(ctx context.Context, of *MappingContext, subject *ssf.Subject) (ssf.Claims, error)
}

// SubjectFromReceiverMapper is a SubjectMapper that maps in the other direction as well. A
// mapper that does not implement it takes a subject a receiver names as it is.
type SubjectFromReceiverMapper interface {
	// FromReceiver is the subject as the application publishes it, for a subject a receiver
	// names when it adds one to its stream or removes one from it. The context is about no
	// event. It returns the subject the application publishes events about; nil or empty if
	// the receiver names a subject that is none of its own, which is answered with 404.
	FromReceiver(ctx context.Context, of *MappingContext, subject ssf.Claims) (ssf.Claims, error)
}

// SubjectMapperFunc is a function as a SubjectMapper, for one that maps in one direction.
type SubjectMapperFunc func(ctx context.Context, of *MappingContext, subject *ssf.Subject) (ssf.Claims, error)

// ToReceiver implements SubjectMapper.
func (f SubjectMapperFunc) ToReceiver(ctx context.Context, of *MappingContext, subject *ssf.Subject) (ssf.Claims, error) {
	return f(ctx, of, subject)
}

// EventMapper says what the payload of an event is for a receiver (SsfEventMapper in Java).
// The subject of a SET is mapped by the SubjectMapper; this is for what the payload of an
// event says besides: a member that names a subject too and has to name it as the receiver
// knows it, or a member one receiver gets and another does not.
//
// A subject in the payload is mapped with MappingContext.ToReceiver, which applies the subject
// mapper of the transmitter, so that the receiver finds the same identifier there as in
// sub_id.
//
// payload is the payload as the application published it, never nil and not to be changed:
// return another map for another payload. It returns the payload for that receiver, which may
// be empty; nil if the receiver is not to get the event, and the stream gets no SET then. It
// is not asked for the events about a stream itself, the verification and the stream updated
// event (SSF 1.0, sections 8.1.4.1 and 8.1.5).
type EventMapper func(ctx context.Context, of *MappingContext, payload ssf.Claims) (ssf.Claims, error)

// Then is a mapper that asks this one and then the next, with what this one made of a
// payload; a receiver that one of them keeps an event from does not get it, and the next is
// not asked then.
func (m EventMapper) Then(next EventMapper) EventMapper {
	if next == nil {
		return m
	}
	if m == nil {
		return next
	}
	return func(ctx context.Context, of *MappingContext, payload ssf.Claims) (ssf.Claims, error) {
		mapped, err := m(ctx, of, payload)
		if err != nil || mapped == nil {
			return nil, err
		}
		return next(ctx, of, mapped)
	}
}

// SubjectMatcher says which subjects a receiver may have added to or removed from its stream
// that stand for the subject of an event, besides that subject itself: a group for its
// members, a tenant for its users, a trust domain for its workloads (SsfSubjectMatcher in
// Java). SSF 1.0 matches a subject with itself, and a complex subject with its members
// (section 8.1.3.1), which the transmitter does without being told; what else counts is the
// application's to say.
//
// A matcher does not compare: it names the subjects, and the transmitter asks the
// StreamSubjectStore for the streams that registered one of them, as it does for the subject
// of the event. So a rule costs one more look-up key for every subject it names and nothing
// for every stream, and a store never has to match. With default_subjects NONE a stream that
// added one of the subjects gets the event; with ALL a stream that removed one of them does
// not.
//
// It returns the subject identifiers that stand for the subject, as a receiver would have
// registered them; none if there are none. The subject itself need not be among them.
type SubjectMatcher func(subject *ssf.Subject) []ssf.Claims

// URIOriginMatcher is a matcher for which a uri subject without a path stands for every uri
// subject under it: the origin, a scheme and an authority, as the subject of a trust domain is
// written (wimse://trust.example.com for wimse://trust.example.com/workload/payment), with and
// without a slash at its end. Nothing stands for a subject of another format, a URI without
// an authority, or one that is an origin itself; a path prefix
// (wimse://trust.example.com/workload) stands for nothing, and a uri member of a complex
// subject is not looked at.
func URIOriginMatcher() SubjectMatcher {
	return func(subject *ssf.Subject) []ssf.Claims {
		if subject == nil {
			return nil
		}
		raw := subject.Raw()
		value, isText := raw["uri"].(string)
		if format, _ := raw["format"].(string); format != "uri" || !isText {
			return nil
		}
		parsed, err := url.Parse(value)
		if err != nil || parsed.Scheme == "" || parsed.Host == "" {
			return nil
		}
		if path := parsed.EscapedPath(); path == "" || path == "/" {
			return nil
		}
		authority := parsed.Host
		if parsed.User != nil {
			authority = parsed.User.String() + "@" + authority
		}
		origin := parsed.Scheme + "://" + authority
		return []ssf.Claims{{"format": "uri", "uri": origin}, {"format": "uri", "uri": origin + "/"}}
	}
}

// AnySubjectMatcher is a matcher for which a subject stands for another if it does for one of
// the given ones; nil if there are none.
func AnySubjectMatcher(matchers ...SubjectMatcher) SubjectMatcher {
	all := make([]SubjectMatcher, 0, len(matchers))
	for _, matcher := range matchers {
		if matcher != nil {
			all = append(all, matcher)
		}
	}
	switch len(all) {
	case 0:
		return nil
	case 1:
		return all[0]
	}
	return func(subject *ssf.Subject) []ssf.Claims {
		// most matchers name two subjects or none
		standingFor := make([]ssf.Claims, 0, 2*len(all))
		for _, matcher := range all {
			standingFor = append(standingFor, matcher(subject)...)
		}
		return standingFor
	}
}
