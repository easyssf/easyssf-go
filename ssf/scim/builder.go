package scim

import (
	"errors"
	"fmt"

	"github.com/easyssf/easyssf-go/ssf"
)

// NewSubject is the SCIM subject of a resource, for whoever publishes a SCIM Event: uri is the
// relative path of the resource, for example /Users/2b2f880a, externalID is added as externalId
// when not empty. Its Claims are the sub_id of the SET (RFC 9967, section 2.1).
func NewSubject(uri, externalID string) *Subject {
	return SubjectFromIdentifier(ssf.SubjectIdentifierFrom(ssf.SCIM(uri, externalID)))
}

// Builder assembles a SCIM Event (RFC 9967) for a transmitter or a test: a method for each
// member Event reads, under the same name, and Claim for any other. A member that is not set is
// left out.
//
//	subject := scim.NewSubject("/Users/2b2f880a", "alice")
//	event, err := scim.NewEvent("ScimProvPatchNotice", subject).Attributes("emails").Event()
//	claims, err := ssf.NewSET(issuer).Subject(subject.Claims()).AddEvent(event).Claims()
type Builder struct {
	eventType string
	subject   *Subject
	claims    ssf.Claims
}

// NewEvent starts a SCIM Event of the given type, URI or alias, about the SCIM resource that is
// the sub_id of its SET (RFC 9967, section 2.1). Unlike Of, the Event of the builder refuses an
// event type that is none of SCIM Events, so that a typo does not become nil, and an event
// without a subject.
func NewEvent(eventType string, subject *Subject) *Builder {
	return &Builder{eventType: eventType, subject: subject, claims: ssf.Claims{}}
}

// Data sets data, the resource or the part of it the event carries, see Event.Data; nil leaves
// it out.
func (b *Builder) Data(data ssf.Claims) *Builder {
	if data == nil {
		return b.Claim("data", nil)
	}
	return b.Claim("data", data)
}

// Attributes sets attributes, the names of the attributes that changed, see Event.Attributes;
// none leaves it out.
func (b *Builder) Attributes(attributes ...string) *Builder {
	if len(attributes) == 0 {
		return b.Claim("attributes", nil)
	}
	names := make([]any, 0, len(attributes))
	for _, attribute := range attributes {
		names = append(names, attribute)
	}
	return b.Claim("attributes", names)
}

// Version sets version, see Event.Version.
func (b *Builder) Version(version string) *Builder { return b.text("version", version) }

// Method sets method, see Event.Method.
func (b *Builder) Method(method string) *Builder { return b.text("method", method) }

// Status sets status, see Event.Status.
func (b *Builder) Status(status string) *Builder { return b.text("status", status) }

// Response sets response, see Event.Response; nil leaves it out.
func (b *Builder) Response(response ssf.Claims) *Builder {
	if response == nil {
		return b.Claim("response", nil)
	}
	return b.Claim("response", response)
}

// Claim sets a member the builder has no method for, or one the other side agreed on; nil
// removes it.
func (b *Builder) Claim(name string, value any) *Builder {
	if value == nil {
		delete(b.claims, name)
	} else {
		b.claims[name] = value
	}
	return b
}

// text sets a member that is text, "" removes it.
func (b *Builder) text(name, value string) *Builder {
	if value == "" {
		return b.Claim(name, nil)
	}
	return b.Claim(name, value)
}

// Build returns the payload as claims, to pass to ssf.SETBuilder.Event.
func (b *Builder) Build() ssf.Claims {
	claims := make(ssf.Claims, len(b.claims))
	for name, value := range b.claims {
		claims[name] = value
	}
	return claims
}

// Event returns the event, to pass to ssf.SETBuilder.AddEvent; an error if the event type is
// none of SCIM Events or the subject is nil.
func (b *Builder) Event() (*Event, error) {
	if b.subject == nil {
		return nil, errors.New("subject must not be nil")
	}
	event := Of(b.eventType, b.subject, b.Build())
	if event == nil {
		return nil, fmt.Errorf("%q is not an event type of SCIM Events", b.eventType)
	}
	return event, nil
}

// MustEvent returns the event; it panics where Event returns an error. For tests and programs
// whose events are fixed.
func (b *Builder) MustEvent() *Event {
	event, err := b.Event()
	if err != nil {
		panic(err)
	}
	return event
}

// Alias is the alias of the event type, such as ScimProvCreateFull.
func (e *Event) Alias() string { return ssf.EventAlias(e) }

// Initiator is who invoked the event, the initiating_entity of CAEP 1.0, section 2, which a SCIM
// Event may carry as well; "" if the event does not say or says something else.
func (e *Event) Initiator() ssf.InitiatingEntity { return ssf.InitiatorOf(e) }

var _ ssf.Event = (*Event)(nil)
