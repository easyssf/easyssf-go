package ssf

import (
	"time"

	"github.com/easyssf/easyssf-go/ssf/eventtypes"
)

// Event is one event of a SET (RFC 8417, section 2.2): its type and the members that go with
// it. What the event families have in common, so that an event can be published or handled
// without knowing its family: caep.Event, risc.Event, scim.Event, the events about a stream
// itself, StreamEvent, and GenericEvent for every other type.
//
// The subject of an event is not part of it: SSF 1.0 names it once for the SET (sub_id).
type Event interface {
	// EventType is the event type, a URI.
	EventType() string
	// Payload are the members of the event, the value of its type in the events claim.
	Payload() Claims
}

// EventAlias is the alias of the type of an event, such as CaepSessionRevoked; "" for a type
// that has none.
func EventAlias(event Event) string {
	if event == nil {
		return ""
	}
	eventType := event.EventType()
	if alias := eventtypes.AliasOf(eventType); alias != eventType {
		return alias
	}
	return ""
}

// InitiatorOf is who invoked an event, the initiating_entity of CAEP 1.0, section 2, which
// events of other families may carry as well; "" if the event does not say, or says something
// else than CAEP knows.
func InitiatorOf(event Event) InitiatingEntity {
	if event == nil {
		return ""
	}
	return InitiatingEntityFrom(event.Payload()[InitiatingEntityClaim])
}

// InitiatingEntity is who invoked an event, the initiating_entity of CAEP 1.0, section 2. The
// zero value "" is none of them.
type InitiatingEntity string

const (
	// InitiatingEntityAdmin: an administrative action.
	InitiatingEntityAdmin InitiatingEntity = "admin"
	// InitiatingEntityUser: an action of the end user.
	InitiatingEntityUser InitiatingEntity = "user"
	// InitiatingEntityPolicy: a policy evaluation.
	InitiatingEntityPolicy InitiatingEntity = "policy"
	// InitiatingEntitySystem: a system or platform assertion.
	InitiatingEntitySystem InitiatingEntity = "system"
)

// InitiatingEntityClaim is the member of an event that says who invoked it.
const InitiatingEntityClaim = "initiating_entity"

// InitiatingEntityFrom is the entity of the value of an initiating_entity member, "" if it is
// none of them: a transmitter may send what CAEP does not define. The values are
// case-sensitive, as the specification writes them.
func InitiatingEntityFrom(value any) InitiatingEntity {
	text, _ := value.(string)
	switch entity := InitiatingEntity(text); entity {
	case InitiatingEntityAdmin, InitiatingEntityUser, InitiatingEntityPolicy, InitiatingEntitySystem:
		return entity
	}
	return ""
}

// String is the value of the initiating_entity member.
func (e InitiatingEntity) String() string { return string(e) }

// ToEventTimestamp is the value of the event_timestamp claim of an event that occurred at the
// given time: seconds since the epoch, as CAEP 1.0 (section 2) and RISC 1.0 (section 2.7)
// define it. EventTimestamp reads it back.
func ToEventTimestamp(at time.Time) int64 { return at.Unix() }

// GenericEvent is an event of any type, for the types easyssf has no model of: the events of an
// application or of a profile that is not known here. It has a type and members, and no
// accessors for them.
type GenericEvent struct {
	eventType string
	payload   Claims
}

// NewGenericEvent is the event with the given type, as URI or as an alias that is registered,
// and payload, nil for no members; nil if the type is empty.
func NewGenericEvent(eventType string, payload Claims) *GenericEvent {
	if eventType == "" {
		return nil
	}
	if payload == nil {
		payload = Claims{}
	}
	return &GenericEvent{eventType: eventtypes.Resolve(eventType), payload: payload}
}

// GenericEventsIn are all events of a SET, whatever their type, in the order of their event type
// URIs. Members that are no JSON object are no members: such an event has an empty payload.
func GenericEventsIn(token *EventToken) []*GenericEvent {
	if token == nil {
		return nil
	}
	events := make([]*GenericEvent, 0, len(token.Events()))
	for _, eventType := range sortedKeys(token.Events()) {
		if event := NewGenericEvent(eventType, Object(token.Events()[eventType])); event != nil {
			events = append(events, event)
		}
	}
	return events
}

// EventType is the event type URI.
func (e *GenericEvent) EventType() string { return e.eventType }

// Payload are the members of the event.
func (e *GenericEvent) Payload() Claims { return e.payload }

// Alias is the alias of the event type, "" for a type that has none, see EventAlias.
func (e *GenericEvent) Alias() string { return EventAlias(e) }

// Initiator is who invoked the event, see InitiatorOf.
func (e *GenericEvent) Initiator() InitiatingEntity { return InitiatorOf(e) }

// StreamEvent is an event about a stream itself, which a transmitter sends without anything
// having happened to a subject: the verification event (SSF 1.0, section 8.1.4.1) and the stream
// updated event (section 8.1.5). Their subject is the stream.
type StreamEvent struct {
	eventType string
	payload   Claims
}

// StreamEventOf is the stream event with the given type (URI or alias) and payload; nil if the
// type is neither the verification nor the stream updated event.
func StreamEventOf(eventType string, payload Claims) *StreamEvent {
	uri := eventtypes.Resolve(eventType)
	if uri != eventtypes.SSFStreamVerification && uri != eventtypes.SSFStreamUpdated {
		return nil
	}
	if payload == nil {
		payload = Claims{}
	}
	return &StreamEvent{eventType: uri, payload: payload}
}

// VerificationEvent is a verification event (SSF 1.0, section 8.1.4.1). state is the state of
// the verification request the event answers, "" for an event nobody asked for.
func VerificationEvent(state string) *StreamEvent {
	payload := Claims{}
	if state != "" {
		payload["state"] = state
	}
	return &StreamEvent{eventType: eventtypes.SSFStreamVerification, payload: payload}
}

// StreamUpdatedEvent is a stream updated event (SSF 1.0, section 8.1.5): the transmitter
// changed the status of the stream. status is the status the stream has now, StreamEnabled,
// StreamPaused or StreamDisabled, reason why, "" for none. nil if the status is empty.
func StreamUpdatedEvent(status, reason string) *StreamEvent {
	if status == "" {
		return nil
	}
	payload := Claims{"status": status}
	if reason != "" {
		payload["reason"] = reason
	}
	return &StreamEvent{eventType: eventtypes.SSFStreamUpdated, payload: payload}
}

// StreamEventsIn are the events about the stream in a SET, in the order of their event type
// URIs; empty if the SET carries none.
func StreamEventsIn(token *EventToken) []*StreamEvent {
	if token == nil {
		return nil
	}
	var events []*StreamEvent
	for _, eventType := range sortedKeys(token.Events()) {
		if event := StreamEventOf(eventType, Object(token.Events()[eventType])); event != nil {
			events = append(events, event)
		}
	}
	return events
}

// EventType is the event type URI, eventtypes.SSFStreamVerification or
// eventtypes.SSFStreamUpdated.
func (e *StreamEvent) EventType() string { return e.eventType }

// Payload are the members of the event.
func (e *StreamEvent) Payload() Claims { return e.payload }

// Alias is the alias of the event type, SsfStreamVerification or SsfStreamUpdated.
func (e *StreamEvent) Alias() string { return EventAlias(e) }

// Initiator is who invoked the event, see InitiatorOf; SSF defines no initiating_entity for
// these events.
func (e *StreamEvent) Initiator() InitiatingEntity { return InitiatorOf(e) }

// IsVerification reports whether this is the verification event.
func (e *StreamEvent) IsVerification() bool { return e.eventType == eventtypes.SSFStreamVerification }

// IsUpdated reports whether this is the stream updated event.
func (e *StreamEvent) IsUpdated() bool { return e.eventType == eventtypes.SSFStreamUpdated }

// State is the state of a verification event, "" if absent.
func (e *StreamEvent) State() string { return e.string("state") }

// Status is the status of a stream updated event, "" if absent.
func (e *StreamEvent) Status() string { return e.string("status") }

// Reason is the reason of a stream updated event, "" if absent.
func (e *StreamEvent) Reason() string { return e.string("reason") }

// string is a member as text, also an empty one: the state of a verification is compared as it
// was sent.
func (e *StreamEvent) string(name string) string {
	text, _ := e.payload[name].(string)
	return text
}

var (
	_ Event = (*GenericEvent)(nil)
	_ Event = (*StreamEvent)(nil)
)
