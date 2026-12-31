package receiver

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/ssf/caep"
	"github.com/easyssf/easyssf-go/ssf/eventtypes"
	"github.com/easyssf/easyssf-go/ssf/risc"
	"github.com/easyssf/easyssf-go/ssf/scim"
)

// Context is a verified ssf.EventToken together with convenient, alias-aware access to its events
// and subjects. Passed to every Handler. Immutable, so a handler can hand it to a goroutine.
type Context struct {
	token          *ssf.EventToken
	subject        *ssf.Subject
	delivery       ssf.DeliveryMethod
	subjectIssuers []string

	// the events as the types of their families, made when first asked for
	typed     sync.Once
	allEvents []ssf.Event
}

// NewContext is the context of a verified SET of a transmitter that is responsible for its own
// issuer only.
func NewContext(token *ssf.EventToken, delivery ssf.DeliveryMethod) *Context {
	return NewContextWithSubjectIssuers(token, delivery, nil)
}

// NewContextWithSubjectIssuers is the context of a verified SET of a transmitter that is
// responsible for the given issuers besides its own, see Context.SubjectIssuers.
func NewContextWithSubjectIssuers(token *ssf.EventToken, delivery ssf.DeliveryMethod, subjectIssuers []string) *Context {
	issuers := make([]string, 0, 1+len(subjectIssuers))
	if issuer := token.Issuer(); issuer != "" {
		issuers = append(issuers, issuer)
	}
	for _, issuer := range subjectIssuers {
		if strings.TrimSpace(issuer) != "" && !containsString(issuers, issuer) {
			issuers = append(issuers, issuer)
		}
	}
	return &Context{token: token, subject: ssf.SubjectFrom(token.SubjectID()), delivery: delivery, subjectIssuers: issuers}
}

// EventToken is the verified SET.
func (c *Context) EventToken() *ssf.EventToken { return c.token }

// DeliveryMethod is how the SET arrived.
func (c *Context) DeliveryMethod() ssf.DeliveryMethod { return c.delivery }

// IdempotencyKey is the key for making the side effects of a handler idempotent, the issuer and
// jti of the SET: a SET is handled at least once, not exactly once (see Handler).
func (c *Context) IdempotencyKey() string { return c.token.IdempotencyKey() }

// SubjectIssuers are the issuers the transmitter of the SET is responsible for: its own, the iss
// of the SET, first, and those the receiver was told it may name subjects of
// (easyssf.receiver.subject-issuers). A handler acts on the users, sessions and tokens of these
// issuers only, whatever the subject of the event names: the signature of a SET proves who sent
// it, not that the sender is responsible for the subject. With several transmitters, the
// identity providers of the tenants of an application for instance, this keeps one from ending
// the sessions of the users of another. The slice is shared, do not change it.
func (c *Context) SubjectIssuers() []string { return c.subjectIssuers }

// IsSubjectIssuer reports whether issuer is one of the SubjectIssuers.
func (c *Context) IsSubjectIssuer(issuer string) bool {
	return containsString(c.subjectIssuers, issuer)
}

// EventTypes are the event type URIs contained in the SET, sorted.
func (c *Context) EventTypes() []string {
	types := make([]string, 0, len(c.token.Events()))
	for eventType := range c.token.Events() {
		types = append(types, eventType)
	}
	sort.Strings(types)
	return types
}

// HasEvent reports whether the SET contains an event of the given type, named by alias (such as
// CaepSessionRevoked) or URI.
func (c *Context) HasEvent(aliasOrURI string) bool {
	_, ok := c.token.Events()[eventtypes.Resolve(aliasOrURI)]
	return ok
}

// Event is the payload of the event of the given type (alias or URI), nil if the SET has no such
// event or its payload is not a JSON object.
func (c *Context) Event(aliasOrURI string) ssf.Claims {
	return ssf.Object(c.token.Events()[eventtypes.Resolve(aliasOrURI)])
}

// Events are the events of the SET, each as the type of its family: *caep.Event, *risc.Event,
// *scim.Event, *ssf.StreamEvent for the events about the stream itself, and *ssf.GenericEvent
// for an event type that has no model here. An event knows its type and payload and has the
// accessors of its family; its subject is SubjectFor of its type. In the order of their event
// type URIs, as Go maps keep none; most SETs carry one event. The slice is shared, do not change
// it. EventsOf returns the events of one type.
func (c *Context) Events() []ssf.Event {
	c.typed.Do(func() {
		c.allEvents = make([]ssf.Event, 0, len(c.token.Events()))
		for _, eventType := range c.EventTypes() {
			c.allEvents = append(c.allEvents, c.typedEvent(eventType, ssf.Object(c.token.Events()[eventType])))
		}
	})
	return c.allEvents
}

// typedEvent is an event of the SET as the type of its family, the families one after another
// until one knows it, or as a generic event if none has its type.
func (c *Context) typedEvent(eventType string, payload ssf.Claims) ssf.Event {
	if payload == nil {
		payload = ssf.Claims{}
	}
	if event := caep.Of(eventType, payload); event != nil {
		return event
	}
	if event := risc.Of(eventType, payload); event != nil {
		return event
	}
	if event := scim.Of(eventType, scim.SubjectOf(c.subject), payload); event != nil {
		return event
	}
	if event := ssf.StreamEventOf(eventType, payload); event != nil {
		return event
	}
	return ssf.NewGenericEvent(eventType, payload)
}

// EventsOf are the events of the SET that are of a type, in the order of Context.Events:
// EventsOf[*caep.Event](event) for the CAEP events, EventsOf[*ssf.GenericEvent](event) for those
// of event types that have no model. Empty if there is none.
func EventsOf[T ssf.Event](c *Context) []T {
	var events []T
	for _, event := range c.Events() {
		if typed, ok := event.(T); ok {
			events = append(events, typed)
		}
	}
	return events
}

// Subject is the subject of the SET, taken from its top-level sub_id claim; empty if the SET has
// none.
func (c *Context) Subject() *ssf.Subject { return c.subject }

// SubjectFor is the subject of the event of the given type: the top-level sub_id claim of the SET
// or, for transmitters following earlier SSF drafts, the subject member of the event payload.
// SETs without the top-level claim reach a handler only in the ssf.Legacy subject compatibility
// mode of the verifier.
func (c *Context) SubjectFor(aliasOrURI string) *ssf.Subject {
	if !c.subject.IsEmpty() {
		return c.subject
	}
	if legacy := ssf.ObjectMember(c.Event(aliasOrURI), "subject"); legacy != nil {
		return ssf.SubjectFrom(legacy)
	}
	return ssf.EmptySubject()
}

// EventTimestamp is the time the event of the given type occurred: its event_timestamp or, if
// absent, the time the SET was issued.
func (c *Context) EventTimestamp(aliasOrURI string) time.Time {
	if event := c.Event(aliasOrURI); event != nil {
		if ts, ok := ssf.EventTimestamp(event["event_timestamp"]); ok {
			return ts
		}
	}
	return c.token.IssuedAt()
}

// Handler reacts to verified security events. Every handler given to the Processor is invoked
// for every SET.
//
// A SET is handled at least once, not exactly once, so handlers must be idempotent. A SET is
// delivered again if any handler failed, and all handlers run again, possibly on another
// instance of the application; with a shared dedup store a SET is claimed while its handlers run
// and another instance leaves it alone meanwhile, but an instance that dies after a handler's
// side effects and before the success is recorded hands the SET to the next instance after a
// lease. Side effects outside the receiver's stores should be keyed by Context.IdempotencyKey.
//
// An error leaves the SET unacknowledged, the transmitter delivers it again. A panic in a
// handler is recovered by the processor and counts as an error.
type Handler interface {
	Handle(ctx context.Context, event *Context) error
}

// HandlerFunc is a Handler written as a function.
type HandlerFunc func(ctx context.Context, event *Context) error

// Handle implements Handler.
func (f HandlerFunc) Handle(ctx context.Context, event *Context) error { return f(ctx, event) }

// ForEvent calls handler only for SETs with an event of the given type (alias or URI).
func ForEvent(aliasOrURI string, handler Handler) Handler {
	eventType := eventtypes.Resolve(aliasOrURI)
	return HandlerFunc(func(ctx context.Context, event *Context) error {
		if event.HasEvent(eventType) {
			return handler.Handle(ctx, event)
		}
		return nil
	})
}

// ForEventFunc is ForEvent with a function.
func ForEventFunc(aliasOrURI string, handler func(ctx context.Context, event *Context) error) Handler {
	return ForEvent(aliasOrURI, HandlerFunc(handler))
}

// ForEvents is a handler for the events of one type, which is called once for each such event
// of a SET and not at all for a SET without one:
//
//	receiver.ForEvents(func(ctx context.Context, event *caep.Event, set *receiver.Context) error {
//		if event.Kind() == caep.SessionRevoked { ... }
//		return nil
//	})
//
// T is a family, *caep.Event, *risc.Event, *scim.Event or *ssf.StreamEvent, or
// *ssf.GenericEvent for the event types that have no model, or ssf.Event for all of them, see
// EventsOf. What Handler says about handling at least once holds here as well: an error has
// the SET delivered again, with all its events.
//
// A handler for a type the receiver makes no events of, a type of the application that
// implements ssf.Event for instance, would never be called: New refuses a receiver with one,
// and CheckHandler tells for a handler that is given to a Processor.
func ForEvents[T ssf.Event](handler func(ctx context.Context, event T, set *Context) error) Handler {
	return typedHandler[T](handler)
}

// typedHandler is the handler of ForEvents.
type typedHandler[T ssf.Event] func(ctx context.Context, event T, set *Context) error

// Handle implements Handler.
func (h typedHandler[T]) Handle(ctx context.Context, set *Context) error {
	for _, event := range EventsOf[T](set) {
		if err := h(ctx, event, set); err != nil {
			return err
		}
	}
	return nil
}

// madeEventTypes are the types Context.typedEvent makes events of, for whatever is asked for
// the events of a type and has to tell a type that never comes.
var madeEventTypes = []reflect.Type{reflect.TypeFor[*caep.Event](), reflect.TypeFor[*risc.Event](), reflect.TypeFor[*scim.Event](),
	reflect.TypeFor[*ssf.StreamEvent](), reflect.TypeFor[*ssf.GenericEvent]()}

func (h typedHandler[T]) check() error {
	if h == nil {
		return errors.New("the handler of ForEvents must not be nil")
	}
	asked := reflect.TypeFor[T]()
	for _, made := range madeEventTypes {
		if made.AssignableTo(asked) {
			return nil
		}
	}
	return fmt.Errorf("the receiver makes no events of the type %s, so a handler for it would never be called; the types are "+
		"*caep.Event, *risc.Event, *scim.Event, *ssf.StreamEvent and, for an event type without a model, *ssf.GenericEvent", asked)
}

// CheckHandler tells what is wrong with a handler that can be told before a SET arrives: a
// handler of ForEvents for a type the receiver makes no events of, which would never be
// called. New checks the handlers of a receiver; this is for a handler that is given to a
// Processor. Nil for a handler nothing is known of.
func CheckHandler(handler Handler) error {
	if checked, ok := handler.(interface{ check() error }); ok {
		return checked.check()
	}
	return nil
}

// EventAction is something an application does when an event arrives, under a name the
// configuration maps event types to (easyssf.receiver.event-actions): "this event logs the user
// out, that one isolates the workload, a third is only logged". An application adds actions of
// its own with WithEventAction, or replaces one of the receiver by an action of the same name.
//
// What Handler says about handling at least once holds here as well: an action is idempotent,
// and one that returns an error has the SET delivered again.
type EventAction interface {
	// Name is the name the configuration refers to the action by, in lower case with hyphens,
	// require-authentication for instance.
	Name() string
	// Apply applies the action to one event of a SET: event with the accessors of its type, set
	// the SET it came in, with its subject, issuer and jti and the issuers its transmitter is
	// responsible for.
	Apply(ctx context.Context, event ssf.Event, set *Context) error
}

// EventActionFunc is an EventAction made of a name and a function.
func EventActionFunc(name string, apply func(ctx context.Context, event ssf.Event, set *Context) error) EventAction {
	return eventActionFunc{name: name, apply: apply}
}

type eventActionFunc struct {
	name  string
	apply func(ctx context.Context, event ssf.Event, set *Context) error
}

func (a eventActionFunc) Name() string { return a.name }

func (a eventActionFunc) Apply(ctx context.Context, event ssf.Event, set *Context) error {
	return a.apply(ctx, event, set)
}

// EventActionHandler applies to every event of a SET the EventAction its type is mapped to; an
// event of a type without an action is left to the other handlers.
type EventActionHandler struct {
	actions map[string]EventAction
}

// NewEventActionHandler is a handler with the action of each event type (alias or URI); an
// event type with a nil action has none.
func NewEventActionHandler(actions map[string]EventAction) *EventActionHandler {
	resolved := make(map[string]EventAction, len(actions))
	for eventType, action := range actions {
		if action != nil {
			resolved[eventtypes.Resolve(eventType)] = action
		}
	}
	return &EventActionHandler{actions: resolved}
}

// Handle implements Handler.
func (h *EventActionHandler) Handle(ctx context.Context, set *Context) error {
	for _, event := range set.Events() {
		if action := h.actions[event.EventType()]; action != nil {
			if err := action.Apply(ctx, event, set); err != nil {
				return err
			}
		}
	}
	return nil
}
