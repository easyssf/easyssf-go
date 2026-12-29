package risc

import (
	"fmt"
	"time"

	"github.com/easyssf/easyssf-go/ssf"
)

// Builder assembles a RISC event for a transmitter or a test: a method for each claim Event
// reads, under the same name, and Claim for any other. A claim that is not set is left out.
//
//	event, err := risc.NewEvent("RiscAccountDisabled").Reason("hijacking").Event()
type Builder struct {
	eventType string
	claims    ssf.Claims
}

// NewEvent starts a RISC event of the given type, URI or alias. Unlike Of, the Event of the
// builder refuses an event type that is no RISC event, so that a typo does not become nil.
func NewEvent(eventType string) *Builder {
	return &Builder{eventType: eventType, claims: ssf.Claims{}}
}

// EventTimestamp sets event_timestamp, when the event occurred, in seconds since the epoch.
func (b *Builder) EventTimestamp(at time.Time) *Builder {
	return b.Claim("event_timestamp", ssf.ToEventTimestamp(at))
}

// Reason sets reason, see Event.Reason.
func (b *Builder) Reason(reason string) *Builder { return b.text("reason", reason) }

// NewValue sets new-value, see Event.NewValue.
func (b *Builder) NewValue(newValue string) *Builder { return b.text("new-value", newValue) }

// CredentialType sets credential_type, see Event.CredentialType.
func (b *Builder) CredentialType(credentialType string) *Builder {
	return b.text("credential_type", credentialType)
}

// ReasonAdmin sets reason_admin, see Event.ReasonAdmin.
func (b *Builder) ReasonAdmin(reasonAdmin string) *Builder {
	return b.text("reason_admin", reasonAdmin)
}

// ReasonUser sets reason_user, see Event.ReasonUser.
func (b *Builder) ReasonUser(reasonUser string) *Builder { return b.text("reason_user", reasonUser) }

// Claim sets a claim the builder has no method for, or one the other side agreed on; nil
// removes it.
func (b *Builder) Claim(name string, value any) *Builder {
	if value == nil {
		delete(b.claims, name)
	} else {
		b.claims[name] = value
	}
	return b
}

// text sets a claim that is text, "" removes it.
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
// not a RISC event.
func (b *Builder) Event() (*Event, error) {
	event := Of(b.eventType, b.Build())
	if event == nil {
		return nil, fmt.Errorf("%q is not a RISC event type", b.eventType)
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

// Alias is the alias of the event type, such as RiscAccountDisabled; "" for an event type of
// the RISC namespace this version has no alias for.
func (e *Event) Alias() string { return ssf.EventAlias(e) }

// Initiator is who invoked the event, the initiating_entity of CAEP 1.0, section 2, which a RISC
// event may carry as well; "" if the event does not say or says something else.
func (e *Event) Initiator() ssf.InitiatingEntity { return ssf.InitiatorOf(e) }

var _ ssf.Event = (*Event)(nil)
