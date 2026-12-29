package caep

import (
	"fmt"
	"time"

	"github.com/easyssf/easyssf-go/ssf"
)

// Builder assembles a CAEP event for a transmitter or a test: a method for each claim Event
// reads, under the same name, and Claim for any other. A claim that is not set is left out.
// Which claims an event type defines is CAEP's to say (sections 2 and 3); the builder writes
// what it is told.
//
// NewEvent starts the event of a type, which Event returns and ssf.SETBuilder.AddEvent takes:
//
//	event, err := caep.NewEvent("CaepCredentialChange").
//		EventTimestamp(time.Now()).
//		InitiatingEntity(ssf.InitiatingEntityAdmin).
//		CredentialType("password").ChangeType("update").
//		Event()
//
// NewPayload starts the claims alone, which Build returns for ssf.SETBuilder.Event:
//
//	payload := caep.NewPayload().EventTimestamp(time.Now()).InitiatingEntity("admin").
//		ReasonAdmin("en", "Policy violation").Build()
type Builder struct {
	eventType string
	claims    ssf.Claims
}

// Payload is the builder of the payload of a CAEP event, the name the Builder had before it
// built events as well.
type Payload = Builder

// NewEvent starts a CAEP event of the given type, URI or alias. Unlike Of, the Event of the
// builder refuses an event type that is no CAEP event, so that a typo does not become nil.
func NewEvent(eventType string) *Builder {
	return &Builder{eventType: eventType, claims: ssf.Claims{}}
}

// NewPayload starts an empty payload, for an event type that is named where the payload is
// used.
func NewPayload() *Builder { return &Builder{claims: ssf.Claims{}} }

// EventTimestamp sets event_timestamp, when the event occurred, in seconds since the epoch.
func (b *Builder) EventTimestamp(at time.Time) *Builder {
	return b.Claim("event_timestamp", ssf.ToEventTimestamp(at))
}

// InitiatingEntity sets initiating_entity, who invoked the event: admin, user, policy or
// system; "" leaves it out.
func (b *Builder) InitiatingEntity(entity ssf.InitiatingEntity) *Builder {
	return b.text(ssf.InitiatingEntityClaim, string(entity))
}

// ReasonAdmin adds a reason_admin, the reason for administrators, in the language, a BCP 47 tag
// such as "en"; call it once per language.
func (b *Builder) ReasonAdmin(language, reason string) *Builder {
	return b.localized("reason_admin", language, reason)
}

// ReasonUser adds a reason_user, the reason for display to the end user, in the language; call
// it once per language.
func (b *Builder) ReasonUser(language, reason string) *Builder {
	return b.localized("reason_user", language, reason)
}

// localized keeps the reasons as the map[string]any of a decoded payload, so that Localized
// reads them back whether the payload was built or received.
func (b *Builder) localized(name, language, text string) *Builder {
	reasons, _ := b.claims[name].(map[string]any)
	if reasons == nil {
		reasons = map[string]any{}
		b.claims[name] = reasons
	}
	reasons[language] = text
	return b
}

// Claims sets claims, the claims of a TokenClaimsChange, each with its new value; nil leaves it
// out.
func (b *Builder) Claims(claims ssf.Claims) *Builder {
	if claims == nil {
		return b.Claim("claims", nil)
	}
	return b.Claim("claims", claims)
}

// AMR sets amr, the authentication methods of a session; none leaves it out.
func (b *Builder) AMR(amr ...string) *Builder {
	if len(amr) == 0 {
		return b.Claim("amr", nil)
	}
	methods := make([]any, 0, len(amr))
	for _, method := range amr {
		methods = append(methods, method)
	}
	return b.Claim("amr", methods)
}

// CredentialType sets credential_type, see Event.CredentialType.
func (b *Builder) CredentialType(credentialType string) *Builder {
	return b.text("credential_type", credentialType)
}

// ChangeType sets change_type, see Event.ChangeType.
func (b *Builder) ChangeType(changeType string) *Builder { return b.text("change_type", changeType) }

// FriendlyName sets friendly_name, see Event.FriendlyName.
func (b *Builder) FriendlyName(friendlyName string) *Builder {
	return b.text("friendly_name", friendlyName)
}

// X509Issuer sets x509_issuer, see Event.X509Issuer.
func (b *Builder) X509Issuer(x509Issuer string) *Builder { return b.text("x509_issuer", x509Issuer) }

// X509Serial sets x509_serial, see Event.X509Serial.
func (b *Builder) X509Serial(x509Serial string) *Builder { return b.text("x509_serial", x509Serial) }

// FIDO2AAGUID sets fido2_aaguid, see Event.FIDO2AAGUID.
func (b *Builder) FIDO2AAGUID(aaguid string) *Builder { return b.text("fido2_aaguid", aaguid) }

// Namespace sets namespace, see Event.Namespace.
func (b *Builder) Namespace(namespace string) *Builder { return b.text("namespace", namespace) }

// CurrentLevel sets current_level, see Event.CurrentLevel.
func (b *Builder) CurrentLevel(currentLevel string) *Builder {
	return b.text("current_level", currentLevel)
}

// PreviousLevel sets previous_level, see Event.PreviousLevel.
func (b *Builder) PreviousLevel(previousLevel string) *Builder {
	return b.text("previous_level", previousLevel)
}

// ChangeDirection sets change_direction, see Event.ChangeDirection.
func (b *Builder) ChangeDirection(changeDirection string) *Builder {
	return b.text("change_direction", changeDirection)
}

// CurrentStatus sets current_status, see Event.CurrentStatus.
func (b *Builder) CurrentStatus(currentStatus string) *Builder {
	return b.text("current_status", currentStatus)
}

// PreviousStatus sets previous_status, see Event.PreviousStatus.
func (b *Builder) PreviousStatus(previousStatus string) *Builder {
	return b.text("previous_status", previousStatus)
}

// FPUA sets fp_ua, see Event.FPUA.
func (b *Builder) FPUA(fpUA string) *Builder { return b.text("fp_ua", fpUA) }

// ACR sets acr, see Event.ACR.
func (b *Builder) ACR(acr string) *Builder { return b.text("acr", acr) }

// ExtID sets ext_id, see Event.ExtID.
func (b *Builder) ExtID(extID string) *Builder { return b.text("ext_id", extID) }

// Principal sets principal, see Event.Principal.
func (b *Builder) Principal(principal string) *Builder { return b.text("principal", principal) }

// RiskReason sets risk_reason, see Event.RiskReason.
func (b *Builder) RiskReason(riskReason string) *Builder { return b.text("risk_reason", riskReason) }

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

// Event returns the event, to pass to ssf.SETBuilder.AddEvent; an error if the builder was not
// started with NewEvent or its event type is not a CAEP event.
func (b *Builder) Event() (*Event, error) {
	event := Of(b.eventType, b.Build())
	if event == nil {
		return nil, fmt.Errorf("%q is not a CAEP event type", b.eventType)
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

// Alias is the alias of the event type, such as CaepSessionRevoked; "" for an event type of the
// CAEP namespace this version has no alias for.
func (e *Event) Alias() string { return ssf.EventAlias(e) }

// Initiator is who invoked the event, the initiating_entity as one of the values of CAEP 1.0,
// section 2; "" if the event does not say or says something else, which InitiatingEntity still
// reads.
func (e *Event) Initiator() ssf.InitiatingEntity { return ssf.InitiatorOf(e) }

var _ ssf.Event = (*Event)(nil)
