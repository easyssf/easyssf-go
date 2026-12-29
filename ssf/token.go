package ssf

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"time"
)

// EventToken is a verified Security Event Token (SET, RFC 8417) with the SSF profile claims.
// Immutable; pass it by pointer.
type EventToken struct {
	jti       string
	iss       string
	iat       int64
	aud       []string
	events    Claims
	subjectID Claims
	txn       string
	claims    Claims
}

// EventTokenFromClaims builds a token from decoded claims. Lenient: nil if the claims lack a
// non-empty jti, a string iss, a numeric iat or a non-empty events object (RFC 8417, section
// 2.2). The verifier applies the rules that produce error codes; this only shapes the result.
func EventTokenFromClaims(claims Claims) *EventToken {
	jti := StringMember(claims, "jti")
	if jti == "" {
		return nil
	}
	iss, ok := claims["iss"].(string)
	if !ok {
		return nil
	}
	iat, ok := Int64(claims["iat"])
	if !ok {
		return nil
	}
	events := ObjectMember(claims, "events")
	if len(events) == 0 {
		return nil
	}
	subjectID := ObjectMember(claims, "sub_id")
	if len(subjectID) == 0 {
		subjectID = nil
	}
	txn, _ := claims["txn"].(string)
	return &EventToken{
		jti:       jti,
		iss:       iss,
		iat:       iat,
		aud:       Audiences(claims["aud"]),
		events:    events,
		subjectID: subjectID,
		txn:       txn,
		claims:    claims,
	}
}

// ParseEventToken is the SET that a set of claims is: every component is read from the claims,
// so that the two cannot disagree. For whoever has the claims and not yet the token, a verifier
// that checked them or a transmitter that is about to sign them.
//
// Strict about what a SET has to have (RFC 8417, section 2.2): iss, jti, iat as a NumericDate
// (RFC 7519, section 2) and at least one event; aud, if there, is a string or an array of
// strings (RFC 7519, section 4.1.3). What may be absent is read as the token says: no aud is an
// empty list, and no sub_id or txn, or one that is not an object or a string, is absent. Nothing
// else is checked; this does not verify a SET. EventTokenFromClaims is the lenient counterpart.
func ParseEventToken(claims Claims) (*EventToken, error) {
	if claims == nil {
		return nil, errors.New("claims must not be nil")
	}
	jti := StringMember(claims, "jti")
	if jti == "" {
		return nil, errors.New("jti must be a string")
	}
	iss := StringMember(claims, "iss")
	if iss == "" {
		return nil, errors.New("iss must be a string")
	}
	iat, ok := numericDate(claims["iat"])
	if !ok {
		return nil, errors.New("iat must be a number of seconds")
	}
	events := ObjectMember(claims, "events")
	if len(events) == 0 {
		return nil, errors.New("events must be an object with an event at least")
	}
	var aud []string
	switch audience := claims["aud"].(type) {
	case nil:
	case string:
		aud = []string{audience}
	case []string:
		aud = append(aud, audience...)
	case []any:
		aud = Strings(audience)
		if len(aud) != len(audience) {
			return nil, errors.New("aud must be a string or an array of strings")
		}
	default:
		return nil, errors.New("aud must be a string or an array of strings")
	}
	subjectID := ObjectMember(claims, "sub_id")
	if len(subjectID) == 0 {
		subjectID = nil
	}
	txn, _ := claims["txn"].(string)
	return &EventToken{jti: jti, iss: iss, iat: iat, aud: aud, events: events, subjectID: subjectID, txn: txn, claims: claims}, nil
}

// numericDate reads a NumericDate, which may have a fraction; a SET is issued at a second.
func numericDate(value any) (seconds int64, ok bool) {
	switch v := value.(type) {
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return 0, false
		}
		return int64(math.Floor(v)), true
	case json.Number:
		if i, err := v.Int64(); err == nil {
			return i, true
		}
		if f, err := v.Float64(); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
			return int64(math.Floor(f)), true
		}
		return 0, false
	}
	return Int64(value)
}

// JTI is the jti claim, the identifier of the SET, unique per issuer.
func (t *EventToken) JTI() string { return t.jti }

// Issuer is the iss claim, the issuer of the SET (the transmitter).
func (t *EventToken) Issuer() string { return t.iss }

// IssuedAtSeconds is the iat claim, seconds since the epoch.
func (t *EventToken) IssuedAtSeconds() int64 { return t.iat }

// IssuedAt is the iat claim as a point in time.
func (t *EventToken) IssuedAt() time.Time { return time.Unix(t.iat, 0).UTC() }

// Audience is the aud claim, a single value as a list of one, empty if the claim was absent.
func (t *EventToken) Audience() []string { return t.aud }

// Events is the events claim: event payloads keyed by event type URI.
func (t *EventToken) Events() Claims { return t.events }

// SubjectID is the top-level sub_id claim SSF 1.0 requires, nil if absent or empty.
func (t *EventToken) SubjectID() Claims { return t.subjectID }

// Txn is the txn claim, the transaction identifier that groups SETs (RFC 8417, section 2.2), ""
// if absent.
func (t *EventToken) Txn() string { return t.txn }

// Claims are all claims of the SET as received. Do not modify them.
func (t *EventToken) Claims() Claims { return t.claims }

// IdempotencyKey is the key that identifies this SET across deliveries: the issuer and the jti,
// which is only unique per issuer (RFC 8417, section 2.2). A handler that has side effects
// outside the receiver's stores uses it to make them idempotent, because a SET may be handled
// more than once: after a handler failed, or on another instance after the one that handled it
// died before recording the success.
//
// The two are joined with "::", so the key is not unique where an issuer or a jti holds "::"
// itself: the issuer https://a with the jti b::c has the key of the issuer https://a::b with the
// jti c. A receiver with one transmitter is not affected, nor are the stores of the receiver,
// which keep Issuer and JTI apart; a handler that takes SETs of several transmitters whose
// issuers it does not choose does the same.
func (t *EventToken) IdempotencyKey() string {
	return fmt.Sprintf("%s::%s", t.iss, t.jti)
}

// SubjectCompatibilityMode is which convention for the subject of a SET a peer follows. SSF 1.0
// requires a top-level sub_id claim in every SET, including those of the CAEP and RISC event types
// defined before it; earlier drafts put the subject into the event payload instead. A receiver
// validates by it, a transmitter would emit by it.
type SubjectCompatibilityMode int

const (
	// Strict is SSF 1.0: a SET without a top-level sub_id is rejected as invalid_request. The
	// default.
	Strict SubjectCompatibilityMode = iota
	// Legacy makes the top-level sub_id optional, for transmitters that follow earlier drafts;
	// the event context then reads the subject member of the event payload.
	Legacy
)

// String is the name used in configuration: "strict" or "legacy".
func (m SubjectCompatibilityMode) String() string {
	if m == Legacy {
		return "legacy"
	}
	return "strict"
}
