// Package eventtypes holds the event type URIs defined by OpenID SSF, CAEP and RISC, and by
// SCIM Events (RFC 9967), together with short aliases (for example CaepSessionRevoked) that can
// be used wherever an event type is expected. The event types of OpenID WISE, which is a draft,
// have their family (WISE) and no constants or aliases here yet: an application registers the
// ones it uses with RegisterAlias.
//
// Event types are identified by their URIs; the aliases are a convenience of easyssf, the family
// and the event name in PascalCase. Both forms are accepted wherever an event type is named;
// Resolve goes from one to the other. Vendor specific event types get aliases of their own with
// RegisterAlias.
package eventtypes

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"
)

const (
	ssfNamespace  = "https://schemas.openid.net/secevent/ssf/event-type/"
	caepNamespace = "https://schemas.openid.net/secevent/caep/event-type/"
	riscNamespace = "https://schemas.openid.net/secevent/risc/event-type/"
	scimNamespace = "urn:ietf:params:scim:event:"
	wiseNamespace = "https://schemas.openid.net/secevent/wise/event-type/"
)

// Family is the specification an event type comes from. A family is known by the namespace of
// its event types, so a later event type of a specification is of its family before easyssf has
// a constant for it. The zero value is no family: an event type in none of the namespaces, a
// vendor specific one for example.
type Family int

const (
	// SSF: the events about a stream itself (SSF 1.0, sections 8.1.4 and 8.1.5), verification
	// and stream updated. A receiver does not ask for them and a transmitter does not list them
	// as supported.
	SSF Family = iota + 1
	// CAEP: the events of the Continuous Access Evaluation Profile (CAEP 1.0).
	CAEP
	// RISC: the events of the Risk Incident Sharing and Coordination Profile (RISC 1.0).
	RISC
	// SCIM: SCIM Events (RFC 9967).
	SCIM
	// WISE: the events of the Workload Identity Shared Events profile (OpenID WISE 1.0, section
	// "Event Types"), which is a draft: workload credentials, workloads, trust anchors and
	// federations, policies and posture. easyssf has no constants and no aliases for them yet,
	// as their names may change; an application registers the ones it uses with RegisterAlias.
	WISE
)

// Families are the families, in the order SSF, CAEP, RISC, SCIM, WISE.
var Families = []Family{SSF, CAEP, RISC, SCIM, WISE}

// Namespace is what the event type URIs of the family begin with, "" for no family.
func (f Family) Namespace() string {
	switch f {
	case SSF:
		return ssfNamespace
	case CAEP:
		return caepNamespace
	case RISC:
		return riscNamespace
	case SCIM:
		return scimNamespace
	case WISE:
		return wiseNamespace
	}
	return ""
}

// String is the name of the family: SSF, CAEP, RISC, SCIM or WISE, "" for no family.
func (f Family) String() string {
	switch f {
	case SSF:
		return "SSF"
	case CAEP:
		return "CAEP"
	case RISC:
		return "RISC"
	case SCIM:
		return "SCIM"
	case WISE:
		return "WISE"
	}
	return ""
}

// FamilyOf is the specification an event type, alias or URI, is of, by its namespace; the zero
// value for an event type of none of them, a vendor specific one for example.
func FamilyOf(aliasOrURI string) Family {
	if aliasOrURI == "" {
		return 0
	}
	uri := Resolve(aliasOrURI)
	for _, family := range Families {
		if strings.HasPrefix(uri, family.Namespace()) {
			return family
		}
	}
	return 0
}

// FamilyNamed is the family a configuration names: ssf, caep, risc, scim or wise, in upper or
// lower case; the zero value for any other name.
func FamilyNamed(name string) Family {
	for _, family := range Families {
		if strings.EqualFold(family.String(), name) {
			return family
		}
	}
	return 0
}

// OfFamily are the event types of a specification that easyssf has a constant for, as URIs in
// the order of the specification; nil for no family.
func OfFamily(family Family) []string {
	namespace := family.Namespace()
	if namespace == "" {
		return nil
	}
	var uris []string
	for _, pair := range builtIn {
		if strings.HasPrefix(pair[1], namespace) {
			uris = append(uris, pair[1])
		}
	}
	return uris
}

// Deliverable are the event types a stream can deliver: those of CAEP, RISC and SCIM Events
// that easyssf has a constant for, as URIs, family by family in the order of their
// specifications. The events about a stream itself (the SSF family) are not among them, as
// nobody asks for them, and neither is what RegisterAlias added: an application that offers
// event types of its own names them.
func Deliverable() []string {
	uris := make([]string, 0, len(builtIn))
	for _, pair := range builtIn {
		if !strings.HasPrefix(pair[1], ssfNamespace) {
			uris = append(uris, pair[1])
		}
	}
	return uris
}

// The event types of SSF 1.0 (section 8.1.4), CAEP 1.0 (section 3), RISC 1.0 (section 2) and
// SCIM Events (RFC 9967).
const (
	// SSFStreamVerification: SSF 1.0, section 8.1.4.1, the stream verification event.
	SSFStreamVerification = ssfNamespace + "verification"
	// SSFStreamUpdated: SSF 1.0, section 8.1.4.2, the stream was updated.
	SSFStreamUpdated = ssfNamespace + "stream-updated"

	CaepSessionRevoked         = caepNamespace + "session-revoked"          // CAEP 1.0, 3.1
	CaepTokenClaimsChange      = caepNamespace + "token-claims-change"      // CAEP 1.0, 3.2
	CaepCredentialChange       = caepNamespace + "credential-change"        // CAEP 1.0, 3.3
	CaepAssuranceLevelChange   = caepNamespace + "assurance-level-change"   // CAEP 1.0, 3.4
	CaepDeviceComplianceChange = caepNamespace + "device-compliance-change" // CAEP 1.0, 3.5
	CaepSessionEstablished     = caepNamespace + "session-established"      // CAEP 1.0, 3.6
	CaepSessionPresented       = caepNamespace + "session-presented"        // CAEP 1.0, 3.7
	CaepRiskLevelChange        = caepNamespace + "risk-level-change"        // CAEP 1.0, 3.8

	RiscAccountCredentialChangeRequired = riscNamespace + "account-credential-change-required" // RISC 1.0, 2.1
	RiscAccountPurged                   = riscNamespace + "account-purged"                     // RISC 1.0, 2.2
	RiscAccountDisabled                 = riscNamespace + "account-disabled"                   // RISC 1.0, 2.3
	RiscAccountEnabled                  = riscNamespace + "account-enabled"                    // RISC 1.0, 2.4
	RiscIdentifierChanged               = riscNamespace + "identifier-changed"                 // RISC 1.0, 2.5
	RiscIdentifierRecycled              = riscNamespace + "identifier-recycled"                // RISC 1.0, 2.6
	RiscCredentialCompromise            = riscNamespace + "credential-compromise"              // RISC 1.0, 2.7
	RiscOptIn                           = riscNamespace + "opt-in"                             // RISC 1.0, 2.8.1
	RiscOptOutInitiated                 = riscNamespace + "opt-out-initiated"                  // RISC 1.0, 2.8.2
	RiscOptOutCancelled                 = riscNamespace + "opt-out-cancelled"                  // RISC 1.0, 2.8.3
	RiscOptOutEffective                 = riscNamespace + "opt-out-effective"                  // RISC 1.0, 2.8.4
	RiscRecoveryActivated               = riscNamespace + "recovery-activated"                 // RISC 1.0, 2.9
	RiscRecoveryInformationChanged      = riscNamespace + "recovery-information-changed"       // RISC 1.0, 2.10
	// RiscSessionsRevoked: all sessions of the account were revoked (RISC 1.0, section 2.11).
	// Deprecated by RISC in favour of CaepSessionRevoked, but still emitted by some transmitters.
	RiscSessionsRevoked = riscNamespace + "sessions-revoked"

	ScimFeedAdd           = scimNamespace + "feed:add"           // RFC 9967, 2.3.1
	ScimFeedRemove        = scimNamespace + "feed:remove"        // RFC 9967, 2.3.2
	ScimProvCreateNotice  = scimNamespace + "prov:create:notice" // RFC 9967, 2.4.1
	ScimProvCreateFull    = scimNamespace + "prov:create:full"   // RFC 9967, 2.4.1
	ScimProvPatchNotice   = scimNamespace + "prov:patch:notice"  // RFC 9967, 2.4.2
	ScimProvPatchFull     = scimNamespace + "prov:patch:full"    // RFC 9967, 2.4.2
	ScimProvPutNotice     = scimNamespace + "prov:put:notice"    // RFC 9967, 2.4.3
	ScimProvPutFull       = scimNamespace + "prov:put:full"      // RFC 9967, 2.4.3
	ScimProvDelete        = scimNamespace + "prov:delete"        // RFC 9967, 2.4.4
	ScimProvActivate      = scimNamespace + "prov:activate"      // RFC 9967, 2.4.5
	ScimProvDeactivate    = scimNamespace + "prov:deactivate"    // RFC 9967, 2.4.6
	ScimMiscAsyncResponse = scimNamespace + "misc:asyncresp"     // RFC 9967, 2.5.1.3
)

var builtIn = [][2]string{
	{"SsfStreamVerification", SSFStreamVerification},
	{"SsfStreamUpdated", SSFStreamUpdated},
	{"CaepSessionRevoked", CaepSessionRevoked},
	{"CaepTokenClaimsChange", CaepTokenClaimsChange},
	{"CaepCredentialChange", CaepCredentialChange},
	{"CaepAssuranceLevelChange", CaepAssuranceLevelChange},
	{"CaepDeviceComplianceChange", CaepDeviceComplianceChange},
	{"CaepSessionEstablished", CaepSessionEstablished},
	{"CaepSessionPresented", CaepSessionPresented},
	{"CaepRiskLevelChange", CaepRiskLevelChange},
	{"RiscAccountCredentialChangeRequired", RiscAccountCredentialChangeRequired},
	{"RiscAccountPurged", RiscAccountPurged},
	{"RiscAccountDisabled", RiscAccountDisabled},
	{"RiscAccountEnabled", RiscAccountEnabled},
	{"RiscIdentifierChanged", RiscIdentifierChanged},
	{"RiscIdentifierRecycled", RiscIdentifierRecycled},
	{"RiscCredentialCompromise", RiscCredentialCompromise},
	{"RiscOptIn", RiscOptIn},
	{"RiscOptOutInitiated", RiscOptOutInitiated},
	{"RiscOptOutCancelled", RiscOptOutCancelled},
	{"RiscOptOutEffective", RiscOptOutEffective},
	{"RiscRecoveryActivated", RiscRecoveryActivated},
	{"RiscRecoveryInformationChanged", RiscRecoveryInformationChanged},
	{"RiscSessionsRevoked", RiscSessionsRevoked},
	{"ScimFeedAdd", ScimFeedAdd},
	{"ScimFeedRemove", ScimFeedRemove},
	{"ScimProvCreateNotice", ScimProvCreateNotice},
	{"ScimProvCreateFull", ScimProvCreateFull},
	{"ScimProvPatchNotice", ScimProvPatchNotice},
	{"ScimProvPatchFull", ScimProvPatchFull},
	{"ScimProvPutNotice", ScimProvPutNotice},
	{"ScimProvPutFull", ScimProvPutFull},
	{"ScimProvDelete", ScimProvDelete},
	{"ScimProvActivate", ScimProvActivate},
	{"ScimProvDeactivate", ScimProvDeactivate},
	{"ScimMiscAsyncResponse", ScimMiscAsyncResponse},
}

var registry = struct {
	sync.RWMutex
	uriByAlias map[string]string
	aliasByURI map[string]string
}{
	uriByAlias: map[string]string{},
	aliasByURI: map[string]string{},
}

func init() {
	for _, pair := range builtIn {
		registry.uriByAlias[pair[0]] = pair[1]
		registry.aliasByURI[pair[1]] = pair[0]
	}
}

// RegisterAlias registers an alias for an event type URI, for example of a vendor specific event
// type, so that it can be used wherever an event type is named: in handlers, in the events
// requested of a stream, in configuration. Aliases are a convenience of easyssf, the URIs stay
// the canonical names.
//
// Aliases do not conflict: an alias cannot be redefined to another URI, neither a built-in one
// nor one registered before. A URI may have several aliases; the first one registered is the one
// AliasOf returns. Registering a mapping that exists already does nothing.
//
// It fails if the alias is not a name without ':' or '/', the URI is not an absolute URI, or the
// alias is already mapped to another URI.
func RegisterAlias(alias, uri string) error {
	registry.Lock()
	defer registry.Unlock()
	if err := checkAlias(alias, uri); err != nil {
		return err
	}
	registry.uriByAlias[alias] = uri
	if _, ok := registry.aliasByURI[uri]; !ok {
		registry.aliasByURI[uri] = alias
	}
	return nil
}

// CheckAlias reports whether RegisterAlias would accept the alias, without registering it: the
// alias is a name without ':' or '/', the URI absolute, and the alias is not mapped to another
// URI already. For validating a configuration before anything of it takes effect.
func CheckAlias(alias, uri string) error {
	registry.RLock()
	defer registry.RUnlock()
	return checkAlias(alias, uri)
}

// checkAlias is CheckAlias with the registry locked by the caller.
func checkAlias(alias, uri string) error {
	if strings.TrimSpace(alias) == "" || strings.ContainsAny(alias, ":/") || alias != strings.TrimSpace(alias) {
		return fmt.Errorf("an event type alias must be a name without ':' or '/' and surrounding whitespace: %q", alias)
	}
	if strings.TrimSpace(uri) == "" || !strings.Contains(uri, ":") || uri != strings.TrimSpace(uri) {
		return fmt.Errorf("an event type must be an absolute URI: %q", uri)
	}
	if existing, ok := registry.uriByAlias[alias]; ok && existing != uri {
		return fmt.Errorf("the event type alias %q is already mapped to %s, not to %s", alias, existing, uri)
	}
	return nil
}

// Aliases are the known aliases and their event type URIs, built-in and registered, sorted by
// alias.
func Aliases() [][2]string {
	registry.RLock()
	defer registry.RUnlock()
	aliases := make([][2]string, 0, len(registry.uriByAlias))
	for alias, uri := range registry.uriByAlias {
		aliases = append(aliases, [2]string{alias, uri})
	}
	sort.Slice(aliases, func(i, j int) bool { return aliases[i][0] < aliases[j][0] })
	return aliases
}

// IsAlias reports whether the name is a known alias.
func IsAlias(name string) bool {
	registry.RLock()
	defer registry.RUnlock()
	_, ok := registry.uriByAlias[name]
	return ok
}

// IsCaepEvent reports whether the event type is in the CAEP namespace, one of the events of CAEP
// 1.0 or a later one.
func IsCaepEvent(aliasOrURI string) bool {
	return FamilyOf(aliasOrURI) == CAEP
}

// IsRiscEvent reports whether the event type is in the RISC namespace, one of the events of RISC
// 1.0 or a later one.
func IsRiscEvent(aliasOrURI string) bool {
	return FamilyOf(aliasOrURI) == RISC
}

// IsSSFEvent reports whether the event type is in the SSF namespace, a stream management event.
func IsSSFEvent(aliasOrURI string) bool { return FamilyOf(aliasOrURI) == SSF }

// IsScimEvent reports whether the event type is one of SCIM Events (RFC 9967).
func IsScimEvent(aliasOrURI string) bool {
	return FamilyOf(aliasOrURI) == SCIM
}

// Resolve resolves an alias to its event type URI. Anything that is not a known alias is returned
// unchanged, so full URIs (including vendor specific ones) pass through.
func Resolve(aliasOrURI string) string {
	registry.RLock()
	defer registry.RUnlock()
	if uri, ok := registry.uriByAlias[aliasOrURI]; ok {
		return uri
	}
	return aliasOrURI
}

// ResolveName is the event type a configuration names: its URI, its alias, or its alias in
// another case than it is written in, if only one alias is written that way. A configuration
// does not always keep the case of a name: the environment variable ..._CAEPSESSIONREVOKED is
// the key caepsessionrevoked, and viper lowers every key. Unlike Resolve this tells when a name
// is no event type, so that a setting for nothing is noticed: ok is false for a name that is
// neither an absolute URI (RFC 8417, section 2.2 has event types as URIs) nor an alias.
func ResolveName(name string) (uri string, ok bool) {
	registry.RLock()
	defer registry.RUnlock()
	if uri, ok := registry.uriByAlias[name]; ok {
		return uri, true
	}
	if isAbsoluteURI(name) {
		return name, true
	}
	found := ""
	for alias, uri := range registry.uriByAlias {
		if strings.EqualFold(alias, name) {
			if found != "" && found != uri {
				return "", false
			}
			found = uri
		}
	}
	return found, found != ""
}

// isAbsoluteURI reports whether the text is a URI with a scheme (RFC 3986, section 4.3) and
// without whitespace.
func isAbsoluteURI(text string) bool {
	if strings.ContainsAny(text, " \t\r\n") {
		return false
	}
	parsed, err := url.Parse(text)
	return err == nil && parsed.IsAbs()
}

// AliasOf returns the alias of the given event type URI, or the URI itself if it has none.
func AliasOf(eventTypeURI string) string {
	registry.RLock()
	defer registry.RUnlock()
	if alias, ok := registry.aliasByURI[eventTypeURI]; ok {
		return alias
	}
	return eventTypeURI
}
