// Package eventtypes holds the event type URIs defined by OpenID SSF, CAEP and RISC, and by
// SCIM Events (RFC 9967), together with short aliases (for example CaepSessionRevoked) that can
// be used wherever an event type is expected. The event types of an application, and those of a
// profile that is still a draft, OpenID WISE for instance, have no constants or aliases here:
// an application registers the ones it uses with RegisterAlias, and their family with
// RegisterFamily if it wants to name them together.
//
// Event types are identified by their URIs; the aliases are a convenience of easyssf, the family
// and the event name in PascalCase. Both forms are accepted wherever an event type is named;
// Resolve goes from one to the other. Vendor specific event types get aliases of their own with
// RegisterAlias.
package eventtypes

import (
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"
	"unicode"
)

const (
	ssfNamespace  = "https://schemas.openid.net/secevent/ssf/event-type/"
	caepNamespace = "https://schemas.openid.net/secevent/caep/event-type/"
	riscNamespace = "https://schemas.openid.net/secevent/risc/event-type/"
	scimNamespace = "urn:ietf:params:scim:event:"
)

// Family is a family of event types: the event types of one specification, or of an
// application, known by the namespace their URIs begin with. A later event type of a
// specification is of its family before easyssf has a constant for it. The zero value is no
// family: an event type in none of the namespaces, a vendor specific one for example.
//
// The families of the specifications that are final are constants: SSF, CAEP, RISC and SCIM.
// Any other is registered under a name with RegisterFamily: the event types of an application,
// or of a profile that is still a draft and whose namespace may change, the Workload Identity
// Shared Events profile (OpenID WISE) for instance:
//
//	wise, err := eventtypes.RegisterFamily("wise", "https://schemas.openid.net/secevent/wise/event-type/")
//
// A registered family is found like the others, by FamilyOf and FamilyNamed, and a
// configuration names it where it names a family. It is registered for the whole process, as
// an alias of RegisterAlias is, and before it is used. A Family is comparable and a key of a
// map; it is a number that means something in this process only.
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

	builtInFamilies = int(SCIM)
)

// family is what is known of a Family; the Family is its place in registry.families, from 1.
type family struct {
	name      string
	namespace string
}

// known is the family with the registry locked by the caller, nil for no family.
func (f Family) known() *family {
	if f < 1 || int(f) > len(registry.families) {
		return nil
	}
	return &registry.families[f-1]
}

// Namespace is what the event type URIs of the family begin with, "" for no family.
func (f Family) Namespace() string {
	registry.RLock()
	defer registry.RUnlock()
	if known := f.known(); known != nil {
		return known.namespace
	}
	return ""
}

// String is the name of the family: SSF, CAEP, RISC and SCIM for the ones of the
// specifications, and the name a registered one was registered under; "" for no family.
func (f Family) String() string {
	registry.RLock()
	defer registry.RUnlock()
	if known := f.known(); known != nil {
		return known.name
	}
	return ""
}

// IsBuiltIn reports whether the family is one of a specification that is final, a constant of
// this package, and not a registered one.
func (f Family) IsBuiltIn() bool { return f >= 1 && int(f) <= builtInFamilies }

// RegisterFamily registers a family of event types under a name, or returns the one that is
// registered under that name with that namespace already.
//
// The name is what a configuration refers to the family by, wise for instance; it is found
// whatever its case is, see FamilyNamed. It is a name without whitespace, ':' or '/', so that
// it cannot be mistaken for a URI, and none that is an alias of an event type in any case:
// where a configuration names a family or an event type, in the age a SET may have for
// instance, the name has to tell which. The namespace is what the event type URIs of the
// family begin with: an absolute URI that ends with / or :, so that it is the start of whole
// event types and of no others.
//
// It fails if the name is the one of another family or an alias of an event type, or the
// namespace the one of another family, one of a specification among them.
func RegisterFamily(name, namespace string) (Family, error) {
	registry.Lock()
	defer registry.Unlock()
	existing, err := checkFamily(name, namespace)
	if err != nil || existing != 0 {
		return existing, err
	}
	registry.families = append(registry.families, family{name: name, namespace: namespace})
	return Family(len(registry.families)), nil
}

// CheckFamily reports whether RegisterFamily would accept the family, without registering it.
// For validating a configuration before anything of it takes effect.
func CheckFamily(name, namespace string) error {
	registry.RLock()
	defer registry.RUnlock()
	_, err := checkFamily(name, namespace)
	return err
}

// checkFamily is CheckFamily with the registry locked by the caller; it returns the family
// that is registered under the name with the namespace already, 0 if there is none.
func checkFamily(name, namespace string) (Family, error) {
	if name == "" || strings.ContainsFunc(name, unicode.IsSpace) {
		return 0, fmt.Errorf("the name of an event family must not be empty or hold whitespace: %q", name)
	}
	if strings.ContainsAny(name, ":/") {
		return 0, fmt.Errorf("the name of an event family must be a name without ':' or '/' and no URI: %q", name)
	}
	if !isAbsoluteURI(namespace) || !(strings.HasSuffix(namespace, "/") || strings.HasSuffix(namespace, ":")) {
		return 0, fmt.Errorf("the namespace of an event family must be an absolute URI that ends with / or : and was %q", namespace)
	}
	if named := familyNamed(name); named != 0 {
		if known := named.known(); known.namespace != namespace {
			return 0, fmt.Errorf("the event family %s has the namespace %s and cannot have %s as well", known.name, known.namespace, namespace)
		}
		return named, nil
	}
	for alias := range registry.uriByAlias {
		if strings.EqualFold(alias, name) {
			return 0, fmt.Errorf("the name %q is an alias of an event type and cannot be the name of an event family as well", name)
		}
	}
	for _, other := range registry.families {
		if other.namespace == namespace {
			return 0, fmt.Errorf("the namespace %s is the one of the event family %s and cannot be the one of %s", namespace, other.name, name)
		}
	}
	return 0, nil
}

// RegisterEventTypes names event types of the family, each by what follows the namespace in
// its URI: workload-disabled for
// https://schemas.openid.net/secevent/wise/event-type/workload-disabled. Each gets the alias
// the event types of the specifications have, the name of the family and the name of the event
// type in Pascal case (WiseWorkloadDisabled, see AliasOf), by which it is named wherever an
// event type is, and all of them together by the name of the family, see ResolveAll.
//
// A name is what EventType takes. It fails for the first name that is refused, one whose alias
// is taken by another event type or is the name of a family for instance; what came before it
// stays registered, and nothing is registered for the one that is refused.
func (f Family) RegisterEventTypes(names ...string) error {
	registry.Lock()
	defer registry.Unlock()
	for _, name := range names {
		alias, uri, err := f.named(name)
		if err != nil {
			return err
		}
		if err := checkAlias(alias, uri); err != nil {
			return err
		}
		registerAlias(alias, uri)
	}
	return nil
}

// EventType is the URI of an event type of the family by its name, which is what follows the
// namespace: credential-issued is
// https://schemas.openid.net/secevent/wise/event-type/credential-issued. The name may begin
// with the separator the namespace ends with, /credential-issued, and may be the whole URI, if
// it is one of this family. It fails for a URI of another namespace, for a name that is empty
// or holds whitespace, and for one that makes no absolute URI.
func (f Family) EventType(name string) (string, error) {
	registry.RLock()
	defer registry.RUnlock()
	_, uri, err := f.named(name)
	return uri, err
}

// AliasOf is the alias of an event type of the family, as the event types of the
// specifications have theirs: the name of the family and the name of the event type, each word
// with a capital, without what is between the words. session-revoked of CAEP is
// CaepSessionRevoked, prov:create:full of SCIM is ScimProvCreateFull. An event type of a
// specification that has an alias has that one, which may spell out more than its URI does:
// SsfStreamVerification for verification. The name is what EventType takes.
func (f Family) AliasOf(name string) (string, error) {
	registry.RLock()
	defer registry.RUnlock()
	alias, _, err := f.named(name)
	return alias, err
}

// named are the alias and the URI of an event type of the family, from what a configuration
// may write for it, with the registry locked by the caller.
func (f Family) named(eventName string) (alias, uri string, err error) {
	known := f.known()
	if known == nil {
		return "", "", errors.New("no event family")
	}
	name := strings.TrimSpace(eventName)
	if strings.HasPrefix(name, known.namespace) {
		name = strings.TrimPrefix(name, known.namespace)
	} else {
		// a URL or a URN of another namespace; a name may hold a colon itself, as
		// prov:create:full of SCIM does
		if strings.Contains(name, "://") || (len(name) >= 4 && strings.EqualFold(name[:4], "urn:")) {
			return "", "", fmt.Errorf("the event type %s is not one of the family %s, whose event types begin with %s", name, known.name, known.namespace)
		}
		// "/credential-issued" below a namespace that ends with "/"
		name = strings.TrimPrefix(name, known.namespace[len(known.namespace)-1:])
	}
	if name == "" || strings.ContainsFunc(name, unicode.IsSpace) {
		return "", "", fmt.Errorf("the name of an event type must not be empty and not hold whitespace: %q", eventName)
	}
	uri = known.namespace + name
	if !isAbsoluteURI(uri) || !isWellEscaped(uri) {
		return "", "", fmt.Errorf("the event type of the family %s must be an absolute URI: %s", known.name, uri)
	}
	if f.IsBuiltIn() {
		if alias, ok := registry.aliasByURI[uri]; ok {
			return alias, uri, nil
		}
	}
	return pascalCase(known.name) + pascalCase(name), uri, nil
}

// isWellEscaped reports whether every % of a URI begins an escape (RFC 3986, section 2.1),
// which url.Parse does not look at in a URI without slashes, a URN.
func isWellEscaped(uri string) bool {
	for i := 0; i < len(uri); i++ {
		if uri[i] == '%' {
			if i+2 >= len(uri) || !isHex(uri[i+1]) || !isHex(uri[i+2]) {
				return false
			}
			i += 2
		}
	}
	return true
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// pascalCase is a name with a capital for each of its words and without what is between them;
// a word is letters and digits of ASCII, and one in capitals is a word: CAEP is Caep.
func pascalCase(name string) string {
	var pascal strings.Builder
	for _, word := range strings.FieldsFunc(name, func(r rune) bool {
		return (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z')
	}) {
		rest := word[1:]
		if word == strings.ToUpper(word) {
			rest = strings.ToLower(rest)
		}
		pascal.WriteString(strings.ToUpper(word[:1]))
		pascal.WriteString(rest)
	}
	return pascal.String()
}

// Families are the families: those of the specifications in the order SSF, CAEP, RISC, SCIM,
// then the registered ones in the order they were registered in.
func Families() []Family {
	registry.RLock()
	defer registry.RUnlock()
	families := make([]Family, len(registry.families))
	for i := range families {
		families[i] = Family(i + 1)
	}
	return families
}

// FamilyNames are the names of the families as a configuration writes them, for a message
// that says which there are: in lower case where that is a name the family is found by
// (FamilyNamed), and as it was registered otherwise, as lower case is not the same name for
// every letter.
func FamilyNames() []string {
	registry.RLock()
	defer registry.RUnlock()
	return familyNames()
}

// familyNames is FamilyNames with the registry locked by the caller.
func familyNames() []string {
	names := make([]string, len(registry.families))
	for i, known := range registry.families {
		names[i] = known.name
		if lowerCase := strings.ToLower(known.name); familyNamed(lowerCase) == Family(i+1) {
			names[i] = lowerCase
		}
	}
	return names
}

// FamilyOf is the family an event type, alias or URI, is of, by its namespace; the zero value
// for an event type of none of them, a vendor specific one for example. Of two families of
// which one namespace is the start of the other, it is the one with the longer namespace.
func FamilyOf(aliasOrURI string) Family {
	if aliasOrURI == "" {
		return 0
	}
	registry.RLock()
	defer registry.RUnlock()
	return familyOf(resolve(aliasOrURI))
}

// familyOf is the family of an event type URI, with the registry locked by the caller.
func familyOf(uri string) Family {
	found, length := Family(0), 0
	for i, known := range registry.families {
		if strings.HasPrefix(uri, known.namespace) && len(known.namespace) > length {
			found, length = Family(i+1), len(known.namespace)
		}
	}
	return found
}

// FamilyNamed is the family a configuration names: ssf, caep, risc, scim or the name of a
// registered one, whatever its case is; the zero value for any other name. Names are compared
// as the aliases of ResolveName are, with strings.EqualFold: the two have to agree on which
// names are the same, or a name could be a family for the one and an alias for the other.
func FamilyNamed(name string) Family {
	registry.RLock()
	defer registry.RUnlock()
	return familyNamed(name)
}

func familyNamed(name string) Family {
	for i, known := range registry.families {
		if strings.EqualFold(known.name, name) {
			return Family(i + 1)
		}
	}
	return 0
}

// OfFamily are the event types of a family that are known by name, as URIs: of a
// specification the ones easyssf has a constant for, in the order of the specification; of a
// registered family the ones an alias was registered for, sorted. nil for no family and for a
// family without any.
func OfFamily(family Family) []string {
	registry.RLock()
	defer registry.RUnlock()
	return ofFamily(family)
}

// ofFamily is OfFamily with the registry locked by the caller.
func ofFamily(family Family) []string {
	if family.known() == nil {
		return nil
	}
	var uris []string
	if family.IsBuiltIn() {
		for _, pair := range builtIn {
			if familyOf(pair[1]) == family {
				uris = append(uris, pair[1])
			}
		}
		return uris
	}
	for uri := range registry.aliasByURI {
		if familyOf(uri) == family {
			uris = append(uris, uri)
		}
	}
	sort.Strings(uris)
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
	// families are the families, the ones of the specifications first: a family or an alias
	// is registered under the one lock, so that a name cannot become a family and an alias at
	// once.
	families []family
}{
	uriByAlias: map[string]string{},
	aliasByURI: map[string]string{},
	families:   []family{{"SSF", ssfNamespace}, {"CAEP", caepNamespace}, {"RISC", riscNamespace}, {"SCIM", scimNamespace}},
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
// It fails if the alias is not a name without ':' or '/', the URI is not an absolute URI, the
// alias is already mapped to another URI, or it is the name of an event family in any case.
func RegisterAlias(alias, uri string) error {
	registry.Lock()
	defer registry.Unlock()
	if err := checkAlias(alias, uri); err != nil {
		return err
	}
	registerAlias(alias, uri)
	return nil
}

// registerAlias keeps an alias that was checked, with the registry locked by the caller.
func registerAlias(alias, uri string) {
	registry.uriByAlias[alias] = uri
	if _, ok := registry.aliasByURI[uri]; !ok {
		registry.aliasByURI[uri] = alias
	}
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
	// RFC 8417, section 2.2: an event type is a URI. A text with a colon is not one yet, and
	// the alias would stand for it wherever event types are listed
	if strings.TrimSpace(uri) == "" || uri != strings.TrimSpace(uri) || !isAbsoluteURI(uri) {
		return fmt.Errorf("an event type must be an absolute URI: %q", uri)
	}
	if familyNamed(alias) != 0 {
		return fmt.Errorf("the name %q is the one of an event family and cannot be an alias of an event type as well", alias)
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
	return resolve(aliasOrURI)
}

// resolve is Resolve with the registry locked by the caller.
func resolve(aliasOrURI string) string {
	if uri, ok := registry.uriByAlias[aliasOrURI]; ok {
		return uri
	}
	return aliasOrURI
}

// ResolveAll resolves what names event types where several are listed, the event types a
// stream asks for or a transmitter supports: an alias or a URI is the event type it is, as
// with Resolve, and the name of an event family, in any case, is all event types of that
// family that are known by name, see OfFamily. So caep is every CAEP event type easyssf has a
// constant for, and the name of a family an application registered is the event types it
// registered for it (Family.RegisterEventTypes).
//
// A name that is none of these is refused, and not taken for an event type as Resolve takes
// it: an alias that is misspelled would otherwise be requested of a transmitter, or published
// in the metadata of one, as an event type that is no URI (RFC 8417, section 2.2). An alias is
// found in any case, as ResolveName finds it.
//
// The event type URIs come each once, in the order they were named. It fails if a name is no
// event type, alias or family, or if a family is named that has no event types known by name,
// which would be a list of nothing. What a peer sent is event types and is not read this way.
func ResolveAll(names []string) ([]string, error) {
	registry.RLock()
	defer registry.RUnlock()
	resolved := make([]string, 0, len(names))
	seen := make(map[string]bool, len(names))
	add := func(uri string) {
		if !seen[uri] {
			seen[uri] = true
			resolved = append(resolved, uri)
		}
	}
	for _, name := range names {
		family := familyNamed(name)
		if family == 0 {
			eventType, ok := resolveName(name)
			if !ok && ambiguousName(name) {
				return nil, fmt.Errorf("%q stands for more than one event type: aliases that differ in their case only name different event types; "+
					"write the alias as it is registered", name)
			}
			if !ok {
				return nil, fmt.Errorf("%q is no event type: not the URI of one, no alias and not the name of an event family (%s)", name, strings.Join(familyNames(), ", "))
			}
			add(eventType)
			continue
		}
		ofTheFamily := ofFamily(family)
		if len(ofTheFamily) == 0 {
			return nil, fmt.Errorf("the event family %s has no event types that are known by name: register them with the family", family.known().name)
		}
		for _, uri := range ofTheFamily {
			add(uri)
		}
	}
	return resolved, nil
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
	return resolveName(name)
}

// resolveName is ResolveName with the registry locked by the caller.
func resolveName(name string) (uri string, ok bool) {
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

// IsAmbiguousName reports whether a name is one ResolveName does not resolve because it
// stands for more than one event type: aliases that differ in their case only name different
// event types, and the name is written as none of them. A name that is not known at all is
// not ambiguous.
func IsAmbiguousName(name string) bool {
	registry.RLock()
	defer registry.RUnlock()
	return ambiguousName(name)
}

// ambiguousName is IsAmbiguousName with the registry locked by the caller.
func ambiguousName(name string) bool {
	if _, ok := resolveName(name); ok {
		return false
	}
	for alias := range registry.uriByAlias {
		if strings.EqualFold(alias, name) {
			return true
		}
	}
	return false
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
