package eventtypes

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

// SsfEventTypesTests, the tests of the event families

func TestEventTypeIsOfTheFamilyWhoseNamespaceItIsIn(t *testing.T) {
	if FamilyOf("CaepSessionRevoked") != CAEP || FamilyOf(RiscAccountDisabled) != RISC || FamilyOf("ScimProvDeactivate") != SCIM ||
		FamilyOf(SSFStreamVerification) != SSF {
		t.Fatal("families")
	}
	// a later event of a specification, before there is a constant for it
	if FamilyOf(CAEP.Namespace()+"something-new") != CAEP || !IsCaepEvent(CAEP.Namespace()+"something-new") {
		t.Fatal("a later CAEP event")
	}
	// and what is of no specification
	// a profile that is a draft is of no family until the application registers one
	if FamilyOf("https://schemas.openid.example/draft/event-type/thing") != 0 {
		t.Fatal("a draft has a family")
	}
	if FamilyOf("https://vendor.example/events/thing") != 0 || FamilyOf("NoSuchAlias") != 0 || FamilyOf("") != 0 || IsRiscEvent("") {
		t.Fatal("no family")
	}
	var none Family
	if none.Namespace() != "" || none.String() != "" || OfFamily(none) != nil || SCIM.String() != "SCIM" {
		t.Fatal("the zero value is no family")
	}
}

func TestEventTypesAreListedByFamilyInTheOrderOfTheirSpecifications(t *testing.T) {
	if !reflect.DeepEqual(OfFamily(SSF), []string{SSFStreamVerification, SSFStreamUpdated}) {
		t.Fatalf("%v", OfFamily(SSF))
	}
	caep := OfFamily(CAEP)
	if len(caep) != 8 || caep[0] != CaepSessionRevoked || caep[1] != CaepTokenClaimsChange {
		t.Fatalf("%v", caep)
	}
	for _, eventType := range caep {
		if !IsCaepEvent(eventType) {
			t.Fatal(eventType)
		}
	}
	risc := OfFamily(RISC)
	for _, eventType := range risc {
		if !IsRiscEvent(eventType) {
			t.Fatal(eventType)
		}
	}
	if len(risc) != 14 || risc[2] != RiscAccountDisabled || len(OfFamily(SCIM)) != 12 || OfFamily(SCIM)[10] != ScimProvDeactivate {
		t.Fatalf("%v %v", risc, OfFamily(SCIM))
	}
}

func TestWhatAStreamCanDeliverIsWithoutTheEventsAboutTheStreamAndWithoutAliasesOfTheApplication(t *testing.T) {
	if err := RegisterAlias("VendorThingHappened", "https://vendor.example/events/thing-happened"); err != nil {
		t.Fatal(err)
	}
	all := Deliverable()
	for _, eventType := range all {
		if eventType == SSFStreamVerification || eventType == SSFStreamUpdated || eventType == "https://vendor.example/events/thing-happened" {
			t.Fatal(eventType)
		}
	}
	// family by family
	byFamily := append(append(OfFamily(CAEP), OfFamily(RISC)...), OfFamily(SCIM)...)
	if !reflect.DeepEqual(all, byFamily) {
		t.Fatalf("%v", all)
	}
	// the alias is there to be named all the same
	if Resolve("VendorThingHappened") != "https://vendor.example/events/thing-happened" {
		t.Fatal("alias")
	}
}

func TestFamilyOfAnApplicationIsRegisteredAndFoundLikeTheOnesOfTheSpecifications(t *testing.T) {
	namespace := "https://schemas.openid.net/secevent/wise/event-type/"
	wise, err := RegisterFamily("wise", namespace)
	if err != nil {
		t.Fatal(err)
	}
	if wise.String() != "wise" || wise.Namespace() != namespace || wise.IsBuiltIn() || !CAEP.IsBuiltIn() || Family(0).IsBuiltIn() {
		t.Fatalf("%v %s", wise, wise.Namespace())
	}
	// once more is the same family, whatever the case of its name
	for _, name := range []string{"wise", "WISE"} {
		if again, err := RegisterFamily(name, namespace); err != nil || again != wise {
			t.Fatalf("%v %v", again, err)
		}
	}
	if FamilyNamed("WISE") != wise || FamilyNamed("caep") != CAEP || FamilyNamed("Scim") != SCIM || FamilyNamed("no-such-family") != 0 ||
		FamilyNamed("") != 0 {
		t.Fatal("families by their names")
	}
	all := Families()
	if !reflect.DeepEqual(all[:4], []Family{SSF, CAEP, RISC, SCIM}) || !slices.Contains(all, wise) {
		t.Fatalf("%v", all)
	}
	if names := FamilyNames(); !slices.Contains(names, "caep") || !slices.Contains(names, "wise") {
		t.Fatalf("%v", names)
	}
	if FamilyOf(namespace+"credential-revoked") != wise {
		t.Fatal("the family of an event type of WISE")
	}
	// its event types are the ones the application has an alias for
	if OfFamily(wise) != nil {
		t.Fatalf("%v", OfFamily(wise))
	}
	if err := RegisterAlias("WiseCredentialRevoked", namespace+"credential-revoked"); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(OfFamily(wise), []string{namespace + "credential-revoked"}) || FamilyOf("WiseCredentialRevoked") != wise {
		t.Fatalf("%v", OfFamily(wise))
	}
	// and none of what a stream delivers by default
	if slices.Contains(Deliverable(), namespace+"credential-revoked") {
		t.Fatal("an event type of the application is delivered by default")
	}
}

func TestFamilyThatWouldTakeTheNameOrTheNamespaceOfAnotherIsRefused(t *testing.T) {
	if _, err := RegisterFamily("vendor-one", "https://vendor-one.example/events/"); err != nil {
		t.Fatal(err)
	}
	if _, err := RegisterFamily("vendor-one", "https://elsewhere.example/events/"); err == nil || !strings.Contains(err.Error(), "vendor-one") {
		t.Fatal(err)
	}
	for name, namespace := range map[string]string{
		"vendor-two": "https://vendor-one.example/events/",
		// of a specification
		"caep": "https://vendor.example/caep/", "mine": CAEP.Namespace(),
		// and what is no namespace: it ends where an event type begins
		"open": "https://vendor.example/events", "relative": "events/", "two words": "urn:x:", "": "urn:y:", "empty": "",
	} {
		if family, err := RegisterFamily(name, namespace); err == nil || family != 0 {
			t.Fatalf("%q with %q is registered", name, namespace)
		}
		if err := CheckFamily(name, namespace); err == nil {
			t.Fatalf("%q with %q passes the check", name, namespace)
		}
	}
	// a check registers nothing
	if err := CheckFamily("vendor-checked", "https://vendor-checked.example/events/"); err != nil || FamilyNamed("vendor-checked") != 0 {
		t.Fatal(err)
	}
}

func TestEventTypeIsOfTheFamilyWithTheLongerNamespace(t *testing.T) {
	outer, err := RegisterFamily("nested-outer", "https://nested.example/events/")
	if err != nil {
		t.Fatal(err)
	}
	inner, err := RegisterFamily("nested-inner", "https://nested.example/events/billing/")
	if err != nil {
		t.Fatal(err)
	}
	if FamilyOf("https://nested.example/events/billing/paid") != inner || FamilyOf("https://nested.example/events/other") != outer {
		t.Fatal("the longer namespace does not count")
	}
}

func TestANameIsAFamilyOrAnAliasAndNeverBoth(t *testing.T) {
	// where a configuration names a family or an event type, a family of the name of an event
	// type would take what is said of the event type
	if _, err := RegisterFamily("caepsessionrevoked", "urn:example:unrelated:"); err == nil || !strings.Contains(err.Error(), "alias of an event type") {
		t.Fatal(err)
	}
	if FamilyNamed("CaepSessionRevoked") != 0 {
		t.Fatal("the alias is a family")
	}
	if err := RegisterAlias("AcmeTaken", "https://taken.example/events/taken"); err != nil {
		t.Fatal(err)
	}
	if _, err := RegisterFamily("ACMETAKEN", "https://taken.example/other/"); err == nil {
		t.Fatal("a family has the name of an alias")
	}

	if _, err := RegisterFamily("acme-first", "https://first.example/events/"); err != nil {
		t.Fatal(err)
	}
	if err := RegisterAlias("Acme-First", "https://first.example/events/one"); err == nil || !strings.Contains(err.Error(), "event family") {
		t.Fatal(err)
	}
	if err := CheckAlias("Acme-First", "https://first.example/events/one"); err == nil {
		t.Fatal("the alias passes the check")
	}
	if err := RegisterAlias("caep", "https://first.example/events/two"); err == nil {
		t.Fatal("an alias has the name of a family of a specification")
	}
	if IsAlias("Acme-First") {
		t.Fatal("the name of a family is an alias")
	}
}

func TestAFamilyIsNotNamedLikeAURI(t *testing.T) {
	for _, name := range []string{"https://schemas.openid.net/secevent/caep/event-type/session-revoked", "urn:x"} {
		if _, err := RegisterFamily(name, "urn:example:other:"); err == nil {
			t.Fatalf("%s is the name of a family", name)
		}
	}
}

// Java compares the names with equalsIgnoreCase, Go with strings.EqualFold; what counts is
// that a family and an alias are compared in the same way, also where the case of a letter is
// not the one of a Latin letter: the Kelvin sign (U+212A) is k for EqualFold and no k for the
// lower case of the whole name.
func TestANameIsAFamilyOrAnAliasAlsoWhereItsCaseIsNotTheOneOfLatinLetters(t *testing.T) {
	risk, err := RegisterFamily("risk", "urn:family:risk:")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold("ris\u212a", "risk") {
		t.Fatal("the Kelvin sign is no k")
	}
	if FamilyNamed("ris\u212a") != risk {
		t.Fatal("the family is not found by a name that is the same")
	}
	if err := RegisterAlias("ris\u212a", "urn:vendor:incident"); err == nil || !strings.Contains(err.Error(), "event family") {
		t.Fatal(err)
	}
	// and the other way round
	if err := RegisterAlias("lin\u212a", "urn:vendor:link-changed"); err != nil {
		t.Fatal(err)
	}
	if _, err := RegisterFamily("link", "urn:family:link:"); err == nil || !strings.Contains(err.Error(), "alias") {
		t.Fatal(err)
	}
}

func TestNamesOfTheFamiliesAreOnesTheyAreFoundBy(t *testing.T) {
	// lower case of the dotted capital I is i, which is no name this family is found by
	dotted, err := RegisterFamily("D\u0130SK", "urn:family:disk:")
	if err != nil {
		t.Fatal(err)
	}
	if strings.EqualFold(strings.ToLower("D\u0130SK"), "D\u0130SK") {
		t.Fatal("lower case of the dotted capital I is the same name")
	}
	names := FamilyNames()
	for _, expected := range []string{"caep", "ssf", "D\u0130SK"} {
		if !slices.Contains(names, expected) {
			t.Fatalf("%q is missing in %v", expected, names)
		}
	}
	for _, name := range names {
		if FamilyNamed(name) == 0 {
			t.Fatalf("no family is found by %q", name)
		}
	}
	if FamilyNamed("D\u0130SK") != dotted {
		t.Fatal("the family is not found by its name")
	}
}

func TestNameOfAConfigurationThatIsNoEventTypeIsToldFromOne(t *testing.T) {
	for _, name := range []string{"CaepSessionRevokd", "not a uri", ""} {
		if uri, ok := ResolveName(name); ok || uri != "" {
			t.Fatalf("%q: %q", name, uri)
		}
	}
}

func TestNameOfAConfigurationIsFoundWhateverItsCaseIs(t *testing.T) {
	for _, name := range []string{"CaepSessionRevoked", "caepsessionrevoked", "CAEPSESSIONREVOKED", CaepSessionRevoked} {
		// the second as an environment variable has it
		if uri, ok := ResolveName(name); !ok || uri != CaepSessionRevoked {
			t.Fatalf("%q: %q", name, uri)
		}
	}
	if uri, ok := ResolveName("https://vendor.example/events/other"); !ok || uri != "https://vendor.example/events/other" {
		t.Fatal(uri)
	}
	// two aliases that differ by their case only name two event types: neither
	if err := RegisterAlias("VendorCaseOne", "https://vendor.example/events/case-one"); err != nil {
		t.Fatal(err)
	}
	if err := RegisterAlias("vendorcaseone", "https://vendor.example/events/case-two"); err != nil {
		t.Fatal(err)
	}
	if uri, ok := ResolveName("VENDORCASEONE"); ok {
		t.Fatal(uri)
	}
	if uri, ok := ResolveName("VendorCaseOne"); !ok || uri != "https://vendor.example/events/case-one" {
		t.Fatal(uri)
	}
}

func TestEventTypesOfAFamilyGetTheAliasesTheOnesOfTheSpecificationsHave(t *testing.T) {
	aliasOf := func(family Family, name string) string {
		t.Helper()
		alias, err := family.AliasOf(name)
		if err != nil {
			t.Fatal(err)
		}
		return alias
	}
	// as the built-in ones are named
	if aliasOf(CAEP, "session-revoked") != "CaepSessionRevoked" || aliasOf(SCIM, "prov:create:full") != "ScimProvCreateFull" ||
		Resolve(aliasOf(RISC, "account-disabled")) != RiscAccountDisabled {
		t.Fatal("the aliases of the specifications")
	}
	family, err := RegisterFamily("fleet-ops", "https://events.fleet.example/v1/")
	if err != nil {
		t.Fatal(err)
	}
	if err := family.RegisterEventTypes("vehicle-parked", "vehicle:moved"); err != nil {
		t.Fatal(err)
	}
	parked := "https://events.fleet.example/v1/vehicle-parked"
	if uri, err := family.EventType("vehicle-parked"); err != nil || uri != parked {
		t.Fatalf("%q %v", uri, err)
	}
	if aliasOf(family, "vehicle-parked") != "FleetOpsVehicleParked" || Resolve("FleetOpsVehicleParked") != parked ||
		Resolve("FleetOpsVehicleMoved") != "https://events.fleet.example/v1/vehicle:moved" {
		t.Fatal("the aliases of the family")
	}
	if !reflect.DeepEqual(OfFamily(family), []string{parked, "https://events.fleet.example/v1/vehicle:moved"}) {
		t.Fatalf("%v", OfFamily(family))
	}
	// once more is the same, also with the separator in front and as the whole URI
	if err := family.RegisterEventTypes("vehicle-parked", "/vehicle-parked", parked); err != nil {
		t.Fatal(err)
	}
	if uri, _ := family.EventType("/vehicle-parked"); uri != parked || aliasOf(family, parked) != "FleetOpsVehicleParked" || len(OfFamily(family)) != 2 {
		t.Fatalf("%q %v", uri, OfFamily(family))
	}
	// an event type of another namespace is none of this family
	if err := family.RegisterEventTypes("https://events.other.example/v1/vehicle-parked"); err == nil || !strings.Contains(err.Error(), "fleet-ops") {
		t.Fatalf("%v", err)
	}
	for _, name := range []string{"/", "with space", " ", "urn:other:thing", "URN:other:thing"} {
		if family.RegisterEventTypes(name) == nil {
			t.Errorf("%q is an event type of the family", name)
		}
	}
	// and no family has none
	var none Family
	if none.RegisterEventTypes("thing") == nil {
		t.Fatal("no family has an event type")
	}
	if _, err := none.EventType("thing"); err == nil {
		t.Fatal("no family has an event type")
	}
}

func TestNameOfAFamilyStandsForItsEventTypesWhereSeveralAreListed(t *testing.T) {
	family, err := RegisterFamily("listed", "urn:example:listed:")
	if err != nil {
		t.Fatal(err)
	}
	if err := family.RegisterEventTypes("one", "two"); err != nil {
		t.Fatal(err)
	}
	resolved, err := ResolveAll([]string{"CaepSessionRevoked", "LISTED", "urn:other:thing", "ListedOne"})
	if err != nil || !reflect.DeepEqual(resolved, []string{CaepSessionRevoked, "urn:example:listed:one", "urn:example:listed:two", "urn:other:thing"}) {
		t.Fatalf("%v %v", resolved, err)
	}
	// a family of a specification is the event types easyssf has a constant for
	if resolved, err := ResolveAll([]string{"caep"}); err != nil || !reflect.DeepEqual(resolved, OfFamily(CAEP)) {
		t.Fatalf("%v %v", resolved, err)
	}
	// a family nobody named event types of would be a list of nothing
	if _, err := RegisterFamily("listed-empty", "urn:example:listed-empty:"); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveAll([]string{"listed-empty"}); err == nil || !strings.Contains(err.Error(), "listed-empty") {
		t.Fatalf("%v", err)
	}
	if resolved, err := ResolveAll(nil); err != nil || len(resolved) != 0 || family.String() != "listed" {
		t.Fatalf("%v %v", resolved, err)
	}
}

func TestFamilyAliasesResolveBackToTheBuiltInEventTypes(t *testing.T) {
	for _, family := range Families() {
		if !family.IsBuiltIn() {
			continue
		}
		for _, uri := range OfFamily(family) {
			if alias, err := family.AliasOf(uri); err != nil || Resolve(alias) != uri {
				t.Errorf("%s: %q %v", uri, alias, err)
			}
		}
	}
	// some aliases spell out more than the URI does
	if alias, _ := SSF.AliasOf("verification"); alias != "SsfStreamVerification" {
		t.Fatalf("%q", alias)
	}
}

func TestAMalformedEventTypeIsRefusedBeforeItsAliasIsRegistered(t *testing.T) {
	family, err := RegisterFamily("bad-uri-demo", "https://events.example.org/bad-uri-demo/")
	if err != nil {
		t.Fatal(err)
	}
	if family.RegisterEventTypes("broken%zz") == nil || IsAlias("BadUriDemoBrokenZz") {
		t.Fatal("an event type that is no URI is registered")
	}
	if uri, err := family.EventType("value%20changed"); err != nil || uri != family.Namespace()+"value%20changed" {
		t.Fatalf("%q %v", uri, err)
	}
	// url.Parse does not look at the escapes of a URN
	urn, err := RegisterFamily("bad-urn-demo", "urn:example:bad-urn-demo:")
	if err != nil {
		t.Fatal(err)
	}
	if urn.RegisterEventTypes("broken%zz") == nil || urn.RegisterEventTypes("cut%2") == nil || IsAlias("BadUrnDemoBrokenZz") {
		t.Fatal("an event type that is no URN is registered")
	}
}

// Where event types are listed by the application, a name that is none is refused: a
// misspelled alias is no event type to ask a transmitter for, or to publish in the metadata of
// one.
func TestNameThatIsNoEventTypeIsRefusedWhereEventTypesAreListed(t *testing.T) {
	for _, name := range []string{"CaepSesionRevoked", "session-revoked", "Caep Session Revoked", "", " "} {
		if _, err := ResolveAll([]string{"CaepSessionRevoked", name}); err == nil || !strings.Contains(err.Error(), "is no event type") {
			t.Fatalf("%q: %v", name, err)
		}
	}
	// an alias in any case, a URI of the application and a family are what they were
	resolved, err := ResolveAll([]string{"caepsessionrevoked", "https://events.example/own", "urn:example:own"})
	if err != nil || !reflect.DeepEqual(resolved, []string{CaepSessionRevoked, "https://events.example/own", "urn:example:own"}) {
		t.Fatalf("%v %v", resolved, err)
	}
	if resolved, err := ResolveAll([]string{"risc"}); err != nil || len(resolved) == 0 {
		t.Fatalf("%v %v", resolved, err)
	}
}

func TestInvalidAliasTargetCannotBeIncludedInAnEventList(t *testing.T) {
	if err := RegisterAlias("FleetVehicleStoppedCheck", "https://events.example/vehicle stopped"); err == nil {
		t.Fatal("a text with a colon and a blank is no URI")
	}
	if _, err := ResolveAll([]string{"fleetvehiclestoppedcheck"}); err == nil {
		t.Fatal("the alias stands for nothing")
	}
}

// A name that stands for two event types is told from one that is not known: aliases that
// differ in their case only, and the name written as neither.
func TestNameThatAliasesInAnotherCaseResolveDifferentlyIsAmbiguousAndNotUnknown(t *testing.T) {
	for alias, uri := range map[string]string{"TwiceNamed": "urn:test:twice:one", "TWICENAMED": "urn:test:twice:two"} {
		if err := RegisterAlias(alias, uri); err != nil {
			t.Fatal(err)
		}
	}
	if !IsAmbiguousName("twicenamed") || IsAmbiguousName("TwiceNamed") || IsAmbiguousName("NeverNamed") ||
		IsAmbiguousName("urn:test:twice:one") {
		t.Fatal("ambiguous is a name in a third case only")
	}
	if _, err := ResolveAll([]string{"twicenamed"}); err == nil || !strings.Contains(err.Error(), `"twicenamed" stands for more than one event type`) {
		t.Fatalf("%v", err)
	}
	if _, err := ResolveAll([]string{"NeverNamed"}); err == nil || !strings.Contains(err.Error(), "is no event type") {
		t.Fatalf("%v", err)
	}
}
