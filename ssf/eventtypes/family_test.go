package eventtypes

import (
	"reflect"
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

func TestEventTypesOfWISEAreAFamilyWithoutConstants(t *testing.T) {
	credentialCompromised := "https://schemas.openid.net/secevent/wise/event-type/credential-compromised"
	if FamilyOf(credentialCompromised) != WISE || WISE.Namespace() != "https://schemas.openid.net/secevent/wise/event-type/" ||
		WISE.String() != "WISE" {
		t.Fatal("the family of WISE")
	}
	// a draft: no constants and no aliases yet, and nothing a stream is asked for by default
	if OfFamily(WISE) != nil {
		t.Fatalf("%v", OfFamily(WISE))
	}
	for _, eventType := range Deliverable() {
		if FamilyOf(eventType) == WISE {
			t.Fatal(eventType)
		}
	}
	if FamilyNamed("wise") != WISE || FamilyNamed("CAEP") != CAEP || FamilyNamed("Scim") != SCIM || FamilyNamed("other") != 0 ||
		FamilyNamed("") != 0 {
		t.Fatal("families by their names")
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
