package ssf_test

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/ssf/caep"
	"github.com/easyssf/easyssf-go/ssf/eventtypes"
	"github.com/easyssf/easyssf-go/ssf/risc"
)

// SsfEventTests, SsfEventTokenTests

const customEvent = "https://events.acme.example/door-opened"

func setClaims() ssf.Claims {
	return ssf.Claims{
		"iss":    "https://transmitter.example",
		"jti":    "jti-1",
		"iat":    json.Number("1798000000"),
		"aud":    "https://receiver.example",
		"txn":    "txn-1",
		"sub_id": ssf.Email("user@example.com"),
		"events": ssf.Claims{eventtypes.CaepSessionRevoked: ssf.Claims{"event_timestamp": json.Number("1798000000")}},
	}
}

func TestClaimsWithoutWhatASETHasToHaveAreRefused(t *testing.T) {
	// RFC 8417, section 2.2
	for _, required := range []string{"iss", "jti", "iat", "events"} {
		missing := setClaims()
		delete(missing, required)
		if token, err := ssf.ParseEventToken(missing); err == nil || token != nil {
			t.Fatalf("without %s", required)
		}
	}
	for name, change := range map[string]func(ssf.Claims){
		"no event":            func(claims ssf.Claims) { claims["events"] = ssf.Claims{} },
		"iat as text":         func(claims ssf.Claims) { claims["iat"] = "2026-12-26T10:00:00Z" },
		"blank jti":           func(claims ssf.Claims) { claims["jti"] = " " },
		"blank iss":           func(claims ssf.Claims) { claims["iss"] = "" },
		"audience of numbers": func(claims ssf.Claims) { claims["aud"] = []any{1, 2} },
		"audience as number":  func(claims ssf.Claims) { claims["aud"] = 1 },
	} {
		claims := setClaims()
		change(claims)
		if _, err := ssf.ParseEventToken(claims); err == nil {
			t.Fatal(name)
		}
	}
	if _, err := ssf.ParseEventToken(nil); err == nil {
		t.Fatal("no claims")
	}
}

func TestStreamEventIsOneOfTheTwoAboutAStream(t *testing.T) {
	if ssf.StreamEventOf(eventtypes.CaepSessionRevoked, nil) != nil || ssf.StreamUpdatedEvent("", "why") != nil {
		t.Fatal("no stream event")
	}
	if ssf.NewGenericEvent("", nil) != nil {
		t.Fatal("an event has a type")
	}
	if _, err := ssf.NewSET("https://transmitter.example").AddEvent(ssf.StreamUpdatedEvent("", "why")).Claims(); err == nil {
		t.Fatal("no event to add")
	}
	if _, err := ssf.NewSET("https://transmitter.example").AddEvent(nil).Claims(); err == nil {
		t.Fatal("no event to add")
	}
}

func TestInitiatingEntityThatCaepDoesNotKnowIsNoneButStaysReadable(t *testing.T) {
	event := caep.Of("CaepSessionRevoked", ssf.Claims{"initiating_entity": "robot"})
	if event.Initiator() != "" || event.InitiatingEntity() != "robot" {
		t.Fatalf("%v", event.Payload())
	}
	if caep.Of("CaepSessionRevoked", ssf.Claims{"initiating_entity": 1}).Initiator() != "" ||
		caep.Of("CaepSessionRevoked", nil).Initiator() != "" || ssf.InitiatorOf(nil) != "" {
		t.Fatal("no initiator")
	}
	if ssf.InitiatingEntityFrom(nil) != "" || ssf.InitiatingEntityFrom("ADMIN") != "" || ssf.InitiatingEntityFrom("system") != ssf.InitiatingEntitySystem {
		t.Fatal("the values are the ones of CAEP, as it writes them")
	}
}

func TestComponentsAreWhatTheClaimsSay(t *testing.T) {
	claims := setClaims()
	token, err := ssf.ParseEventToken(claims)
	if err != nil {
		t.Fatal(err)
	}
	if token.Issuer() != "https://transmitter.example" || token.JTI() != "jti-1" || !token.IssuedAt().Equal(time.Unix(1798000000, 0)) ||
		token.Txn() != "txn-1" || token.SubjectID()["format"] != "email" || len(token.Events()) != 1 ||
		token.Events()[eventtypes.CaepSessionRevoked] == nil || !reflect.DeepEqual(token.Claims(), claims) {
		t.Fatalf("%v", token)
	}
	// RFC 7519, section 4.1.3: one audience may be a string
	if !reflect.DeepEqual(token.Audience(), []string{"https://receiver.example"}) {
		t.Fatalf("%v", token.Audience())
	}
	if token.IdempotencyKey() != "https://transmitter.example::jti-1" {
		t.Fatal(token.IdempotencyKey())
	}
}

func TestWhatMayBeAbsentIsReadAsAbsent(t *testing.T) {
	claims := setClaims()
	delete(claims, "aud")
	delete(claims, "txn")
	delete(claims, "sub_id")
	claims["iat"] = 1798000000.75
	token, err := ssf.ParseEventToken(claims)
	// no subject, as for a SET of the drafts whose subject is in the event
	if err != nil || len(token.Audience()) != 0 || token.Txn() != "" || token.SubjectID() != nil || token.IssuedAtSeconds() != 1798000000 {
		t.Fatalf("%v %v", token, err)
	}
	claims["aud"] = []any{"a", "b"}
	claims["sub_id"] = "not-an-object"
	claims["txn"] = 7
	claims["iat"] = json.Number("1798000000.75")
	lenient, err := ssf.ParseEventToken(claims)
	if err != nil || !reflect.DeepEqual(lenient.Audience(), []string{"a", "b"}) || lenient.SubjectID() != nil || lenient.Txn() != "" ||
		lenient.IssuedAtSeconds() != 1798000000 {
		t.Fatalf("%v %v", lenient, err)
	}
}

func TestClaimsOfABuiltSETAreASET(t *testing.T) {
	claims := ssf.NewSET("https://transmitter.example").Audience("a", "b").Subject(ssf.Email("user@example.com")).
		AddEvent(caep.NewEvent("CaepSessionRevoked").InitiatingEntity(ssf.InitiatingEntityAdmin).MustEvent()).
		AddEvent(ssf.NewGenericEvent(customEvent, ssf.Claims{"door": "front"})).MustClaims()
	token, err := ssf.ParseEventToken(claims)
	if err != nil || !reflect.DeepEqual(token.Audience(), []string{"a", "b"}) || len(token.Events()) != 2 ||
		ssf.SubjectFrom(token.SubjectID()).Email() != "user@example.com" {
		t.Fatalf("%v %v", claims, err)
	}
	if events := caep.InToken(token); len(events) != 1 || events[0].Initiator() != ssf.InitiatingEntityAdmin {
		t.Fatalf("%v", events)
	}
}

func TestEveryFamilyIsAnEventWithTypeAliasAndPayload(t *testing.T) {
	events := []ssf.Event{
		caep.Of("CaepSessionRevoked", ssf.Claims{"initiating_entity": "admin"}),
		risc.Of("RiscAccountDisabled", ssf.Claims{"reason": "hijacking", "initiating_entity": "policy"}),
		ssf.VerificationEvent("state-1"),
		ssf.NewGenericEvent(customEvent, ssf.Claims{"door": "front"}),
	}
	types, aliases := make([]string, 0, len(events)), make([]string, 0, len(events))
	initiators := make([]ssf.InitiatingEntity, 0, len(events))
	for _, event := range events {
		types = append(types, event.EventType())
		aliases = append(aliases, ssf.EventAlias(event))
		initiators = append(initiators, ssf.InitiatorOf(event))
	}
	if !reflect.DeepEqual(types, []string{eventtypes.CaepSessionRevoked, eventtypes.RiscAccountDisabled, eventtypes.SSFStreamVerification, customEvent}) {
		t.Fatalf("%v", types)
	}
	// a type nobody registered has no alias
	if !reflect.DeepEqual(aliases, []string{"CaepSessionRevoked", "RiscAccountDisabled", "SsfStreamVerification", ""}) {
		t.Fatalf("%v", aliases)
	}
	if !reflect.DeepEqual(initiators, []ssf.InitiatingEntity{ssf.InitiatingEntityAdmin, ssf.InitiatingEntityPolicy, "", ""}) {
		t.Fatalf("%v", initiators)
	}
	if events[3].Payload()["door"] != "front" || ssf.InitiatingEntitySystem.String() != "system" || ssf.EventAlias(nil) != "" {
		t.Fatal("payload")
	}
}

func TestStreamEventsHaveWhatTheSpecificationGivesThem(t *testing.T) {
	verification := ssf.VerificationEvent("state-1")
	if !verification.IsVerification() || verification.IsUpdated() || verification.State() != "state-1" ||
		!reflect.DeepEqual(verification.Payload(), ssf.Claims{"state": "state-1"}) || verification.Alias() != "SsfStreamVerification" {
		t.Fatalf("%v", verification.Payload())
	}
	// a verification nobody asked for has no state
	if len(ssf.VerificationEvent("").Payload()) != 0 {
		t.Fatal("no state")
	}
	updated := ssf.StreamUpdatedEvent(ssf.StreamPaused, "maintenance")
	if !updated.IsUpdated() || updated.EventType() != eventtypes.SSFStreamUpdated || updated.Status() != "paused" ||
		updated.Reason() != "maintenance" || updated.Initiator() != "" {
		t.Fatalf("%v", updated.Payload())
	}
	if !sameKeys(ssf.StreamUpdatedEvent("enabled", "").Payload(), "status") {
		t.Fatal("no reason")
	}
	if byAlias := ssf.StreamEventOf("SsfStreamUpdated", nil); byAlias == nil || !byAlias.IsUpdated() || byAlias.Status() != "" {
		t.Fatal("by alias")
	}
}

func TestEventsOfASETAreReadByFamilyOrAllOfThem(t *testing.T) {
	claims := setClaims()
	claims["events"] = ssf.Claims{
		eventtypes.SSFStreamVerification: ssf.Claims{"state": "state-1"},
		customEvent:                      ssf.Claims{"door": "front"},
		eventtypes.CaepSessionRevoked:    "not an object",
	}
	token, err := ssf.ParseEventToken(claims)
	if err != nil {
		t.Fatal(err)
	}
	if events := ssf.StreamEventsIn(token); len(events) != 1 || events[0].State() != "state-1" {
		t.Fatalf("%v", events)
	}
	all := ssf.GenericEventsIn(token)
	types := make([]string, 0, len(all))
	for _, event := range all {
		types = append(types, event.EventType())
	}
	// in the order of their event type URIs, as a map has none
	if !reflect.DeepEqual(types, []string{customEvent, eventtypes.CaepSessionRevoked, eventtypes.SSFStreamVerification}) {
		t.Fatalf("%v", types)
	}
	// members that are no object are no members
	if len(all[1].Payload()) != 0 || all[0].Alias() != "" || all[1].Alias() != "CaepSessionRevoked" {
		t.Fatalf("%v", all[1].Payload())
	}
	if ssf.NewGenericEvent("CaepSessionRevoked", nil).EventType() != eventtypes.CaepSessionRevoked ||
		ssf.GenericEventsIn(nil) != nil || ssf.StreamEventsIn(nil) != nil {
		t.Fatal("an alias is resolved")
	}
}

func TestEventTimestampIsWrittenInSecondsAndReadBack(t *testing.T) {
	at := time.Unix(1798000000, 999_000_000)
	if read, ok := ssf.EventTimestamp(ssf.ToEventTimestamp(at)); !ok || !read.Equal(time.Unix(1798000000, 0)) {
		t.Fatalf("%v", read)
	}
}

func TestEventWithoutAModelIsBuiltMemberByMember(t *testing.T) {
	event, err := ssf.NewGenericEventBuilder("urn:example:built:thing-happened").
		EventTimestamp(time.Unix(1_700_000_000, 999_000_000)).
		InitiatingEntity(ssf.InitiatingEntityPolicy).
		ReasonAdmin("en", "Because").
		ReasonAdmin("de", "Darum").
		ReasonUser("en", "Sorry").
		Member("credential_type", "wit").
		Member("gone", "x").
		Member("gone", nil).
		Members(map[string]any{"severity": "high"}).
		Members(nil).
		Build()
	if err != nil {
		t.Fatal(err)
	}
	expected := ssf.Claims{"event_timestamp": int64(1_700_000_000), "initiating_entity": "policy",
		"reason_admin": map[string]any{"en": "Because", "de": "Darum"}, "reason_user": map[string]any{"en": "Sorry"},
		"credential_type": "wit", "severity": "high"}
	if event.EventType() != "urn:example:built:thing-happened" || !reflect.DeepEqual(event.Payload(), expected) {
		t.Fatalf("%s %v", event.EventType(), event.Payload())
	}
	if event.Initiator() != ssf.InitiatingEntityPolicy {
		t.Fatalf("%q", event.Initiator())
	}
	// by an alias as well
	if err := eventtypes.RegisterAlias("BuiltThingHappened", "urn:example:built:thing-happened"); err != nil {
		t.Fatal(err)
	}
	if ssf.NewGenericEventBuilder("BuiltThingHappened").MustBuild().EventType() != "urn:example:built:thing-happened" {
		t.Fatal("the event type of an alias")
	}
	// and what a builder refuses is an error of Build
	for name, builder := range map[string]*ssf.GenericEventBuilder{
		"no event type": ssf.NewGenericEventBuilder(" "),
		"no name":       ssf.NewGenericEventBuilder("urn:example:built:thing-happened").Member("", "x"),
		"no language":   ssf.NewGenericEventBuilder("urn:example:built:thing-happened").ReasonAdmin("", "Because"),
		"no reason":     ssf.NewGenericEventBuilder("urn:example:built:thing-happened").ReasonUser("en", " "),
	} {
		if built, err := builder.Build(); err == nil || built != nil {
			t.Errorf("%s: built", name)
		}
	}
}

func TestAddingALanguageKeepsTheReasonsOfTheCallerUnchanged(t *testing.T) {
	original := map[string]any{"en": "Hello"}
	texts := map[string]string{"en": "Done"}
	event := ssf.NewGenericEventBuilder("urn:example:localized").
		Members(map[string]any{"reason_user": original, "reason_admin": texts}).
		ReasonUser("fr", "Bonjour").
		ReasonAdmin("fr", "Fini").
		MustBuild()
	if len(original) != 1 || len(texts) != 1 {
		t.Fatalf("the maps of the caller: %v %v", original, texts)
	}
	if !reflect.DeepEqual(event.Payload()["reason_user"], map[string]any{"en": "Hello", "fr": "Bonjour"}) ||
		!reflect.DeepEqual(event.Payload()["reason_admin"], map[string]any{"en": "Done", "fr": "Fini"}) {
		t.Fatalf("%v", event.Payload())
	}
}
