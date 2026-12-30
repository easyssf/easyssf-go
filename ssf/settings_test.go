package ssf_test

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/ssf/eventtypes"
)

// SsfSettingsTests

func TestAppliesFamiliesAndAliasesAndDoesSoAgainWithoutHarm(t *testing.T) {
	settings := ssf.Settings{
		EventFamilies: map[string]ssf.EventFamily{"settings-acme": {Namespace: "https://settings.acme.example/events/"}},
		EventAliases:  map[string]string{"SettingsAcmeLogin": "https://settings.acme.example/events/login"},
	}
	for range 2 {
		if err := settings.Apply(); err != nil {
			t.Fatal(err)
		}
	}
	if family := eventtypes.FamilyNamed("settings-acme"); family == 0 || family != eventtypes.FamilyOf("SettingsAcmeLogin") {
		t.Fatalf("the family %v", family)
	}
	if eventtypes.Resolve("SettingsAcmeLogin") != "https://settings.acme.example/events/login" {
		t.Fatal("the alias")
	}
}

func assertSettingRefused(t *testing.T, err error, setting ssf.Setting, name, value string) ssf.SettingsError {
	t.Helper()
	var refused *ssf.SettingsError
	if !errors.As(err, &refused) {
		t.Fatalf("not refused as a setting: %v", err)
	}
	if refused.Setting != setting || refused.Name != name || refused.Value != value {
		t.Fatalf("%+v", refused)
	}
	// a copy, which is no error a caller would have to look at
	return *refused
}

func TestNamesTheFamilyThatIsRefused(t *testing.T) {
	err := ssf.Settings{EventFamilies: map[string]ssf.EventFamily{"settings-mine": {Namespace: eventtypes.CAEP.Namespace()}}}.Apply()
	refused := assertSettingRefused(t, err, ssf.SettingEventFamily, "settings-mine", eventtypes.CAEP.Namespace())
	// as the key of a configuration has it
	if !strings.Contains(refused.Error(), "CAEP") || !strings.HasPrefix(refused.Error(), "event-families.settings-mine: ") {
		t.Fatal(refused)
	}
	if eventtypes.FamilyNamed("settings-mine") != 0 {
		t.Fatal("the family is registered")
	}
}

func TestNamesTheAliasThatIsRefused(t *testing.T) {
	err := ssf.Settings{EventAliases: map[string]string{"CaepSessionRevoked": "https://settings.acme.example/events/other"}}.Apply()
	refused := assertSettingRefused(t, err, ssf.SettingEventAlias, "CaepSessionRevoked", "https://settings.acme.example/events/other")
	if !strings.HasPrefix(refused.Error(), "event-aliases.CaepSessionRevoked: ") {
		t.Fatal(refused)
	}
}

func TestRefusesAnAliasWithTheNameOfAFamilyOfTheSameSettings(t *testing.T) {
	// families first: an alias with the name of a family is refused
	err := ssf.Settings{
		EventAliases:  map[string]string{"settings-clash": "https://settings.clash.example/events/one"},
		EventFamilies: map[string]ssf.EventFamily{"settings-clash": {Namespace: "https://settings.clash.example/events/"}},
	}.Apply()
	assertSettingRefused(t, err, ssf.SettingEventAlias, "settings-clash", "https://settings.clash.example/events/one")
}

func TestSettingsAreReadFromAConfiguration(t *testing.T) {
	var settings ssf.Settings
	// the namespace alone, and a family with its event types
	document := `{"event-families": {"settings-read": "urn:settings:read:",
		"settings-typed": {"namespace": "urn:settings:typed:", "event-types": ["one", "two"]}},
		"event-aliases": {"SettingsRead": "urn:settings:read:one"}}`
	if err := json.Unmarshal([]byte(document), &settings); err != nil {
		t.Fatal(err)
	}
	read, typed := settings.EventFamilies["settings-read"], settings.EventFamilies["settings-typed"]
	if read.Namespace != "urn:settings:read:" || read.EventTypes != nil || settings.EventAliases["SettingsRead"] != "urn:settings:read:one" {
		t.Fatalf("%+v", settings)
	}
	if typed.Namespace != "urn:settings:typed:" || !reflect.DeepEqual(typed.EventTypes, []string{"one", "two"}) {
		t.Fatalf("%+v", typed)
	}
	// what binds a string with encoding.TextUnmarshaler, YAML and mapstructure, reads the
	// namespace alone as well
	var family ssf.EventFamily
	if err := family.UnmarshalText([]byte("urn:settings:text:")); err != nil || family.Namespace != "urn:settings:text:" {
		t.Fatalf("%+v %v", family, err)
	}
	if json.Unmarshal([]byte(`{"event-families": {"settings-number": 5}}`), &settings) == nil {
		t.Fatal("a family that is a number is read")
	}
	if err := (ssf.Settings{}).Apply(); err != nil {
		t.Fatal(err)
	}
}

func TestFamilyIsRegisteredWithItsEventTypesAndTheirAliases(t *testing.T) {
	settings := ssf.Settings{EventFamilies: map[string]ssf.EventFamily{
		"settings-fleet": {Namespace: "urn:settings:fleet:", EventTypes: []string{"parked", "moved"}}}}
	for range 2 {
		if err := settings.Apply(); err != nil {
			t.Fatal(err)
		}
	}
	if eventtypes.Resolve("SettingsFleetParked") != "urn:settings:fleet:parked" {
		t.Fatal("the alias of an event type of the family")
	}
	resolved, err := eventtypes.ResolveAll([]string{"settings-fleet"})
	if err != nil || !reflect.DeepEqual(resolved, []string{"urn:settings:fleet:moved", "urn:settings:fleet:parked"}) {
		t.Fatalf("%v %v", resolved, err)
	}
}

func TestNamesTheFamilyAndTheEventTypeOfItThatIsRefused(t *testing.T) {
	err := ssf.Settings{EventFamilies: map[string]ssf.EventFamily{
		"settings-refused": {Namespace: "urn:settings:refused:", EventTypes: []string{"fine", "not fine"}}}}.Apply()
	// the entry is the family, what was refused is one of its event types
	refused := assertSettingRefused(t, err, ssf.SettingEventFamily, "settings-refused", "not fine")
	if !strings.Contains(refused.Error(), "event-families.settings-refused") {
		t.Fatalf("%v", refused.Error())
	}
	// what came before it stays registered
	if eventtypes.Resolve("SettingsRefusedFine") != "urn:settings:refused:fine" {
		t.Fatal("the event type before the one that was refused")
	}
}

func TestRefusesAnEventTypeOfAFamilyWhoseAliasIsTaken(t *testing.T) {
	// its event type "revoked" would be CaepSessionRevoked, which CAEP has
	err := ssf.Settings{EventFamilies: map[string]ssf.EventFamily{
		"caep-session": {Namespace: "urn:acme:caep-session:", EventTypes: []string{"revoked"}}}}.Apply()
	refused := assertSettingRefused(t, err, ssf.SettingEventFamily, "caep-session", "revoked")
	if !strings.Contains(refused.Error(), "event-families.caep-session") || !strings.Contains(refused.Error(), "CaepSessionRevoked") {
		t.Fatalf("%v", refused.Error())
	}
}
