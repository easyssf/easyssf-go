package ssf_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/ssf/eventtypes"
)

// SsfSettingsTests

func TestAppliesFamiliesAndAliasesAndDoesSoAgainWithoutHarm(t *testing.T) {
	settings := ssf.Settings{
		EventFamilies: map[string]string{"settings-acme": "https://settings.acme.example/events/"},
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
	err := ssf.Settings{EventFamilies: map[string]string{"settings-mine": eventtypes.CAEP.Namespace()}}.Apply()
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
		EventFamilies: map[string]string{"settings-clash": "https://settings.clash.example/events/"},
	}.Apply()
	assertSettingRefused(t, err, ssf.SettingEventAlias, "settings-clash", "https://settings.clash.example/events/one")
}

func TestSettingsAreReadFromAConfiguration(t *testing.T) {
	var settings ssf.Settings
	document := `{"event-families": {"settings-read": "urn:settings:read:"}, "event-aliases": {"SettingsRead": "urn:settings:read:one"}}`
	if err := json.Unmarshal([]byte(document), &settings); err != nil {
		t.Fatal(err)
	}
	if settings.EventFamilies["settings-read"] != "urn:settings:read:" || settings.EventAliases["SettingsRead"] != "urn:settings:read:one" {
		t.Fatalf("%+v", settings)
	}
	if err := (ssf.Settings{}).Apply(); err != nil {
		t.Fatal(err)
	}
}
