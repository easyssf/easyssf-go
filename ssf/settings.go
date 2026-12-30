package ssf

import (
	"fmt"
	"sort"

	"github.com/easyssf/easyssf-go/ssf/eventtypes"
)

// Settings are what an application settles once for all of easyssf in it, for its receiver
// and its transmitter alike: so far the event types of its own, their families
// (eventtypes.RegisterFamily) and aliases (eventtypes.RegisterAlias); SsfSettings in Java.
//
// An application reads them from its configuration where it is not the one of a receiver or
// of a transmitter, at easyssf, next to easyssf.receiver, and applies them before anything
// resolves an event type or reads a setting that names a family, receiver.New for instance.
// Applying them twice, for the receiver and for the transmitter of one application, is the
// same as applying them once.
type Settings struct {
	// EventFamilies are the families of event types of the application, or of a profile that
	// is still a draft, by the name they are referred to with: what the URIs of their event
	// types begin with, ending in / or :. A family that is named here can be named where caep
	// or risc can, in the event-max-age of a receiver for instance.
	EventFamilies map[string]string `json:"event-families" yaml:"event-families" mapstructure:"event-families"`
	// EventAliases are aliases for event type URIs, AcmeLogin =
	// https://events.acme.example/login for instance, usable wherever an event type is named,
	// by the receiver and by the transmitter. They add to the built-in aliases and cannot
	// redefine one.
	EventAliases map[string]string `json:"event-aliases" yaml:"event-aliases" mapstructure:"event-aliases"`
}

// Setting is a setting of Settings that can be wrong. An application maps each onto the name
// the setting has in its configuration; String is that name in kebab-case.
type Setting int

const (
	// SettingEventFamily is a family of event types, by its name.
	SettingEventFamily Setting = iota + 1
	// SettingEventAlias is an alias of an event type.
	SettingEventAlias
)

// String is the setting as a configuration names it: event-families or event-aliases.
func (s Setting) String() string {
	switch s {
	case SettingEventFamily:
		return "event-families"
	case SettingEventAlias:
		return "event-aliases"
	}
	return "unknown"
}

// SettingsError says that a setting of Settings cannot be: it names the setting and its
// entry, so that an application can say it with the name the setting has in its configuration
// (SsfSettingsException in Java). Found with errors.As.
type SettingsError struct {
	// Setting is the setting that is wrong.
	Setting Setting
	// Name says which entry of the setting is wrong: the name of the family, the alias.
	Name string
	// Value is the value that was refused: the namespace of the family, the URI of the alias.
	Value string
	// Err says why.
	Err error
}

// Error implements error.
func (e *SettingsError) Error() string {
	return fmt.Sprintf("%s.%s: %v (value: %s)", e.Setting, e.Name, e.Err, e.Value)
}

// Unwrap is why the setting was refused.
func (e *SettingsError) Unwrap() error { return e.Err }

// Apply makes the settings those of the application: it registers the families, then the
// aliases, each by name. What is registered with the same value already is left as it is. It
// fails with a *SettingsError for the first setting that is refused, a family with the name
// or the namespace of another or an alias that is taken for instance; what came before it
// stays registered.
func (s Settings) Apply() error {
	for _, name := range sortedNames(s.EventFamilies) {
		if _, err := eventtypes.RegisterFamily(name, s.EventFamilies[name]); err != nil {
			return &SettingsError{Setting: SettingEventFamily, Name: name, Value: s.EventFamilies[name], Err: err}
		}
	}
	for _, alias := range sortedNames(s.EventAliases) {
		if err := eventtypes.RegisterAlias(alias, s.EventAliases[alias]); err != nil {
			return &SettingsError{Setting: SettingEventAlias, Name: alias, Value: s.EventAliases[alias], Err: err}
		}
	}
	return nil
}

func sortedNames(entries map[string]string) []string {
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
