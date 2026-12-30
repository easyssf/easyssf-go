package ssf

import (
	"encoding/json"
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
	// is still a draft, by the name they are referred to with. A family that is named here can
	// be named where caep or risc can: in the event-max-age of a receiver, and for all its
	// event types where several are listed, in the events-requested of a stream and the
	// events-supported of a transmitter.
	EventFamilies map[string]EventFamily `json:"event-families" yaml:"event-families" mapstructure:"event-families"`
	// EventAliases are aliases for event type URIs, AcmeLogin =
	// https://events.acme.example/login for instance, usable wherever an event type is named,
	// by the receiver and by the transmitter. They add to the built-in aliases and cannot
	// redefine one.
	EventAliases map[string]string `json:"event-aliases" yaml:"event-aliases" mapstructure:"event-aliases"`
}

// EventFamily is a family of event types of the application, an entry of
// Settings.EventFamilies. In a configuration it is an object with namespace and event-types, or
// the namespace alone as a string:
//
//	"event-families": {
//	  "wise": {"namespace": "https://schemas.openid.net/secevent/wise/event-type/",
//	           "event-types": ["workload-disabled", "credential-revoked"]},
//	  "acme": "https://events.acme.example/"
//	}
type EventFamily struct {
	// Namespace is what the URIs of the event types of the family begin with, ending in / or :.
	Namespace string `json:"namespace" yaml:"namespace" mapstructure:"namespace"`
	// EventTypes are the names of its event types, as they end their URIs: workload-disabled.
	// Each gets the alias eventtypes.Family.AliasOf makes of it, WiseWorkloadDisabled.
	EventTypes []string `json:"event-types,omitempty" yaml:"event-types,omitempty" mapstructure:"event-types"`
}

// UnmarshalText reads the namespace alone, a family that names no event types: what YAML and
// mapstructure bind a string with.
func (f *EventFamily) UnmarshalText(text []byte) error {
	*f = EventFamily{Namespace: string(text)}
	return nil
}

// UnmarshalJSON reads an object with namespace and event-types, or the namespace alone as a
// string.
func (f *EventFamily) UnmarshalJSON(data []byte) error {
	var namespace string
	if json.Unmarshal(data, &namespace) == nil {
		*f = EventFamily{Namespace: namespace}
		return nil
	}
	type members EventFamily
	var read members
	if err := json.Unmarshal(data, &read); err != nil {
		return err
	}
	*f = EventFamily(read)
	return nil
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
	// Value is the value that was refused: the namespace of the family or the one of its event
	// types that was refused, the URI of the alias.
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

// Apply makes the settings those of the application: it registers the families, each with its
// event types, then the aliases, each by name. What is registered with the same value already is left as it is. It
// fails with a *SettingsError for the first setting that is refused, a family with the name
// or the namespace of another or an alias that is taken for instance; what came before it
// stays registered.
func (s Settings) Apply() error {
	for _, name := range sortedNames(s.EventFamilies) {
		family := s.EventFamilies[name]
		registered, err := eventtypes.RegisterFamily(name, family.Namespace)
		if err != nil {
			return &SettingsError{Setting: SettingEventFamily, Name: name, Value: family.Namespace, Err: err}
		}
		for _, eventType := range family.EventTypes {
			// the entry is the family, what was refused is one of its event types
			if err := registered.RegisterEventTypes(eventType); err != nil {
				return &SettingsError{Setting: SettingEventFamily, Name: name, Value: eventType, Err: err}
			}
		}
	}
	for _, alias := range sortedNames(s.EventAliases) {
		if err := eventtypes.RegisterAlias(alias, s.EventAliases[alias]); err != nil {
			return &SettingsError{Setting: SettingEventAlias, Name: alias, Value: s.EventAliases[alias], Err: err}
		}
	}
	return nil
}

func sortedNames[V any](entries map[string]V) []string {
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
