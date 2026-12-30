package main

import "github.com/easyssf/easyssf-go/ssf/eventtypes"

// scope is what an event is about, which is the subject of its SET.
type scope int

const (
	// workload: a workload, by its Workload Identifier (WISE, "URI Format")
	workload scope = iota
	// trustDomain: the trust domain as a whole, by its origin (WISE, "Trust Domain Subject")
	trustDomain
)

// wiseEventType is an event type of the OpenID WISE profile (draft) with what it is about and
// the members its payload has to have. easyssf has no such list, as the profile is a draft:
// this one is the application's, next to the family in config.json, and the two are what
// changes when the draft does.
//
// Every event has an event_timestamp as well (WISE, "Common Mandatory Claims"), which the
// routes add.
type wiseEventType struct {
	// name is the name of the event type in the profile, workload-disabled, which is the end
	// of its URI.
	name  string
	scope scope
	// required are the members the payload has to have, besides event_timestamp.
	required []string
}

var wiseEventTypes = []wiseEventType{
	// Workload credential lifecycle
	{"credential-issued", workload, []string{"credential_type"}},
	{"credential-rotated", workload, []string{"credential_type"}},
	{"credential-revoked", workload, []string{"credential_type"}},
	{"credential-compromised", workload, []string{"credential_type"}},
	{"credential-renewal-failure", workload, []string{"credential_type"}},
	// Workload lifecycle
	{"workload-disabled", workload, nil},
	{"workload-enabled", workload, nil},
	{"workload-degraded", workload, []string{"trust_level"}},
	{"workload-restored", workload, nil},
	{"workload-purged", workload, nil},
	// Trust and federation, about the trust domain as a whole
	{"trust-anchor-added", trustDomain, []string{"anchor_type", "trust_domain"}},
	{"trust-anchor-rotated", trustDomain, []string{"anchor_type", "trust_domain"}},
	{"trust-anchor-revoked", trustDomain, []string{"anchor_type", "trust_domain"}},
	{"trust-domain-federation-established", trustDomain, []string{"trust_domain"}},
	{"trust-domain-federation-updated", trustDomain, []string{"trust_domain"}},
	{"trust-domain-federation-revoked", trustDomain, []string{"trust_domain"}},
	// Policy and posture evaluation; the policies are about the trust domain
	{"issuance-policy-changed", trustDomain, nil},
	{"posture-evaluation-policy-changed", trustDomain, nil},
	{"validation-policy-changed", trustDomain, nil},
	{"posture-evaluation-failed", workload, nil},
	{"posture-evaluation-succeeded", workload, nil},
	// Runtime posture
	{"workload-baseline-changed", workload, nil},
	{"workload-compromised", workload, nil},
	{"anomalous-behavior-detected", workload, nil},
	// Supply chain
	{"workload-provenance-changed", workload, []string{"change_type"}},
	{"workload-vulnerability-status-changed", workload, []string{"vulnerability_id", "status"}},
}

// alias is the alias the event type has as one of the family wise of config.json:
// WiseWorkloadDisabled.
func (t wiseEventType) alias() string {
	alias, _ := eventtypes.FamilyNamed("wise").AliasOf(t.name)
	return alias
}

// wiseEventTypeNamed is the event type of that name in the profile; false if the profile has
// none.
func wiseEventTypeNamed(name string) (wiseEventType, bool) {
	for _, eventType := range wiseEventTypes {
		if eventType.name == name {
			return eventType, true
		}
	}
	return wiseEventType{}, false
}
