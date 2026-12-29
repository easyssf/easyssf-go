package ssf_test

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/easyssf/easyssf-go/ssf"
)

// SsfTransmitterMetadataTests

func TestDocumentThatIsNoMetadataIsRefusedOrNoMetadata(t *testing.T) {
	// SSF 1.0, section 7.1: the issuer is required
	for name, claims := range map[string]ssf.Claims{
		"no issuer":              {},
		"issuer of another type": {"issuer": 7},
		"jwks_uri that is none":  {"issuer": "https://tr.example", "jwks_uri": "not a uri"},
		"no document":            nil,
	} {
		if metadata, err := ssf.ParseTransmitterMetadata(claims); err == nil || metadata != nil {
			t.Fatal(name)
		}
		if ssf.TransmitterMetadataFrom(claims) != nil {
			t.Fatal(name)
		}
	}
	if _, err := ssf.NewTransmitterMetadataBuilder("").Build(); err == nil {
		t.Fatal("metadata has an issuer")
	}
}

func TestVersionEasyssfDoesNotKnowIsNoVersionAndStaysReadable(t *testing.T) {
	metadata := ssf.NewTransmitterMetadata("https://tr.example", nil, ssf.Claims{"spec_version": "2_0"})
	if metadata.Version() != "" || metadata.SpecVersion() != "2_0" || ssf.VersionFrom("1_0-id1") != "" {
		t.Fatalf("%q", metadata.Version())
	}
}

func TestTransmitterThatNamesNoVersionImplementsTheFirstDraft(t *testing.T) {
	// SSF 1.0, section 7.1
	metadata := ssf.NewTransmitterMetadata("https://tr.example", nil, nil)
	if metadata.SpecVersion() != "" || metadata.Version() != ssf.Version1_0ID1 {
		t.Fatalf("%q", metadata.Version())
	}
}

func TestVersionIsTheFinalSpecificationOrAnImplementersDraft(t *testing.T) {
	if ssf.VersionFrom("1_0") != ssf.Version1_0 || ssf.Version1_0.String() != "1_0" || ssf.Version1_0.IsDraft() ||
		ssf.VersionFrom("1_0-ID3") != ssf.Version1_0ID3 || !ssf.Version1_0ID1.IsDraft() {
		t.Fatal("versions")
	}
	if ssf.NewTransmitterMetadata("https://tr.example", nil, ssf.Claims{"spec_version": "1_0-ID2"}).Version() != ssf.Version1_0ID2 {
		t.Fatal("the second draft")
	}
	// in the order they were published
	if !reflect.DeepEqual(ssf.Versions, []ssf.Version{"1_0-ID1", "1_0-ID2", "1_0-ID3", "1_0"}) ||
		ssf.SpecVersion1_0 != string(ssf.Version1_0) { //nolint:staticcheck // SA1019: the deprecated constant is what is compared
		t.Fatalf("%v", ssf.Versions)
	}
}

func TestMetadataIsReadBackFromItsMembers(t *testing.T) {
	claims := ssf.Claims{"issuer": "https://tr.example", "jwks_uri": "https://tr.example/jwks", "spec_version": "1_0"}
	metadata, err := ssf.ParseTransmitterMetadata(claims)
	if err != nil || metadata.Issuer() != "https://tr.example" || metadata.JWKSURI().String() != "https://tr.example/jwks" ||
		!reflect.DeepEqual(metadata.Claims(), claims) || metadata.Version() != ssf.Version1_0 {
		t.Fatalf("%v %v", metadata, err)
	}
	if without := ssf.TransmitterMetadataFrom(ssf.Claims{"issuer": "https://tr.example"}); without == nil || without.JWKSURI() != nil {
		t.Fatal("no jwks_uri")
	}
}

func TestBuilderWritesEveryMemberOnceAndReadsBackAsItWasBuilt(t *testing.T) {
	metadata, err := ssf.NewTransmitterMetadataBuilder("https://tr.example").
		SpecVersion(ssf.Version1_0).
		JWKSURI(mustURL("https://tr.example/jwks")).
		DeliveryMethodsSupported(ssf.Push, ssf.Poll).
		ConfigurationEndpoint(mustURL("https://tr.example/streams")).
		StatusEndpoint(mustURL("https://tr.example/status")).
		AddSubjectEndpoint(mustURL("https://tr.example/subjects:add")).
		RemoveSubjectEndpoint(mustURL("https://tr.example/subjects:remove")).
		VerificationEndpoint(mustURL("https://tr.example/verify")).
		CriticalSubjectMembers("tenant").
		AuthorizationSchemes("urn:ietf:rfc:6749").
		DefaultSubjects("NONE").
		Claim("x_vendor", "easyssf").
		Claim("issuer", "https://other.example").
		Build()
	if err != nil {
		t.Fatal(err)
	}
	// SSF 1.0, section 7.1, and what was added to it
	if !sameKeys(metadata.Claims(), "spec_version", "issuer", "jwks_uri", "delivery_methods_supported", "configuration_endpoint",
		"status_endpoint", "add_subject_endpoint", "remove_subject_endpoint", "verification_endpoint", "critical_subject_members",
		"authorization_schemes", "default_subjects", "x_vendor") {
		t.Fatalf("%v", keys(metadata.Claims()))
	}
	if metadata.Issuer() != "https://tr.example" || metadata.Claims()["issuer"] != "https://tr.example" ||
		metadata.JWKSURI().String() != "https://tr.example/jwks" || metadata.Claims()["jwks_uri"] != "https://tr.example/jwks" {
		t.Fatalf("%v", metadata.Claims())
	}
	if !reflect.DeepEqual(metadata.DeliveryMethodsSupported(), []string{"urn:ietf:rfc:8935", "urn:ietf:rfc:8936"}) ||
		len(metadata.AuthorizationSchemes()) != 1 || metadata.AuthorizationSchemes()[0]["spec_urn"] != "urn:ietf:rfc:6749" ||
		metadata.Version() != ssf.Version1_0 || metadata.StatusEndpoint().String() != "https://tr.example/status" ||
		!reflect.DeepEqual(metadata.CriticalSubjectMembers(), []string{"tenant"}) || metadata.DefaultSubjects() != "NONE" ||
		!metadata.SupportsDeliveryMethod(ssf.Poll) {
		t.Fatalf("%v", metadata.Claims())
	}
	// what was written is what is read, also through JSON
	encoded, err := json.Marshal(metadata.Claims())
	if err != nil {
		t.Fatal(err)
	}
	decoded, _ := ssf.ParseClaims(encoded)
	read, err := ssf.ParseTransmitterMetadata(decoded)
	if err != nil || read.Issuer() != metadata.Issuer() || read.JWKSURI().String() != metadata.JWKSURI().String() ||
		read.VerificationEndpoint().String() != "https://tr.example/verify" ||
		!reflect.DeepEqual(read.DeliveryMethodsSupported(), metadata.DeliveryMethodsSupported()) {
		t.Fatalf("%s %v", encoded, err)
	}
	// what is not set is not written
	if minimal := ssf.NewTransmitterMetadataBuilder("https://tr.example").DefaultSubjects("").JWKSURI(nil).MustBuild(); !sameKeys(minimal.Claims(), "issuer") {
		t.Fatalf("%v", minimal.Claims())
	}
}
