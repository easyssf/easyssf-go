package caep_test

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/ssf/caep"
	"github.com/easyssf/easyssf-go/ssf/eventtypes"
)

func TestBuilderRefusesAnEventTypeThatIsNoCaepEvent(t *testing.T) {
	// Of answers nil for it, which a publisher finds out late
	if caep.Of("RiscAccountDisabled", nil) != nil {
		t.Fatal("not a CAEP event")
	}
	if _, err := caep.NewEvent("RiscAccountDisabled").Event(); err == nil || !strings.Contains(err.Error(), "not a CAEP event type") {
		t.Fatalf("%v", err)
	}
	for _, eventType := range []string{"CaepSessionRevokd", ""} {
		if event, err := caep.NewEvent(eventType).Event(); err == nil || event != nil {
			t.Fatalf("%q", eventType)
		}
	}
	// a payload alone names no event
	if _, err := caep.NewPayload().CredentialType("password").Event(); err == nil {
		t.Fatal("a payload is no event")
	}
}

func TestBuiltEventIsReadBackByTheAccessorsOfTheSameName(t *testing.T) {
	occurred := time.Unix(1798000000, 0)
	event, err := caep.NewEvent("CaepCredentialChange").
		EventTimestamp(occurred).
		InitiatingEntity(ssf.InitiatingEntityAdmin).
		ReasonAdmin("en", "Password reset by the service desk").
		ReasonAdmin("de", "Passwort vom Service Desk zurueckgesetzt").
		ReasonUser("en", "Your password was reset").
		CredentialType("password").
		ChangeType("update").
		FriendlyName("Main password").
		X509Issuer("left out").X509Issuer("").
		Claim("x_ticket", "INC-1").
		Claim("left_out", nil).
		Event()
	if err != nil {
		t.Fatal(err)
	}
	if event.EventType() != eventtypes.CaepCredentialChange || event.Kind() != caep.CredentialChange || event.Alias() != "CaepCredentialChange" {
		t.Fatalf("%v", event)
	}
	// CAEP 1.0, section 2: seconds since the epoch, and a reason per language
	payload := event.Payload()
	if _, leftOut := payload["left_out"]; leftOut || payload["event_timestamp"] != int64(1798000000) ||
		payload["initiating_entity"] != "admin" || payload["x_ticket"] != "INC-1" || payload["x509_issuer"] != nil {
		t.Fatalf("%v", payload)
	}
	if at, ok := event.EventTimestamp(); !ok || !at.Equal(occurred) || event.InitiatingEntity() != "admin" ||
		event.Initiator() != ssf.InitiatingEntityAdmin || len(event.ReasonAdmin()) != 2 || event.ReasonAdmin()["de"] == "" ||
		event.ReasonUser()["en"] != "Your password was reset" || event.CredentialType() != "password" ||
		event.ChangeType() != "update" || event.FriendlyName() != "Main password" {
		t.Fatalf("%v", payload)
	}

	session := caep.NewEvent(eventtypes.CaepSessionEstablished).ACR("urn:mfa").AMR("pwd", "otp").FPUA("fingerprint").ExtID("ext-1").MustEvent()
	if session.ACR() != "urn:mfa" || !reflect.DeepEqual(session.AMR(), []string{"pwd", "otp"}) || session.FPUA() != "fingerprint" || session.ExtID() != "ext-1" {
		t.Fatalf("%v", session.Payload())
	}
	levels := caep.NewEvent("CaepAssuranceLevelChange").Namespace("NIST-AAL").CurrentLevel("nist-aal2").PreviousLevel("nist-aal1").
		ChangeDirection("increase").MustEvent()
	if levels.Namespace() != "NIST-AAL" || levels.CurrentLevel() != "nist-aal2" || levels.PreviousLevel() != "nist-aal1" || levels.ChangeDirection() != "increase" {
		t.Fatalf("%v", levels.Payload())
	}
	device := caep.NewEvent("CaepDeviceComplianceChange").CurrentStatus("not-compliant").PreviousStatus("compliant").MustEvent()
	risk := caep.NewEvent("CaepRiskLevelChange").Principal("USER").RiskReason("PASSWORD_FOUND_IN_DATA_BREACH").CurrentLevel("HIGH").MustEvent()
	claims := caep.NewEvent("CaepTokenClaimsChange").Claims(ssf.Claims{"role": "ro-admin"}).MustEvent()
	x509 := caep.NewEvent("CaepCredentialChange").X509Issuer("CN=ca").X509Serial("0a").FIDO2AAGUID("aaguid").MustEvent()
	if device.CurrentStatus() != "not-compliant" || device.PreviousStatus() != "compliant" || risk.Principal() != "USER" ||
		risk.RiskReason() != "PASSWORD_FOUND_IN_DATA_BREACH" || claims.Claims()["role"] != "ro-admin" ||
		x509.X509Issuer() != "CN=ca" || x509.X509Serial() != "0a" || x509.FIDO2AAGUID() != "aaguid" {
		t.Fatal("event-specific claims")
	}
	if len(caep.NewEvent("CaepSessionRevoked").AMR().Claims(nil).MustEvent().Payload()) != 0 {
		t.Fatal("what is not set is left out")
	}
}

func TestBuiltEventIsAnEventOfASET(t *testing.T) {
	event := caep.NewEvent("CaepSessionRevoked").InitiatingEntity("policy").MustEvent()
	claims, err := ssf.NewSET("https://idp.example").Subject(ssf.Email("alice@example.com")).AddEvent(event).Claims()
	if err != nil {
		t.Fatal(err)
	}
	events := caep.InToken(ssf.EventTokenFromClaims(claims))
	if len(events) != 1 || events[0].Kind() != caep.SessionRevoked || events[0].Initiator() != ssf.InitiatingEntityPolicy {
		t.Fatalf("%v", claims)
	}
	// an event that could not be built is none to add
	if _, err := ssf.NewSET("https://idp.example").AddEvent(caep.Of("RiscAccountDisabled", nil)).Claims(); err == nil {
		t.Fatal("no event")
	}
}
