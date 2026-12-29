package risc_test

import (
	"strings"
	"testing"
	"time"

	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/ssf/risc"
)

func TestBuilderRefusesAnEventTypeThatIsNoRiscEvent(t *testing.T) {
	if _, err := risc.NewEvent("CaepSessionRevoked").Event(); err == nil || !strings.Contains(err.Error(), "not a RISC event type") {
		t.Fatalf("%v", err)
	}
	if event, err := risc.NewEvent("").Event(); err == nil || event != nil {
		t.Fatal("no event type")
	}
}

func TestBuiltEventIsReadBackByTheAccessorsOfTheSameName(t *testing.T) {
	occurred := time.Unix(1798000000, 0)
	event, err := risc.NewEvent("RiscAccountDisabled").Reason("hijacking").EventTimestamp(occurred).
		ReasonAdmin("Reported by the user").ReasonUser("").Claim("x_case", "42").Event()
	if err != nil {
		t.Fatal(err)
	}
	at, ok := event.EventTimestamp()
	if event.Kind() != risc.AccountDisabled || event.Reason() != "hijacking" || !ok || !at.Equal(occurred) ||
		event.ReasonAdmin() != "Reported by the user" || event.Alias() != "RiscAccountDisabled" || event.Initiator() != "" {
		t.Fatalf("%v", event.Payload())
	}
	payload := event.Payload()
	if _, leftOut := payload["reason_user"]; leftOut || payload["event_timestamp"] != int64(1798000000) || payload["x_case"] != "42" {
		t.Fatalf("%v", payload)
	}
	// the member of RISC that is written with a hyphen
	changed := risc.NewEvent("RiscIdentifierChanged").NewValue("new@example.com").MustEvent()
	if changed.Payload()["new-value"] != "new@example.com" || changed.NewValue() != "new@example.com" {
		t.Fatalf("%v", changed.Payload())
	}
	compromised := risc.NewEvent("RiscCredentialCompromise").CredentialType("password").ReasonUser("Found in a breach").Build()
	if compromised["credential_type"] != "password" || compromised["reason_user"] != "Found in a breach" {
		t.Fatalf("%v", compromised)
	}
	claims := ssf.NewSET("https://idp.example").Subject(ssf.Email("alice@example.com")).AddEvent(event).MustClaims()
	if events := risc.InToken(ssf.EventTokenFromClaims(claims)); len(events) != 1 || events[0].Reason() != "hijacking" {
		t.Fatalf("%v", claims)
	}
}
