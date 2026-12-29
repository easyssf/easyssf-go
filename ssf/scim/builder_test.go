package scim_test

import (
	"reflect"
	"strings"
	"testing"

	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/ssf/eventtypes"
	"github.com/easyssf/easyssf-go/ssf/scim"
)

func TestBuilderRefusesWhatIsNoScimEvent(t *testing.T) {
	user := scim.NewSubject("/Users/1", "")
	if _, err := scim.NewEvent("CaepSessionRevoked", user).Event(); err == nil || !strings.Contains(err.Error(), "SCIM Events") {
		t.Fatalf("%v", err)
	}
	// RFC 9967, section 2.1: a SCIM Event is about a SCIM resource
	if event, err := scim.NewEvent(eventtypes.ScimProvDeactivate, nil).Event(); err == nil || event != nil {
		t.Fatal("no subject")
	}
}

func TestBuiltEventIsReadBackByTheAccessorsOfTheSameName(t *testing.T) {
	user := scim.NewSubject("/Users/1", "alice")
	if user.URI() != "/Users/1" || user.ExternalID() != "alice" || user.ID() != "1" || user.ResourceType() != "Users" {
		t.Fatalf("%v", user.Claims())
	}
	event, err := scim.NewEvent(eventtypes.ScimProvPatchNotice, user).Attributes("emails", "active").Version(`W/"3"`).
		Method("").Claim("x_source", "hr").Event()
	if err != nil {
		t.Fatal(err)
	}
	if event.Subject() != user || !event.IsNotice() || !reflect.DeepEqual(event.Attributes(), []string{"emails", "active"}) ||
		event.Version() != `W/"3"` || event.Payload()["x_source"] != "hr" || event.Alias() != "ScimProvPatchNotice" || event.Initiator() != "" {
		t.Fatalf("%v", event.Payload())
	}
	if _, leftOut := event.Payload()["method"]; leftOut {
		t.Fatal("what is not set is left out")
	}
	deactivated := scim.NewEvent(eventtypes.ScimProvDeactivate, user).Data(ssf.Claims{"active": false}).MustEvent()
	if deactivated.Data()["active"] != false || deactivated.Operation() != scim.Deactivate {
		t.Fatalf("%v", deactivated.Payload())
	}
	async := scim.NewEvent("ScimMiscAsyncResponse", user).Method("POST").Status("400").
		Response(ssf.Claims{"scimType": "invalidSyntax"}).Attributes().Data(nil).MustEvent()
	if async.Method() != "POST" || async.Status() != "400" || async.Response()["scimType"] != "invalidSyntax" || len(async.Payload()) != 3 {
		t.Fatalf("%v", async.Payload())
	}
	// the subject of the event is the sub_id of its SET
	claims := ssf.NewSET("https://scim.example").Subject(user.Claims()).AddEvent(event).MustClaims()
	events := scim.InToken(ssf.EventTokenFromClaims(claims))
	if len(events) != 1 || events[0].Subject().ExternalID() != "alice" || !reflect.DeepEqual(events[0].Attributes(), []string{"emails", "active"}) {
		t.Fatalf("%v", claims)
	}
}
