package transmitter_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/transmitter"
)

// SsfUrlsInMessagesTests: a URL in a message or a log has no query, fragment or user
// information. A URL of an authorization server or a push endpoint may hold a secret there.

func TestRefusedIssuerOfAnAuthorizationServerIsNamedWithoutItsQuery(t *testing.T) {
	for _, issuer := range []string{"https://login.example/realm?access_token=s3cr3t", "https://login.example/realm#s3cr3t",
		"ftp://user:s3cr3t@login.example/realm", "https:///realm?access_token=s3cr3t", "https://login example/?access_token=s3cr3t"} {
		if _, err := transmitter.CheckAuthorizationServerIssuer(issuer); err == nil || strings.Contains(err.Error(), "s3cr3t") {
			t.Fatalf("%s: %v", issuer, err)
		}
	}
	if _, err := transmitter.CheckAuthorizationServerIssuer("https://login.example/realm?access_token=s3cr3t"); !strings.Contains(err.Error(),
		"https://login.example/realm (the rest of the URL is left out)") {
		t.Fatal(err)
	}
}

func TestRefusedPushEndpointPatternIsNamedWithoutItsQuery(t *testing.T) {
	for _, pattern := range []string{"https://receiver.example/push?token=s3cr3t*", "https://user:s3cr3t@receiver.example/push",
		"https://receiver.example/../push?token=s3cr3t", "https://receiver example/push?token=s3cr3t"} {
		if err := transmitter.ValidatePushEndpointPatterns([]string{pattern}); err == nil || strings.Contains(err.Error(), "s3cr3t") {
			t.Fatalf("%s: %v", pattern, err)
		}
	}
	// and a pattern for insecure URLs that is none for http
	settings := transmitter.NewSettings(issuer)
	settings.InsecurePushEndpointPatterns = []string{"https://receiver.example/push?token=s3cr3t"}
	if err := settings.Validate(); err == nil || strings.Contains(err.Error(), "s3cr3t") {
		t.Fatalf("%v", err)
	}
	oauth2 := transmitter.DefaultOAuth2Settings()
	oauth2.InsecureURLPatterns = []string{"https://login.example/realm?key=s3cr3t"}
	if err := oauth2.Validate(); err == nil || strings.Contains(err.Error(), "s3cr3t") {
		t.Fatalf("%v", err)
	}
}

func TestIntrospectionOfAReceiverIsShownWithoutTheQueryOfItsEndpoint(t *testing.T) {
	introspection := transmitter.ReceiverIntrospection{URI: "https://login.example/introspect?key=s3cr3t", ClientID: "transmitter", ClientSecret: "s3cr3t-too"}
	for _, shown := range []string{introspection.String(), fmt.Sprintf("%v %#v", introspection, introspection)} {
		if strings.Contains(shown, "s3cr3t") || !strings.Contains(shown, "https://login.example/introspect") {
			t.Fatal(shown)
		}
	}
}

// The issuer of a transmitter is the iss of every SET and the address of its metadata: nothing
// to log in with. One with user information is refused, and what a configuration says of an
// issuer that is refused has no password.
func TestIssuerOfATransmitterWithUserInformationIsRefused(t *testing.T) {
	settings := transmitter.NewSettings("https://user:issuer-secret@transmitter.example")
	if err := settings.Validate(); err == nil || !strings.Contains(err.Error(), "issuer must not have user information") || strings.Contains(err.Error(), "issuer-secret") {
		t.Fatalf("%v", err)
	}
	config := transmitter.DefaultConfig()
	config.Issuer = "https://user:issuer-secret@transmitter.example"
	if err := config.Validate(); err == nil || !strings.Contains(err.Error(), "user information") || strings.Contains(err.Error(), "issuer-secret") {
		t.Fatalf("%v", err)
	}
}

// A receiver of easyssf shows the error code of a failed stream management request if it is
// one it knows. The codes of this transmitter are among them, so that the two understand each
// other.
func TestErrorCodesOfTheEndpointsAreKnownToAReceiverOfEasyssf(t *testing.T) {
	f := newFixture(t)
	streamID := f.createStream(nil)
	for status, answer := range map[int]response{
		400: f.call("POST", "/streams", bearer, ssf.Claims{"delivery": "none"}),
		404: f.call("GET", "/streams?stream_id=none", bearer, nil),
		409: f.call("POST", "/streams", bearer, ssf.Claims{}),
	} {
		code, _ := answer.json(t)["err"].(string)
		if answer.status != status || code == "" || ssf.KnownErrorCode(code) != code {
			t.Fatalf("%d: %d %s", status, answer.status, answer.body)
		}
	}
	// a verification that is asked for too often
	f.call("POST", "/verify", bearer, ssf.Claims{"stream_id": streamID})
	if again := f.call("POST", "/verify", bearer, ssf.Claims{"stream_id": streamID}); again.status == 429 {
		if code, _ := again.json(t)["err"].(string); ssf.KnownErrorCode(code) != code || code == "" {
			t.Fatal(again.body)
		}
	}
	if ssf.KnownErrorCode("too_many_requests") == "" {
		t.Fatal("too_many_requests")
	}
}
