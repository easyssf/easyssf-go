package ssf_test

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/easyssf/easyssf-go/ssf"
)

// SsfUrisTests

func TestURLInAMessageHasNoQueryFragmentOrUserInformation(t *testing.T) {
	for _, secret := range []string{"https://transmitter.example/poll?token=s3cr3t", "https://transmitter.example/poll#s3cr3t",
		"https://user:s3cr3t@transmitter.example/poll", "https://transmitter.example/poll?a=1&token=s3cr3t#s3cr3t"} {
		if shown := ssf.URLForMessage(mustURL(secret)); shown != "https://transmitter.example/poll (the rest of the URL is left out)" {
			t.Fatalf("%s: %s", secret, shown)
		}
		if shown := ssf.TextForMessage(secret); strings.Contains(shown, "s3cr3t") {
			t.Fatalf("%s: %s", secret, shown)
		}
	}
	// what holds no secret is as it was, and says nothing was left out
	for given, expected := range map[string]string{
		"https://transmitter.example:8443/tenants/a/poll": "https://transmitter.example:8443/tenants/a/poll",
		"https://transmitter.example":                     "https://transmitter.example",
		"https://transmitter.example/a%2Fb":               "https://transmitter.example/a%2Fb",
		"http://[::1]:9000/poll?x=s3cr3t":                 "http://[::1]:9000/poll (the rest of the URL is left out)",
		"https://transmitter.example/poll?":               "https://transmitter.example/poll (the rest of the URL is left out)",
	} {
		if shown := ssf.URLForMessage(mustURL(given)); shown != expected {
			t.Fatalf("%s: %s", given, shown)
		}
	}
}

func TestWhatIsNoURLWithAHostIsNotQuoted(t *testing.T) {
	if ssf.URLForMessage(nil) != "null" {
		t.Fatal(ssf.URLForMessage(nil))
	}
	for _, given := range []string{"urn:s3cr3t", "/poll?token=s3cr3t", "mailto:s3cr3t@transmitter.example"} {
		if shown := ssf.URLForMessage(mustURL(given)); strings.Contains(shown, "s3cr3t") {
			t.Fatalf("%s: %s", given, shown)
		}
	}
}

// In a message that is stored or shown, an error easyssf wrote says what its message says, and
// any other one is named by its type: its message is text of somebody else, which may quote a
// URL as it is.
func TestErrorThatIsNoneOfEasyssfIsNamedByItsType(t *testing.T) {
	if reason := ssf.ReasonOf(errors.New("GET https://idp.example/poll?token=s3cr3t failed")); reason != "*errors.errorString" {
		t.Fatal(reason)
	}
	if reason := ssf.ReasonOf(fmt.Errorf("wrapped: %w", &ssf.HTTPError{Message: "POST https://idp.example/poll?token=s3cr3t"})); reason != "*fmt.wrapError" {
		t.Fatal("what wraps an error of easyssf are the words of somebody else: " + reason)
	}
	if reason := ssf.ReasonOf(&ssf.HTTPError{Message: "the token endpoint answered with status 503"}); reason != "the token endpoint answered with status 503" {
		t.Fatal(reason)
	}
	if ssf.ReasonOf(nil) != "unknown" {
		t.Fatal(ssf.ReasonOf(nil))
	}
}

// The error of an http.Client names the URL of the request, with its query: every failed call
// has one. It is named by the type of what is underneath, and its cause is kept.
func TestErrorOfAnHTTPClientIsACallThatFailedWithoutItsWords(t *testing.T) {
	cause := errors.New("no route to https://idp.example/poll?token=s3cr3t")
	failed := &url.Error{Op: "Post", URL: "https://user:pw0rd@idp.example/poll?token=s3cr3t", Err: cause}
	if reason := ssf.ReasonOf(failed); reason != "*errors.errorString" {
		t.Fatal(reason)
	}
	shown := ssf.RequestFailed(failed)
	if shown.Error() != "no response was received: *errors.errorString" || !errors.Is(shown, cause) {
		t.Fatal(shown)
	}
	if reason := ssf.ReasonOf(shown); reason != shown.Error() {
		t.Fatal(reason)
	}
	// a call that took too long is said to be one
	late := ssf.RequestFailed(&url.Error{Op: "Get", URL: "https://idp.example/jwks?key=s3cr3t", Err: context.DeadlineExceeded})
	if !strings.HasSuffix(late.Error(), "(timeout)") || strings.Contains(late.Error(), "s3cr3t") || !errors.Is(late, context.DeadlineExceeded) {
		t.Fatal(late)
	}
	if ssf.RequestFailed(nil) != nil {
		t.Fatal("no error is none")
	}
}

// The one type an integration says something with: what a transport returns as an HTTPError
// is shown, also from within the error of the client.
func TestErrorATransportDescribesItselfIsPassedOn(t *testing.T) {
	said := &ssf.HTTPError{Message: "the vault answered with status 503"}
	passed := ssf.RequestFailed(&url.Error{Op: "Get", URL: "https://idp.example/jwks?key=s3cr3t", Err: said})
	if !errors.Is(passed, said) || passed.Error() != said.Message || ssf.ReasonOf(&url.Error{Op: "Get", URL: "https://idp.example/jwks?key=s3cr3t", Err: said}) != said.Message {
		t.Fatal(passed)
	}
	// its cause is not part of what it says
	with := &ssf.HTTPError{Message: "no answer", Cause: errors.New("GET https://idp.example/jwks?key=s3cr3t")}
	if with.Error() != "no answer" || errors.Unwrap(with) == nil {
		t.Fatal(with)
	}
}

func TestURLWithUserInformationIsToldFromOneWithout(t *testing.T) {
	if !ssf.HasUserInfo(mustURL("https://user:pw0rd@receiver.example/push")) || !ssf.HasUserInfo(mustURL("https://user@receiver.example/push")) {
		t.Fatal("user information")
	}
	if ssf.HasUserInfo(mustURL("https://receiver.example/push?user=a@b")) || ssf.HasUserInfo(nil) {
		t.Fatal("no user information")
	}
}

func TestTextThatIsNoURLIsLeftAsItIs(t *testing.T) {
	if ssf.TextForMessage("acme") != "acme" || ssf.TextForMessage("") != "" {
		t.Fatal(ssf.TextForMessage("acme"))
	}
	for _, given := range []string{"https://transmitter.example/poll?token=s3cr3t", "https://not a url/?token=s3cr3t", "https://transmitter.example/%zz?token=s3cr3t",
		"/poll?token=s3cr3t", "https:///realm?access_token=s3cr3t", "https://user:s3cr3t@not a url/"} {
		if shown := ssf.TextForMessage(given); strings.Contains(shown, "s3cr3t") {
			t.Fatalf("%s: %s", given, shown)
		}
	}
	// what is meant to be a URL and is none is shown up to its query
	if shown := ssf.TextForMessage("https://not a url/?token=s3cr3t"); shown != "https://not a url/ (the rest of the URL is left out)" {
		t.Fatal(shown)
	}
}
