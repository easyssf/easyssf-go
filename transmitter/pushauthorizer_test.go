package transmitter_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/transmitter"
)

// SsfPushAuthorizerTests

// lined is a receiver that answers with what a test lines up, 202 if nothing, and notes the
// requests: their headers and their bodies.
type lined struct {
	headers []http.Header
	bodies  []string
	answers []*http.Response
}

func (l *lined) RoundTrip(request *http.Request) (*http.Response, error) {
	body, _ := io.ReadAll(request.Body)
	l.headers, l.bodies = append(l.headers, request.Header.Clone()), append(l.bodies, string(body))
	answer := &http.Response{StatusCode: http.StatusAccepted, Header: http.Header{}}
	if len(l.answers) > 0 {
		answer, l.answers = l.answers[0], l.answers[1:]
	}
	if answer.Body == nil {
		answer.Body = io.NopCloser(strings.NewReader(""))
	}
	answer.Request = request
	return answer, nil
}

func (l *lined) client() *http.Client { return &http.Client{Transport: l} }

// streamPush is a push for the stream stream-1 of the receiver acme.
func streamPush(t *testing.T, authorizationHeader string) transmitter.PushRequest {
	t.Helper()
	return transmitter.PushRequest{Endpoint: mustURL(t, "https://receiver.example/push"), EncodedSET: "set", AuthorizationHeader: authorizationHeader,
		Issuer: issuer, Receiver: "acme", StreamID: "stream-1"}
}

func TestPushThatCannotBeAuthorizedHasFailedAndNothingIsSent(t *testing.T) {
	receiver := &lined{}
	pusher := transmitter.NewHTTPSETPusher(receiver.client())
	pusher.Authorizer = func(_ context.Context, _ *http.Request, of transmitter.PushContext, _ *http.Client) (*http.Response, error) {
		return nil, &ssf.HTTPError{Message: "no access token for " + of.Receiver}
	}
	// worth another try, as a receiver that cannot be reached is
	if result := pusher.Push(ctx, streamPush(t, "Bearer s3cret")); result.Outcome != transmitter.PushFailed ||
		!strings.Contains(result.Error, "no access token for acme") || len(receiver.headers) != 0 {
		t.Fatalf("%+v", result)
	}
	// an error that is none of easyssf is kept with the entry by its type: its message is text
	// of somebody else and may name the endpoint with its query
	pusher.Authorizer = func(_ context.Context, request *http.Request, _ transmitter.PushContext, _ *http.Client) (*http.Response, error) {
		return nil, errors.New("POST " + request.URL.String() + "?token=s3cr3t failed")
	}
	if result := pusher.Push(ctx, streamPush(t, "Bearer s3cret")); result.Outcome != transmitter.PushFailed || result.Error != "*errors.errorString" {
		t.Fatalf("%+v", result)
	}
	// an authorizer that sends nothing and says nothing has not pushed either
	pusher.Authorizer = func(context.Context, *http.Request, transmitter.PushContext, *http.Client) (*http.Response, error) {
		return nil, nil
	}
	if result := pusher.Push(ctx, streamPush(t, "")); result.Outcome != transmitter.PushFailed {
		t.Fatalf("%+v", result)
	}
}

func TestHeaderOfTheStreamIsSentByDefault(t *testing.T) {
	receiver := &lined{}
	pusher := transmitter.NewHTTPSETPusher(receiver.client())
	for _, header := range []string{"Bearer s3cret", ""} {
		if result := pusher.Push(ctx, streamPush(t, header)); result.Outcome != transmitter.PushAccepted {
			t.Fatalf("%+v", result)
		}
	}
	if len(receiver.headers) != 2 || receiver.headers[0].Get("Authorization") != "Bearer s3cret" || receiver.bodies[0] != "set" ||
		receiver.headers[1].Get("Authorization") != "" {
		t.Fatalf("%v", receiver.headers)
	}
}

func TestRequestIsHandedOverWithoutAnyAuthorization(t *testing.T) {
	receiver := &lined{}
	pusher := transmitter.NewHTTPSETPusher(receiver.client())
	handed := ""
	pusher.Authorizer = func(_ context.Context, request *http.Request, of transmitter.PushContext, client *http.Client) (*http.Response, error) {
		handed = request.Header.Get("Authorization")
		// a token of the transmitter's own in place of the header of the stream
		request.Header.Set("Authorization", "Bearer token-for-"+of.Receiver)
		return client.Do(request)
	}
	pusher.Push(ctx, streamPush(t, "Bearer s3cret"))
	if handed != "" || receiver.headers[0].Get("Authorization") != "Bearer token-for-acme" {
		t.Fatalf("%q %v", handed, receiver.headers)
	}
}

func TestAuthorizerSendsAgainWhenTheReceiverAsksForSomething(t *testing.T) {
	// as a receiver does that wants a nonce in the proof (RFC 9449, section 8)
	receiver := &lined{answers: []*http.Response{{StatusCode: http.StatusUnauthorized, Header: http.Header{"Dpop-Nonce": {"nonce-1"}}}}}
	pusher := transmitter.NewHTTPSETPusher(receiver.client())
	pusher.Authorizer = func(ctx context.Context, request *http.Request, _ transmitter.PushContext, client *http.Client) (*http.Response, error) {
		request.Header.Set("DPoP", "proof")
		first, err := client.Do(request)
		if err != nil {
			return nil, err
		}
		nonce := first.Header.Get("DPoP-Nonce")
		if first.StatusCode != http.StatusUnauthorized || nonce == "" {
			return first, nil
		}
		_ = first.Body.Close()
		// the request once more, with its body anew
		again := request.Clone(ctx)
		if again.Body, err = request.GetBody(); err != nil {
			return nil, err
		}
		again.Header.Set("DPoP", "proof with "+nonce)
		return client.Do(again)
	}
	// judged by the last answer
	if result := pusher.Push(ctx, streamPush(t, "")); result.Outcome != transmitter.PushAccepted {
		t.Fatalf("%+v", result)
	}
	if len(receiver.headers) != 2 || receiver.headers[0].Get("DPoP") != "proof" || receiver.headers[1].Get("DPoP") != "proof with nonce-1" ||
		!reflect.DeepEqual(receiver.bodies, []string{"set", "set"}) {
		t.Fatalf("%v %v", receiver.headers, receiver.bodies)
	}
}

func TestAuthorizerSendsWithAClientOfItsOwn(t *testing.T) {
	// one that presents a certificate for this receiver, say
	receiver := &lined{}
	withCertificate := &lined{answers: []*http.Response{{StatusCode: http.StatusBadRequest, Header: http.Header{},
		Body: io.NopCloser(strings.NewReader(`{"err":"invalid_key"}`))}}}
	pusher := transmitter.NewHTTPSETPusher(receiver.client())
	pusher.Authorizer = func(_ context.Context, request *http.Request, _ transmitter.PushContext, _ *http.Client) (*http.Response, error) {
		return withCertificate.client().Do(request)
	}
	// and the pusher reads its answer as any other (RFC 8935, section 2.3)
	if result := pusher.Push(ctx, streamPush(t, "")); result.Outcome != transmitter.PushRefused || result.Error != "invalid_key" ||
		len(withCertificate.headers) != 1 || len(receiver.headers) != 0 {
		t.Fatalf("%+v", result)
	}
}

func TestPushThatIsForNoStreamSendsItsHeaderAndDoesNotAsk(t *testing.T) {
	receiver := &lined{}
	pusher := transmitter.NewHTTPSETPusher(receiver.client())
	pusher.Authorizer = func(context.Context, *http.Request, transmitter.PushContext, *http.Client) (*http.Response, error) {
		return nil, errors.New("not asked")
	}
	push := transmitter.PushRequest{Endpoint: mustURL(t, "https://receiver.example/push"), EncodedSET: "set", AuthorizationHeader: "Bearer s3cret"}
	if result := pusher.Push(ctx, push); result.Outcome != transmitter.PushAccepted || receiver.headers[0].Get("Authorization") != "Bearer s3cret" {
		t.Fatalf("%+v", result)
	}
}

func TestAuthorizerIsToldTheStreamAndWhatIsKnownOfItsReceiver(t *testing.T) {
	receiver := &lined{}
	pusher := transmitter.NewHTTPSETPusher(receiver.client())
	var asked []transmitter.PushContext
	var known []*transmitter.ReceiverRegistration
	pusher.Authorizer = func(ctx context.Context, request *http.Request, of transmitter.PushContext, client *http.Client) (*http.Response, error) {
		registration, err := of.ReceiverRegistration(ctx)
		if err != nil {
			return nil, err
		}
		asked, known = append(asked, of), append(known, registration)
		return transmitter.HeaderPushAuthorizer()(ctx, request, of, client)
	}
	store := registrations(t, registered("acme", func(registration *transmitter.ReceiverRegistration) {
		registration.Attributes = map[string]any{"authorization": "dpop"}
	}))
	f := newFixture(t, func(_ *transmitter.Settings, options *transmitter.Options) {
		options.ReceiverRegistrations, options.Pusher, options.Execute = store, pusher, func(tick func()) { tick() }
	})
	stream := f.create("acme", ssf.PushRequest(mustURL(t, "https://receiver.example/push"), "Bearer s3cret", []string{"CaepSessionRevoked"}, ""))
	f.publish("CaepSessionRevoked", "alice")
	if len(asked) != 1 {
		t.Fatalf("asked %d times", len(asked))
	}
	of := asked[0]
	if of.Issuer != issuer || of.Receiver != "acme" || of.StreamID != stream.StreamID() || of.AuthorizationHeader != "Bearer s3cret" ||
		known[0] == nil || known[0].Attributes["authorization"] != "dpop" {
		t.Fatalf("%+v %+v", of, known[0])
	}
	if receiver.headers[0].Get("Authorization") != "Bearer s3cret" {
		t.Fatalf("%v", receiver.headers)
	}
	// the header is a secret, and not what a context prints
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		if text := fmt.Sprintf(format, of); strings.Contains(text, "s3cret") || !strings.Contains(text, "acme") {
			t.Fatalf("%s: %s", format, text)
		}
	}
}
