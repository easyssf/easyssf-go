package main

import (
	"context"
	"encoding/base64"
	"log/slog"
	"strings"
	"testing"

	"github.com/easyssf/easyssf-go/receiver"
	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/ssftest"
	"github.com/easyssf/easyssf-go/transmitter"
)

const pushSecret = "Bearer example-relay-push-secret"

// hearing is a receiver of the transmitter upstream with the relay as its handler. Each has a
// memory of its own of the SETs it saw, as an application has after a restart.
func hearing(t *testing.T, upstream *ssftest.TestTransmitter, downstream *transmitter.Transmitter) *receiver.Receiver {
	t.Helper()
	config := receiver.DefaultConfig()
	config.TransmitterIssuer = upstream.Issuer()
	config.ExpectedAudience = ssftest.Audience
	config.Push.ExpectedAuthHeader = pushSecret
	rcv, err := receiver.New(config, receiver.WithHTTPClient(upstream.Client),
		receiver.WithHandler(relay(downstream, slog.New(slog.DiscardHandler))))
	if err != nil {
		t.Fatal(err)
	}
	return rcv
}

func TestEventOfAReceivedSETIsPassedOnOnceAsASETOfTheApplication(t *testing.T) {
	ctx := context.Background()
	// downstream: the transmitter the application is, with a service that polls
	built, err := transmitter.NewFromConfig(ctx, downstream("https://relay.example"), transmitter.ConfigOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { built.Transmitter.Stop(ctx) })
	stream, err := built.Transmitter.Streams().CreateStream(ctx, "example-resource-server", ssf.PollRequest([]string{"CaepSessionRevoked"}, ""))
	if err != nil {
		t.Fatal(err)
	}
	// upstream: the transmitter the application hears from, in process
	identityProvider := ssftest.New()
	received := []byte(identityProvider.SignSET(identityProvider.SetClaims("CaepSessionRevoked", ssf.IssSub(identityProvider.Issuer(), "alice"))))
	// the SET is delivered twice, to an application that does not remember the first time
	for range 2 {
		if response := hearing(t, identityProvider, built.Transmitter).PushHandler().Handle(ctx, pushSecret, received); response.Status != 202 {
			t.Fatalf("%+v %s", response, response.Body)
		}
	}
	polled, err := built.Transmitter.PollService().Poll(ctx, "example-resource-server", stream.StreamID(), ssf.Claims{})
	if err != nil {
		t.Fatal(err)
	}
	sets, _ := polled["sets"].(map[string]any)
	if len(sets) != 1 {
		t.Fatalf("%d SETs", len(sets))
	}
	for jti, set := range sets {
		// a SET of the application, with a jti of its own, about the subject upstream named
		token, err := ssf.ParseEventToken(claimsOf(t, set.(string)))
		if err != nil {
			t.Fatal(err)
		}
		if token.Issuer() != "https://relay.example" || token.JTI() != jti || jti == ssftest.JTIOf(string(received)) ||
			token.SubjectID()["iss"] != identityProvider.Issuer() || token.SubjectID()["sub"] != "alice" {
			t.Fatalf("%v", token)
		}
	}
}

// claimsOf are the claims of a SET, without verifying it.
func claimsOf(t *testing.T, set string) ssf.Claims {
	t.Helper()
	parts := strings.Split(set, ".")
	if len(parts) != 3 {
		t.Fatalf("no JWS: %q", set)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	claims, err := ssf.ParseClaims(payload)
	if err != nil {
		t.Fatal(err)
	}
	return claims
}
