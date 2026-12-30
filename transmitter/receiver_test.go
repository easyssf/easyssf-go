package transmitter_test

import (
	"context"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/easyssf/easyssf-go/receiver"
	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/ssf/caep"
	"github.com/easyssf/easyssf-go/ssf/eventtypes"
	"github.com/easyssf/easyssf-go/ssftest"
	"github.com/easyssf/easyssf-go/transmitter"
)

// SsfTransmitterReceiverTests: the receiver of this library against the transmitter of this
// library, in one process and without a network

const pushSecret = "Bearer push-secret"

// handled notes the events a receiver handled.
type handled struct {
	mu     sync.Mutex
	events []string
}

func (h *handled) Handle(_ context.Context, set *receiver.Context) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, eventType := range set.EventTypes() {
		h.events = append(h.events, eventtypes.AliasOf(eventType)+" "+set.Subject().Sub())
	}
	return nil
}

func (h *handled) all() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.events...)
}

// pair is a transmitter and a receiver that reach each other in process.
type pair struct {
	transmitter *transmitter.Transmitter
	receiver    *receiver.Receiver
	handled     *handled
	client      *http.Client
}

func newPair(t *testing.T, delivery string) *pair {
	t.Helper()
	network := routes{}
	client := &http.Client{Transport: network}
	built, err := transmitter.New(transmitter.NewSettings(issuer), signer(t), transmitter.Options{Pusher: transmitter.NewHTTPSETPusher(client)})
	if err != nil {
		t.Fatal(err)
	}
	authenticator, _ := transmitter.NewFixedTokenAuthenticator(receiverName, token, transmitter.AccessManage)
	endpoints, err := transmitter.NewEndpointsOf(built, authenticator)
	if err != nil {
		t.Fatal(err)
	}
	network["tx.example"] = endpoints

	config := receiver.DefaultConfig()
	config.TransmitterIssuer = issuer
	config.TransmitterAccessToken = token
	config.DeliveryMethod = delivery
	config.Stream.Management = receiver.StreamManagementReceiver
	config.Stream.EventsRequested = []string{"CaepSessionRevoked", "CaepCredentialChange"}
	config.Stream.DeleteOnShutdown = true
	config.Push.ExpectedAuthHeader = pushSecret
	config.Push.DeliveryEndpointURL = "https://rx.example/ssf/push"
	config.Poll.Interval = receiver.D(20 * time.Millisecond)
	config.Poll.InitialDelay = receiver.D(time.Millisecond)
	events := &handled{}
	rcv, err := receiver.New(config, receiver.WithHTTPClient(client), receiver.WithHandler(receiver.HandlerFunc(events.Handle)))
	if err != nil {
		t.Fatal(err)
	}
	network["rx.example"] = rcv.PushHandler()
	built.Start(ctx)
	rcv.Start(ctx)
	t.Cleanup(func() {
		rcv.Stop(ctx)
		built.Stop(ctx)
	})
	return &pair{transmitter: built, receiver: rcv, handled: events, client: client}
}

func (p *pair) stream(t *testing.T) *transmitter.EventStream {
	t.Helper()
	var stream *transmitter.EventStream
	ssftest.Eventually(t, 5*time.Second, "the transmitter and its receiver", func() bool {
		streams, err := p.transmitter.Streams().EventStreams(ctx)
		if err != nil || len(streams) != 1 {
			return false
		}
		stream = streams[0]
		return p.receiver.Transmitters()[0].Stream.Configuration() != nil
	})
	return stream
}

func sessionRevoked(t *testing.T) ssf.Event {
	t.Helper()
	event, err := caep.NewEvent("CaepSessionRevoked").Event()
	if err != nil {
		t.Fatal(err)
	}
	return event
}

func TestReceiverPollsItsEvents(t *testing.T) {
	both := newPair(t, "poll")
	stream := both.stream(t)
	if stream.IsPush() || stream.Receiver != receiverName || len(stream.Configuration.EventsDelivered()) != 2 {
		t.Fatalf("%v", stream)
	}
	if _, err := both.transmitter.Publish(ctx, sessionRevoked(t), ssf.IssSub(issuer, "alice")); err != nil {
		t.Fatal(err)
	}
	ssftest.Eventually(t, 5*time.Second, "the transmitter and its receiver", func() bool { return len(both.handled.all()) == 1 })
	if events := both.handled.all(); events[0] != "CaepSessionRevoked alice" {
		t.Fatalf("%v", events)
	}
	// the receiver acknowledged the SET with its next poll
	ssftest.Eventually(t, 5*time.Second, "the transmitter and its receiver", func() bool {
		counts, err := both.transmitter.Outbox().Counts(ctx, transmitter.OutboxPoll)
		return err == nil && counts[transmitter.OutboxDelivered] == 1 && counts[transmitter.OutboxPending] == 0
	})
}

func TestReceiverGetsItsEventsPushed(t *testing.T) {
	both := newPair(t, "push")
	stream := both.stream(t)
	if !stream.IsPush() || stream.Configuration.DeliveryEndpointURL().String() != "https://rx.example/ssf/push" {
		t.Fatalf("%v", stream)
	}
	// the header the receiver asked for is kept with the stream and not shown to who reads it
	if stream.PushAuthorizationReference() != pushSecret || stream.Configuration.Delivery().AuthorizationHeader() != "" {
		t.Fatal("the Authorization header of a push stream")
	}
	for _, user := range []string{"alice", "bob"} {
		if _, err := both.transmitter.Publish(ctx, sessionRevoked(t), ssf.IssSub(issuer, user)); err != nil {
			t.Fatal(err)
		}
	}
	ssftest.Eventually(t, 5*time.Second, "the transmitter and its receiver", func() bool { return len(both.handled.all()) == 2 })
	ssftest.Eventually(t, 5*time.Second, "the transmitter and its receiver", func() bool {
		counts, err := both.transmitter.Outbox().Counts(ctx, transmitter.OutboxPush)
		return err == nil && counts[transmitter.OutboxDelivered] == 2
	})
}

func TestPushWithAnotherAuthorizationIsNotAcceptedByTheReceiver(t *testing.T) {
	both := newPair(t, "push")
	stream := both.stream(t)
	// another header than the receiver asked for, as a transmitter that lost it would send
	pusher := transmitter.NewHTTPSETPusher(both.client)
	jtis, err := both.transmitter.Publish(ctx, sessionRevoked(t), ssf.IssSub(issuer, "alice"))
	if err != nil || len(jtis) != 1 {
		t.Fatalf("%v %v", jtis, err)
	}
	ssftest.Eventually(t, 5*time.Second, "the transmitter and its receiver", func() bool { return len(both.handled.all()) == 1 })
	entries, err := both.transmitter.Outbox().Entries(ctx, transmitter.OutboxPush, transmitter.OutboxDelivered, 10)
	if err != nil || len(entries) != 1 {
		t.Fatalf("%v %v", entries, err)
	}
	result := pusher.Push(ctx, transmitter.PushRequest{Endpoint: stream.Configuration.DeliveryEndpointURL(), AuthorizationHeader: "Bearer other",
		EncodedSET: entries[0].Payload})
	if result.Outcome != transmitter.PushFailed || result.Status != 401 {
		t.Fatalf("%+v", result)
	}
}

func TestReceiverUpdatesAndDeletesItsStream(t *testing.T) {
	both := newPair(t, "poll")
	stream := both.stream(t)
	client := both.receiver.Transmitters()[0].StreamClient
	updated, err := client.UpdateStream(ctx, stream.StreamID(), ssf.NewStreamRequestBuilder().EventsRequested("CaepSessionRevoked").Description("only sessions").MustBuild())
	if err != nil || len(updated.EventsDelivered()) != 1 || updated.Description() != "only sessions" {
		t.Fatalf("%v %v", updated, err)
	}
	status, err := client.Status(ctx, stream.StreamID())
	if err != nil || !status.IsEnabled() {
		t.Fatalf("%v %v", status, err)
	}
	// the receiver deletes its stream when it stops
	both.receiver.Stop(ctx)
	streams, err := both.transmitter.Streams().EventStreams(ctx)
	if err != nil || len(streams) != 0 {
		t.Fatalf("%v %v", streams, err)
	}
}
