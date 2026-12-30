package transmitter_test

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/transmitter"
)

// countingOutbox is an outbox that counts how often an entry is looked up, and is away when a
// test says so.
type countingOutbox struct {
	*transmitter.InMemoryOutboxStore
	asked int
	away  bool
}

func (o *countingOutbox) FindByID(ctx context.Context, id string) (*transmitter.OutboxEntry, error) {
	o.asked++
	if o.away {
		return nil, errors.New("the database is away")
	}
	return o.InMemoryOutboxStore.FindByID(ctx, id)
}

func TestOutboxThatCannotBeReachedIsSaidSoAndNotAskedEveryTime(t *testing.T) {
	outbox := &countingOutbox{InMemoryOutboxStore: transmitter.NewInMemoryOutboxStore(nil), away: true}
	health, err := transmitter.NewOutboxHealth(outbox, 0)
	if err != nil {
		t.Fatal(err)
	}
	for range 5 {
		if failure := health.Failure(ctx); failure == nil || failure.Error() != "the database is away" {
			t.Fatalf("%v", failure)
		}
	}
	// a health endpoint that is asked every second does not ask the database every time
	if outbox.asked != 1 {
		t.Fatalf("the outbox was asked %d times", outbox.asked)
	}
	// with no age for an answer the outbox is asked every time, and says when it is back
	every, _ := transmitter.NewOutboxHealth(outbox, -1)
	if every.Failure(ctx) == nil {
		t.Fatal("the outbox is reached")
	}
	outbox.away = false
	if failure := every.Failure(ctx); failure != nil || outbox.asked != 3 {
		t.Fatalf("%v, asked %d times", failure, outbox.asked)
	}
	if _, err := transmitter.NewOutboxHealth(nil, 0); err == nil {
		t.Fatal("health of no outbox")
	}
}

func TestTransmitterTellsWhetherItsOutboxCanBeReached(t *testing.T) {
	outbox := &countingOutbox{InMemoryOutboxStore: transmitter.NewInMemoryOutboxStore(nil)}
	f := newFixture(t, func(_ *transmitter.Settings, options *transmitter.Options) { options.OutboxStore = outbox })
	if failure := f.transmitter.Health().Failure(ctx); failure != nil {
		t.Fatal(failure)
	}
	if once, again := f.transmitter.Health(), f.transmitter.Health(); once != again {
		t.Fatal("a transmitter has more than one health of its outbox")
	}
}

// What stands behind the poll endpoint is the application's to replace: here it counts what a
// receiver fetches and hands on to the poll service of the transmitter.
func TestPollEndpointIsAnsweredByWhatTheApplicationPutsInItsPlace(t *testing.T) {
	var polled []string
	var f *fixture
	f = newFixture(t, func(_ *transmitter.Settings, options *transmitter.Options) {
		options.Polls = transmitter.PollResponderFunc(func(ctx context.Context, receiver, streamID string, request ssf.Claims) (ssf.Claims, error) {
			answer, err := f.transmitter.PollService().Poll(ctx, receiver, streamID, request)
			if err == nil {
				polled = append(polled, fmt.Sprint(receiver, " ", len(answer["sets"].(map[string]any))))
			}
			return answer, err
		})
	})
	streamID := f.createStream(nil)
	f.publish("CaepSessionRevoked", "alice")
	if sets, _ := f.poll(streamID, nil); len(sets) != 1 || len(polled) != 1 || polled[0] != receiverName+" 1" {
		t.Fatalf("%v %v", sets, polled)
	}
	// and by the poll service of the transmitter where nothing is
	plain := newFixture(t)
	if plain.transmitter.Polls() != transmitter.PollResponder(plain.transmitter.PollService()) {
		t.Fatal("another responder than the poll service")
	}
}

// SsfSetFactory: the jti of a SET and the txn of an event are the application's to make.
func TestIdentifiersOfSETsAreMadeAsTheApplicationSays(t *testing.T) {
	jtis, txns := 0, 0
	f := newFixture(t, func(settings *transmitter.Settings, options *transmitter.Options) {
		settings.MinVerificationInterval = 0
		options.NewID = func() string { jtis++; return fmt.Sprintf("jti-%d", jtis) }
		options.NewTransactionID = func() string { txns++; return fmt.Sprintf("request-%d", txns) }
	})
	first, second := f.create("acme", polling()), f.create("globex", polling())
	published := f.publish("CaepSessionRevoked", "alice")
	if len(published) != 2 || published[0] != "jti-1" || published[1] != "jti-2" {
		t.Fatalf("%v", published)
	}
	// one txn for the SETs of one event, asked for once
	for receiver, stream := range map[string]*ssf.StreamConfiguration{"acme": first, "globex": second} {
		answer, err := f.transmitter.PollService().Poll(ctx, receiver, stream.StreamID(), ssf.Claims{})
		if err != nil {
			t.Fatal(err)
		}
		for _, set := range answer["sets"].(map[string]any) {
			if claims := claimsOf(t, set.(string)); claims["txn"] != "request-1" {
				t.Fatalf("%v", claims)
			}
		}
	}
	// and one for an event about a stream
	if err := f.verify("acme", first, "state"); err != nil || txns != 2 {
		t.Fatalf("%v, asked for %d transaction identifiers", err, txns)
	}
	// a transmitter that makes none sends none
	none := newFixture(t, func(_ *transmitter.Settings, options *transmitter.Options) {
		options.NewTransactionID = func() string { return "" }
	})
	streamID := none.createStream(nil)
	none.publish("CaepSessionRevoked", "alice")
	sets, _ := none.poll(streamID, nil)
	for _, set := range sets {
		if claims := claimsOf(t, set); claims["txn"] != nil || claims["jti"] == nil {
			t.Fatalf("%v", claims)
		}
	}
}
