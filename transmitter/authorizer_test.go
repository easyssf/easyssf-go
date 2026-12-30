package transmitter_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/easyssf/easyssf-go/transmitter"
)

// SsfTransmitterAuthorizerTests: what the application operates a transmitter with asks its
// authorizer first.

// operator is who operates the transmitter of a test: what it may do, and what was asked.
type operator struct {
	mu sync.Mutex
	// allowed is what the caller may do; everything else is refused.
	allowed map[transmitter.Operation]bool
	// asked is what was asked: the operation, the receiver and whether a stream was named.
	asked []string
}

func (o *operator) authorize(_ context.Context, operation transmitter.Operation, of transmitter.OperationContext) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if of.Issuer != issuer {
		return fmt.Errorf("asked for the transmitter %q", of.Issuer)
	}
	o.asked = append(o.asked, fmt.Sprint(operation, " ", of.Receiver, " ", of.StreamID != ""))
	if !o.allowed[operation] {
		return &transmitter.AccessDeniedError{Operation: operation}
	}
	return nil
}

func (o *operator) allow(operations ...transmitter.Operation) {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, operation := range operations {
		o.allowed[operation] = true
	}
}

func operated(t *testing.T) (*fixture, *operator) {
	t.Helper()
	who := &operator{allowed: map[transmitter.Operation]bool{}}
	return newFixture(t, func(_ *transmitter.Settings, options *transmitter.Options) { options.Authorizer = who.authorize }), who
}

func assertDenied(t *testing.T, operation transmitter.Operation, err error) {
	t.Helper()
	var denied *transmitter.AccessDeniedError
	if !errors.As(err, &denied) || denied.Operation != operation {
		t.Fatalf("%s is not refused: %v", operation, err)
	}
}

var system = transmitter.AsSystem(ctx)

func TestCallerThatMayNotIsRefusedEveryOperationOnStreamsAndNothingIsDone(t *testing.T) {
	f, _ := operated(t)
	streamID := f.create("acme", polling()).StreamID()
	streams := f.transmitter.Streams()
	all, err := streams.EventStreams(ctx)
	assertDenied(t, transmitter.OperationStreamRead, err)
	found, err := streams.FindEventStream(ctx, streamID)
	assertDenied(t, transmitter.OperationStreamRead, err)
	status, err := streams.SetStatus(ctx, streamID, "paused", "")
	assertDenied(t, transmitter.OperationStreamStatus, err)
	assertDenied(t, transmitter.OperationStreamVerify, streams.SendVerification(ctx, streamID))
	expired, err := streams.ExpireInactiveStreams(ctx)
	assertDenied(t, transmitter.OperationStreamExpire, err)
	assertDenied(t, transmitter.OperationStreamDelete, streams.Delete(ctx, streamID))
	if all != nil || found != nil || status != nil || expired != nil {
		t.Fatal("a caller that may not is told something")
	}
	// the stream is as it was, and nothing was queued for it
	if kept, err := streams.FindEventStream(system, streamID); err != nil || kept == nil || kept.Status.Status != "enabled" {
		t.Fatalf("%v %v", kept, err)
	}
	if counts, err := f.transmitter.Outbox().Counts(system, transmitter.OutboxPoll); err != nil || len(counts) != 0 {
		t.Fatalf("%v %v", counts, err)
	}
}

func TestCallerThatMayNotIsRefusedEveryOperationOnTheOutboxAndNothingIsDone(t *testing.T) {
	f, _ := operated(t)
	f.create("acme", polling())
	f.publish("CaepSessionRevoked", "alice")
	outbox := f.transmitter.Outbox()
	pending, err := outbox.Entries(system, transmitter.OutboxPoll, transmitter.OutboxPending, 10)
	if err != nil || len(pending) != 1 {
		t.Fatalf("%v %v", pending, err)
	}
	entry := pending[0]
	_, err = outbox.Counts(ctx, transmitter.OutboxPoll)
	assertDenied(t, transmitter.OperationOutboxRead, err)
	_, err = outbox.DeadLetters(ctx, transmitter.OutboxPoll, 10)
	assertDenied(t, transmitter.OperationOutboxRead, err)
	found, err := outbox.Entry(ctx, entry.ID)
	assertDenied(t, transmitter.OperationOutboxRead, err)
	retried, err := outbox.Retry(ctx, transmitter.OutboxPoll, []string{entry.ID})
	assertDenied(t, transmitter.OperationOutboxRetry, err)
	deleted, err := outbox.Delete(ctx, transmitter.OutboxPoll, []string{entry.ID})
	assertDenied(t, transmitter.OperationOutboxDelete, err)
	if found != nil || retried != 0 || deleted != 0 {
		t.Fatal("something was done for a caller that may not")
	}
	if kept, err := outbox.Entry(system, entry.ID); err != nil || kept == nil {
		t.Fatalf("%v %v", kept, err)
	}
}

func TestCallerThatMayNotLookDoesNotLearnWhetherAStreamIsThere(t *testing.T) {
	f, _ := operated(t)
	_, err := f.transmitter.Streams().FindEventStream(ctx, "no-such-stream")
	assertDenied(t, transmitter.OperationStreamRead, err)
	// the same answer as for a stream that is there, and not that there is none
	assertDenied(t, transmitter.OperationStreamStatus, func() error {
		_, err := f.transmitter.Streams().SetStatus(ctx, "no-such-stream", "paused", "")
		return err
	}())
	_, err = f.transmitter.Outbox().Entry(ctx, "none")
	assertDenied(t, transmitter.OperationOutboxRead, err)
}

func TestWhatAReceiverDoesWithItsStreamAndWhatIsPublishedIsNotAsked(t *testing.T) {
	f, who := operated(t)
	stream := f.create("acme", polling())
	f.publish("CaepSessionRevoked", "alice")
	if f.polled("acme", stream) != 1 {
		t.Fatal("not polled")
	}
	if err := f.transmitter.Streams().DeleteStream(ctx, "acme", stream.StreamID()); err != nil {
		t.Fatal(err)
	}
	if len(who.asked) != 0 {
		t.Fatalf("%v", who.asked)
	}
}

func TestAuthorizerIsAskedWithTheReceiverOfTheStreamWhereThereIsOne(t *testing.T) {
	f, who := operated(t)
	who.allow(transmitter.Operations()...)
	streamID := f.create("acme", polling()).StreamID()
	streams := f.transmitter.Streams()
	if all, err := streams.EventStreams(ctx); err != nil || len(all) != 1 {
		t.Fatalf("%v %v", all, err)
	}
	if status, err := streams.SetStatus(ctx, streamID, "paused", "maintenance"); err != nil || status.Status != "paused" {
		t.Fatalf("%v %v", status, err)
	}
	if none, err := streams.FindEventStream(ctx, "no-such-stream"); err != nil || none != nil {
		t.Fatalf("%v %v", none, err)
	}
	// the stream updated event of the pause
	outbox := f.transmitter.Outbox()
	pending, err := outbox.Entries(ctx, transmitter.OutboxPoll, transmitter.OutboxPending, 10)
	if err != nil || len(pending) != 1 {
		t.Fatalf("%v %v", pending, err)
	}
	if entry, err := outbox.Entry(ctx, pending[0].ID); err != nil || entry == nil {
		t.Fatalf("%v %v", entry, err)
	}
	expected := []string{"stream:read  false", "stream:status acme true", "stream:read  true", "outbox:read  false", "outbox:read acme true"}
	if !reflect.DeepEqual(who.asked, expected) {
		t.Fatalf("%q", who.asked)
	}
}

func TestApplicationItselfIsNotAskedWithItsContextButIsWithAnother(t *testing.T) {
	f, who := operated(t)
	streamID := f.create("acme", polling()).StreamID()
	streams := f.transmitter.Streams()
	// also with a context that was marked twice
	if err := streams.SendVerification(transmitter.AsSystem(system), streamID); err != nil {
		t.Fatal(err)
	}
	if status, err := streams.SetStatus(system, streamID, "disabled", ""); err != nil || status.Status != "disabled" {
		t.Fatalf("%v %v", status, err)
	}
	if expired, err := streams.ExpireInactiveStreams(system); err != nil || len(expired) != 0 {
		t.Fatalf("%v %v", expired, err)
	}
	if len(who.asked) != 0 || !transmitter.IsSystem(system) || transmitter.IsSystem(ctx) {
		t.Fatalf("%v", who.asked)
	}
	// and a caller is asked all the same
	_, err := streams.EventStreams(ctx)
	assertDenied(t, transmitter.OperationStreamRead, err)
	if !reflect.DeepEqual(who.asked, []string{"stream:read  false"}) {
		t.Fatalf("%q", who.asked)
	}
}

// Whoever may expire streams is not asked again for each stream it pauses, and a transmitter
// that expires them by itself is not asked at all.
func TestExpiringInactiveStreamsIsOneOperation(t *testing.T) {
	who := &operator{allowed: map[transmitter.Operation]bool{transmitter.OperationStreamExpire: true}}
	inactive := newFixture(t, func(settings *transmitter.Settings, options *transmitter.Options) {
		settings.InactivityTimeout, options.Authorizer = time.Hour, who.authorize
	})
	stream := inactive.create("acme", polling())
	inactive.clock.Advance(2 * time.Hour)
	expired, err := inactive.transmitter.Streams().ExpireInactiveStreams(ctx)
	if err != nil || len(expired) != 1 || expired[0].StreamID() != stream.StreamID() {
		t.Fatalf("%v %v", expired, err)
	}
	if !reflect.DeepEqual(who.asked, []string{"stream:expire  false"}) {
		t.Fatalf("%q", who.asked)
	}
	if status := inactive.statusOf("acme", stream); status != "paused" {
		t.Fatalf("the stream is %s", status)
	}
}

func TestEverythingIsAllowedWithoutAnAuthorizer(t *testing.T) {
	f := newFixture(t)
	if all, err := f.transmitter.Streams().EventStreams(ctx); err != nil || len(all) != 0 {
		t.Fatalf("%v %v", all, err)
	}
	if counts, err := f.transmitter.Outbox().Counts(ctx, transmitter.OutboxPush); err != nil || len(counts) != 0 {
		t.Fatalf("%v %v", counts, err)
	}
}

func TestOperationIsNamedByWhatItIsAboutAndWhatItDoes(t *testing.T) {
	if transmitter.OperationStreamDelete != "stream:delete" || transmitter.OperationOutboxRead.Resource() != "outbox" ||
		transmitter.OperationOutboxRead.Action() != "read" || !transmitter.OperationOutboxRead.IsRead() || transmitter.OperationOutboxRetry.IsRead() ||
		len(transmitter.Operations()) != 8 {
		t.Fatal("the operations")
	}
	denied := &transmitter.AccessDeniedError{Operation: transmitter.OperationStreamDelete}
	if denied.Error() != "not allowed: stream:delete" || (&transmitter.AccessDeniedError{Message: "ask an administrator"}).Error() != "ask an administrator" {
		t.Fatal(denied)
	}
}
