package transmitter_test

import (
	"context"
	"errors"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/ssf/eventtypes"
	"github.com/easyssf/easyssf-go/transmitter"
)

// SsfStreamRulesTests

func reason(err error) transmitter.Reason {
	if refusal := transmitter.RefusalOf(err); refusal != nil {
		return refusal.Reason
	}
	return 0
}

func TestVerificationRequestedAgainTooSoonIsRefusedUntilTheIntervalHasPassed(t *testing.T) {
	f := newFixture(t)
	streamID := f.createStream(nil)
	streams := f.transmitter.Streams()
	if err := streams.RequestVerification(ctx, receiverName, streamID, "one"); err != nil {
		t.Fatal(err)
	}
	f.clock.Advance(59 * time.Second)
	err := streams.RequestVerification(ctx, receiverName, streamID, "two")
	if reason(err) != transmitter.TooManyRequests || transmitter.RefusalOf(err).RetryAfter != time.Second {
		t.Fatal(err)
	}
	f.clock.Advance(time.Second)
	if err := streams.RequestVerification(ctx, receiverName, streamID, "three"); err != nil {
		t.Fatal(err)
	}
	if sets, _ := f.poll(streamID, nil); len(sets) != 2 {
		t.Fatalf("%v", sets)
	}
	// noted at the stream, where every instance finds it, and not as a change of the stream
	stream, _ := streams.FindEventStream(ctx, streamID)
	if stream.Metadata.Attributes[transmitter.VerificationRequestedAt] == "" || !stream.Metadata.UpdatedAt.Equal(stream.Metadata.CreatedAt) {
		t.Fatalf("%v", stream.Metadata)
	}
}

func TestVerificationRequestedTooSoonIsAnsweredWith429AndWhenToComeBack(t *testing.T) {
	f := newFixture(t)
	streamID := f.createStream(nil)
	f.call("POST", "/verify", bearer, ssf.Claims{"stream_id": streamID})
	f.clock.Advance(1500 * time.Millisecond)
	answer := f.call("POST", "/verify", bearer, ssf.Claims{"stream_id": streamID})
	// whole seconds, and not sooner than it is true
	if answer.status != 429 || answer.header.Get("Retry-After") != "59" || answer.err(t) != "too_many_requests" {
		t.Fatalf("%d %v %s", answer.status, answer.header, answer.body)
	}
}

func TestVerificationTheTransmitterSendsByItselfDoesNotCount(t *testing.T) {
	f := newFixture(t)
	streamID := f.createStream(nil)
	streams := f.transmitter.Streams()
	for range 2 {
		if err := streams.SendVerification(ctx, streamID); err != nil {
			t.Fatal(err)
		}
	}
	if err := streams.RequestVerification(ctx, receiverName, streamID, ""); err != nil {
		t.Fatal(err)
	}
	sets, _ := f.poll(streamID, nil)
	withoutState := 0
	for _, set := range sets {
		token, _ := ssf.ParseEventToken(claimsOf(t, set))
		if ssf.StreamEventsIn(token)[0].State() == "" {
			withoutState++
		}
	}
	if len(sets) != 3 || withoutState != 3 {
		t.Fatalf("%d %d", len(sets), withoutState)
	}
}

func TestVerificationIsNotLimitedWhenTheIntervalIsZero(t *testing.T) {
	f := newFixture(t, func(settings *transmitter.Settings, _ *transmitter.Options) { settings.MinVerificationInterval = 0 })
	created := f.call("POST", "/streams", bearer, ssf.Claims{})
	if _, ok := ssf.NewStreamConfiguration(created.json(t)).MinVerificationInterval(); ok {
		t.Fatal("no interval is not published")
	}
	streamID := created.json(t)["stream_id"].(string)
	for range 3 {
		if err := f.transmitter.Streams().RequestVerification(ctx, receiverName, streamID, ""); err != nil {
			t.Fatal(err)
		}
	}
}

func TestVerificationRequestForADisabledStreamDoesNothingAndIsNotCounted(t *testing.T) {
	f := newFixture(t)
	streamID := f.createStream(nil)
	streams := f.transmitter.Streams()
	if _, err := streams.UpdateStatus(ctx, receiverName, streamID, "disabled", ""); err != nil {
		t.Fatal(err)
	}
	if err := streams.RequestVerification(ctx, receiverName, streamID, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := streams.UpdateStatus(ctx, receiverName, streamID, "enabled", ""); err != nil {
		t.Fatal(err)
	}
	if err := streams.RequestVerification(ctx, receiverName, streamID, ""); err != nil {
		t.Fatal(err)
	}
	if sets, _ := f.poll(streamID, nil); len(sets) != 1 {
		t.Fatalf("%v", sets)
	}
}

func TestNewStreamGetsNoVerificationEventUnlessTheTransmitterSendsOne(t *testing.T) {
	f := newFixture(t)
	if sets, _ := f.poll(f.createStream(nil), nil); len(sets) != 0 {
		t.Fatalf("%v", sets)
	}
}

func TestNewStreamGetsAVerificationEventWithoutStateOnceItsReceiverHasTheAnswer(t *testing.T) {
	f := newFixture(t, func(settings *transmitter.Settings, _ *transmitter.Options) {
		settings.VerifyStreamAfterCreation = true
	})
	// a polled stream has the event from the start
	polled, err := f.transmitter.Streams().CreateStream(ctx, "poller", ssf.NewStreamRequestBuilder().MustBuild())
	if err != nil {
		t.Fatal(err)
	}
	waiting, _ := f.transmitter.Outbox().Entries(ctx, transmitter.OutboxPoll, transmitter.OutboxPending, 10)
	if len(waiting) != 1 || waiting[0].Owner != polled.StreamID() || waiting[0].Type != eventtypes.SSFStreamVerification {
		t.Fatalf("%v", waiting)
	}
	// a pushed one a moment later, when its receiver has the answer that tells it the stream
	f.createStream(pushDelivery("https://rx.example/push", ""))
	if f.push(); len(f.pusher.requests()) != 0 {
		t.Fatal("pushed before the receiver knows its stream")
	}
	f.clock.Advance(1500 * time.Millisecond)
	if f.push(); len(f.pusher.requests()) != 1 {
		t.Fatalf("%v", f.pusher.requests())
	}
	token, _ := ssf.ParseEventToken(claimsOf(t, f.pusher.requests()[0].EncodedSET))
	if events := ssf.StreamEventsIn(token); len(events) != 1 || !events[0].IsVerification() || events[0].State() != "" {
		t.Fatalf("%v", token.Events())
	}
	// and it does not count for the interval
	if err := f.transmitter.Streams().RequestVerification(ctx, "poller", polled.StreamID(), "state"); err != nil {
		t.Fatal(err)
	}
}

func inactive(action transmitter.InactivityAction) func(*transmitter.Settings, *transmitter.Options) {
	return func(settings *transmitter.Settings, _ *transmitter.Options) {
		settings.InactivityTimeout, settings.InactivityAction = time.Hour, action
	}
}

func TestStreamIsNeverExpiredWithoutATimeout(t *testing.T) {
	f := newFixture(t)
	f.createStream(nil)
	f.clock.Advance(1000 * time.Hour)
	if expired, err := f.transmitter.Streams().ExpireInactiveStreams(ctx); err != nil || len(expired) != 0 {
		t.Fatalf("%v %v", expired, err)
	}
}

func TestStreamOfAReceiverThatIsSeenInTimeStaysAsItIs(t *testing.T) {
	f := newFixture(t, inactive(transmitter.InactivityPause))
	created := f.call("POST", "/streams", bearer, ssf.Claims{})
	if timeout, ok := ssf.NewStreamConfiguration(created.json(t)).InactivityTimeout(); !ok || timeout != time.Hour {
		t.Fatal(timeout)
	}
	streamID := created.json(t)["stream_id"].(string)
	for range 4 {
		f.clock.Advance(40 * time.Minute)
		f.poll(streamID, nil)
		if expired, err := f.transmitter.Streams().ExpireInactiveStreams(ctx); err != nil || len(expired) != 0 {
			t.Fatalf("%v %v", expired, err)
		}
	}
}

func TestStreamOfAReceiverThatWentQuietIsPausedAndToldSo(t *testing.T) {
	f := newFixture(t, inactive(transmitter.InactivityPause))
	streamID := f.createStream(nil)
	f.clock.Advance(61 * time.Minute)
	expired, err := f.transmitter.Streams().ExpireInactiveStreams(ctx)
	if err != nil || len(expired) != 1 || !expired[0].IsEnabled() {
		t.Fatalf("%v %v", expired, err)
	}
	status := f.call("GET", "/status?stream_id="+streamID, bearer, nil).json(t)
	if status["status"] != "paused" || !strings.Contains(status["reason"].(string), "3600 seconds") {
		t.Fatalf("%v", status)
	}
	// the one event a paused stream still hands out
	sets, _ := f.poll(streamID, nil)
	if len(sets) != 1 {
		t.Fatalf("%v", sets)
	}
	for _, set := range sets {
		token, _ := ssf.ParseEventToken(claimsOf(t, set))
		if updated := ssf.StreamEventsIn(token)[0]; !updated.IsUpdated() || updated.Status() != "paused" {
			t.Fatalf("%v", token.Events())
		}
	}
	// paused already: left alone
	f.clock.Advance(2 * time.Hour)
	if again, _ := f.transmitter.Streams().ExpireInactiveStreams(ctx); len(again) != 0 {
		t.Fatalf("%v", again)
	}
}

func TestQuietStreamIsDisabledOrDeletedWhenTheSettingsSaySo(t *testing.T) {
	disabling := newFixture(t, inactive(transmitter.InactivityDisable))
	streamID := disabling.createStream(nil)
	disabling.publish("CaepSessionRevoked", "alice")
	disabling.clock.Advance(2 * time.Hour)
	if expired, err := disabling.transmitter.Streams().ExpireInactiveStreams(ctx); err != nil || len(expired) != 1 {
		t.Fatalf("%v %v", expired, err)
	}
	stream, _ := disabling.transmitter.Streams().FindEventStream(ctx, streamID)
	waiting, _ := disabling.transmitter.Outbox().Entries(ctx, transmitter.OutboxPoll, transmitter.OutboxPending, 10)
	if !stream.IsDisabled() || stream.Metadata.Generation != 1 || len(waiting) != 1 || waiting[0].Type != eventtypes.SSFStreamUpdated {
		t.Fatalf("%v %v", stream, waiting)
	}

	deleting := newFixture(t, inactive(transmitter.InactivityDelete))
	deleting.createStream(nil)
	deleting.clock.Advance(2 * time.Hour)
	if expired, err := deleting.transmitter.Streams().ExpireInactiveStreams(ctx); err != nil || len(expired) != 1 {
		t.Fatalf("%v %v", expired, err)
	}
	if streams, _ := deleting.transmitter.Streams().EventStreams(ctx); len(streams) != 0 {
		t.Fatalf("%v", streams)
	}
}

func TestReceiverThatPollsOftenIsNotedNowAndThen(t *testing.T) {
	f := newFixture(t, inactive(transmitter.InactivityPause))
	streamID := f.createStream(nil)
	created, _ := f.transmitter.Streams().FindEventStream(ctx, streamID)
	// a tenth of the timeout after it was noted last at the earliest
	f.clock.Advance(5 * time.Minute)
	f.poll(streamID, nil)
	if stream, _ := f.transmitter.Streams().FindEventStream(ctx, streamID); !stream.Metadata.LastActivityAt.Equal(created.Metadata.LastActivityAt) {
		t.Fatal("noted too soon")
	}
	f.clock.Advance(time.Minute)
	f.poll(streamID, nil)
	stream, _ := f.transmitter.Streams().FindEventStream(ctx, streamID)
	if stream.Metadata.LastActivityAt.Sub(created.Metadata.LastActivityAt) != 6*time.Minute || !stream.Metadata.UpdatedAt.Equal(created.Metadata.UpdatedAt) {
		t.Fatalf("%v", stream.Metadata)
	}
}

func perDeliveryMethod(settings *transmitter.Settings, _ *transmitter.Options) {
	settings.StreamPerDeliveryMethod = true
}

func TestReceiverHasOneStreamUnlessTheTransmitterAllowsOnePerDeliveryMethod(t *testing.T) {
	f := newFixture(t, perDeliveryMethod)
	polled := f.createStream(ssf.Claims{"events_requested": []string{eventtypes.CaepCredentialChange}})
	pushed := pushDelivery("https://rx.example/push", "")
	pushed["events_requested"] = []string{eventtypes.CaepSessionRevoked}
	pushedID := f.createStream(pushed)
	if listed := f.call("GET", "/streams", bearer, nil); !strings.Contains(listed.body, polled) || !strings.Contains(listed.body, pushedID) {
		t.Fatal(listed.body)
	}
}

func TestSecondStreamOfTheSameDeliveryMethodIsRefused(t *testing.T) {
	f := newFixture(t, perDeliveryMethod)
	f.createStream(ssf.Claims{"events_requested": []string{eventtypes.CaepCredentialChange}})
	answer := f.call("POST", "/streams", bearer, ssf.Claims{"events_requested": []string{eventtypes.CaepSessionRevoked}})
	if answer.status != 409 || !strings.Contains(answer.body, "polled already") {
		t.Fatalf("%d %s", answer.status, answer.body)
	}
}

func TestSecondStreamThatDeliversAnEventTypeOfTheFirstIsRefused(t *testing.T) {
	f := newFixture(t, perDeliveryMethod)
	f.createStream(ssf.Claims{"events_requested": []string{eventtypes.CaepCredentialChange, eventtypes.CaepSessionRevoked}})
	pushed := pushDelivery("https://rx.example/push", "")
	pushed["events_requested"] = []string{eventtypes.CaepSessionRevoked}
	if answer := f.call("POST", "/streams", bearer, pushed); answer.status != 409 || !strings.Contains(answer.body, eventtypes.CaepSessionRevoked) {
		t.Fatalf("%d %s", answer.status, answer.body)
	}
}

func TestPushedAndPolledStreamEachGetTheirEventTypes(t *testing.T) {
	f := newFixture(t, perDeliveryMethod)
	polled := f.createStream(ssf.Claims{"events_requested": []string{eventtypes.CaepCredentialChange}})
	pushed := pushDelivery("https://rx.example/push", "")
	pushed["events_requested"] = []string{eventtypes.CaepSessionRevoked}
	f.createStream(pushed)
	f.publish("CaepSessionRevoked", "alice")
	f.publish("CaepCredentialChange", "alice")
	f.push()
	sets, _ := f.poll(polled, nil)
	if len(f.pusher.requests()) != 1 || len(sets) != 1 {
		t.Fatalf("%d pushed, %d polled", len(f.pusher.requests()), len(sets))
	}
}

func TestStreamIsNotChangedIntoTheDeliveryMethodOfTheOther(t *testing.T) {
	f := newFixture(t, perDeliveryMethod)
	polled := f.createStream(ssf.Claims{"events_requested": []string{eventtypes.CaepCredentialChange}})
	pushed := pushDelivery("https://rx.example/push", "")
	pushed["events_requested"] = []string{eventtypes.CaepSessionRevoked}
	f.createStream(pushed)
	change := pushDelivery("https://rx.example/other", "")
	change["stream_id"] = polled
	if answer := f.call("PATCH", "/streams", bearer, change); answer.status != 409 {
		t.Fatalf("%d %s", answer.status, answer.body)
	}
}

func TestEventTypeMovesToTheStreamThatAsksForItWithoutAnEventBeingMissedOrDoubled(t *testing.T) {
	f := newFixture(t, perDeliveryMethod)
	polled := f.createStream(ssf.Claims{"events_requested": []string{eventtypes.CaepCredentialChange, eventtypes.CaepSessionRevoked}})
	pushed := pushDelivery("https://rx.example/push", "")
	pushed["events_requested"] = []string{eventtypes.RiscAccountDisabled}
	pushedID := f.createStream(pushed)
	// the pushed stream asks for an event type the polled one delivers: it moves, in one request
	updated := f.call("PATCH", "/streams", bearer, ssf.Claims{"stream_id": pushedID, "events_requested": []string{eventtypes.RiscAccountDisabled, eventtypes.CaepSessionRevoked}})
	if delivered := ssf.NewStreamConfiguration(updated.json(t)).EventsDelivered(); updated.status != 200 || len(delivered) != 2 {
		t.Fatalf("%d %s", updated.status, updated.body)
	}
	other := ssf.NewStreamConfiguration(f.call("GET", "/streams?stream_id="+polled, bearer, nil).json(t))
	if delivered := other.EventsDelivered(); len(delivered) != 1 || delivered[0] != eventtypes.CaepCredentialChange || len(other.EventsRequested()) != 2 {
		t.Fatalf("%v", other.Claims())
	}
	f.publish("CaepSessionRevoked", "alice")
	f.push()
	if sets, _ := f.poll(polled, nil); len(sets) != 0 || len(f.pusher.requests()) != 1 {
		t.Fatalf("%d polled, %d pushed", len(sets), len(f.pusher.requests()))
	}
}

func TestChangingSomethingElseAboutAStreamTakesNoEventTypeBack(t *testing.T) {
	f := newFixture(t, perDeliveryMethod)
	polled := f.createStream(ssf.Claims{"events_requested": []string{eventtypes.CaepCredentialChange, eventtypes.CaepSessionRevoked}})
	pushed := pushDelivery("https://rx.example/push", "")
	pushed["events_requested"] = []string{eventtypes.RiscAccountDisabled}
	pushedID := f.createStream(pushed)
	f.call("PATCH", "/streams", bearer, ssf.Claims{"stream_id": pushedID, "events_requested": []string{eventtypes.RiscAccountDisabled, eventtypes.CaepSessionRevoked}})
	// the polled stream still asks for the event type it gave away; a change of its description
	// does not take it back
	updated := f.call("PATCH", "/streams", bearer, ssf.Claims{"stream_id": polled, "description": "changed"})
	if delivered := ssf.NewStreamConfiguration(updated.json(t)).EventsDelivered(); len(delivered) != 1 || delivered[0] != eventtypes.CaepCredentialChange {
		t.Fatalf("%v", delivered)
	}
}

func TestEventTypeAStreamGivesUpOrLeavesBehindGoesToTheOtherThatAsksForIt(t *testing.T) {
	f := newFixture(t, perDeliveryMethod)
	polled := f.createStream(ssf.Claims{"events_requested": []string{eventtypes.CaepCredentialChange, eventtypes.CaepSessionRevoked}})
	pushed := pushDelivery("https://rx.example/push", "")
	pushed["events_requested"] = []string{eventtypes.RiscAccountDisabled}
	pushedID := f.createStream(pushed)
	f.call("PATCH", "/streams", bearer, ssf.Claims{"stream_id": pushedID, "events_requested": []string{eventtypes.RiscAccountDisabled, eventtypes.CaepSessionRevoked}})
	delivers := func() []string {
		return ssf.NewStreamConfiguration(f.call("GET", "/streams?stream_id="+polled, bearer, nil).json(t)).EventsDelivered()
	}
	// given up
	f.call("PATCH", "/streams", bearer, ssf.Claims{"stream_id": pushedID, "events_requested": []string{eventtypes.RiscAccountDisabled}})
	if delivered := delivers(); len(delivered) != 2 {
		t.Fatalf("%v", delivered)
	}
	// left behind by a stream that is deleted
	f.call("PATCH", "/streams", bearer, ssf.Claims{"stream_id": pushedID, "events_requested": []string{eventtypes.RiscAccountDisabled, eventtypes.CaepSessionRevoked}})
	if delivered := delivers(); len(delivered) != 1 {
		t.Fatalf("%v", delivered)
	}
	if f.call("DELETE", "/streams?stream_id="+pushedID, bearer, nil).status != 204 {
		t.Fatal("delete")
	}
	if delivered := delivers(); len(delivered) != 2 {
		t.Fatalf("%v", delivered)
	}
}

// SsfStreamAdministrationTests

func TestStreamThatDoesNotExistIsRefused(t *testing.T) {
	streams := newFixture(t).transmitter.Streams()
	if _, err := streams.SetStatus(ctx, "nothing", "paused", ""); reason(err) != transmitter.NotFound {
		t.Fatal(err)
	}
	if reason(streams.Delete(ctx, "nothing")) != transmitter.NotFound || reason(streams.SendVerification(ctx, "nothing")) != transmitter.NotFound {
		t.Fatal("not found")
	}
	if stream, err := streams.FindEventStream(ctx, "nothing"); stream != nil || err != nil {
		t.Fatalf("%v %v", stream, err)
	}
}

func TestStatusThatIsNoneIsRefused(t *testing.T) {
	f := newFixture(t)
	if _, err := f.transmitter.Streams().SetStatus(ctx, f.createStream(nil), "asleep", ""); reason(err) != transmitter.InvalidRequest {
		t.Fatal(err)
	}
}

func TestReceiverThatChangesItsStatusItselfIsNotTold(t *testing.T) {
	f := newFixture(t)
	streamID := f.createStream(nil)
	f.call("POST", "/status", bearer, ssf.Claims{"stream_id": streamID, "status": "paused"})
	if sets, _ := f.poll(streamID, nil); len(sets) != 0 {
		t.Fatalf("%v", sets)
	}
}

func TestPausedStreamIsToldSoAndKeepsEverythingElse(t *testing.T) {
	f := newFixture(t)
	streamID := f.createStream(nil)
	event := f.publish("CaepSessionRevoked", "alice")[0]
	status, err := f.transmitter.Streams().SetStatus(ctx, streamID, "paused", "maintenance")
	if err != nil || !status.IsPaused() || status.Reason != "maintenance" {
		t.Fatalf("%v %v", status, err)
	}
	sets, more := f.poll(streamID, nil)
	if len(sets) != 1 || sets[event] != "" || more {
		t.Fatalf("%v %v", sets, more)
	}
	var told string
	for jti, set := range sets {
		token, _ := ssf.ParseEventToken(claimsOf(t, set))
		updated := ssf.StreamEventsIn(token)[0]
		if !updated.IsUpdated() || updated.Status() != "paused" || updated.Reason() != "maintenance" || token.SubjectID()["id"] != streamID {
			t.Fatalf("%v", token.Claims())
		}
		told = jti
	}
	if _, err := f.transmitter.Streams().SetStatus(ctx, streamID, "enabled", ""); err != nil {
		t.Fatal(err)
	}
	if sets, _ := f.poll(streamID, ssf.Claims{"ack": []string{told}}); len(sets) != 2 || sets[event] == "" {
		t.Fatalf("%v", sets)
	}
}

func TestDisabledStreamIsToldSoAndGetsNothingElse(t *testing.T) {
	f := newFixture(t)
	streamID := f.createStream(nil)
	f.publish("CaepSessionRevoked", "alice")
	if _, err := f.transmitter.Streams().SetStatus(ctx, streamID, "disabled", "abuse"); err != nil {
		t.Fatal(err)
	}
	f.publish("CaepSessionRevoked", "bob")
	sets, _ := f.poll(streamID, nil)
	if len(sets) != 1 {
		t.Fatalf("%v", sets)
	}
	for _, set := range sets {
		token, _ := ssf.ParseEventToken(claimsOf(t, set))
		if updated := ssf.StreamEventsIn(token)[0]; updated.Status() != "disabled" || updated.Reason() != "abuse" {
			t.Fatalf("%v", token.Events())
		}
	}
	if err := f.transmitter.Streams().SendVerification(ctx, streamID); err != nil {
		t.Fatal(err)
	}
	if sets, _ := f.poll(streamID, nil); len(sets) != 1 {
		t.Fatalf("%v", sets)
	}
}

func TestStreamThatHasTheStatusAlreadyIsLeftAlone(t *testing.T) {
	f := newFixture(t)
	streamID := f.createStream(nil)
	before, _ := f.transmitter.Streams().FindEventStream(ctx, streamID)
	f.clock.Advance(time.Minute)
	if _, err := f.transmitter.Streams().SetStatus(ctx, streamID, "enabled", "again"); err != nil {
		t.Fatal(err)
	}
	after, _ := f.transmitter.Streams().FindEventStream(ctx, streamID)
	if sets, _ := f.poll(streamID, nil); len(sets) != 0 || !after.Metadata.UpdatedAt.Equal(before.Metadata.UpdatedAt) || after.Status.Reason != "" {
		t.Fatalf("%v %v", sets, after)
	}
}

func TestAllStreamsAreSeenAndOneIsDeletedWithWhatWaitedForIt(t *testing.T) {
	f := newFixture(t)
	streamID := f.createStream(nil)
	if _, err := f.transmitter.Streams().CreateStream(ctx, "other", ssf.NewStreamRequestBuilder().MustBuild()); err != nil {
		t.Fatal(err)
	}
	f.publish("CaepSessionRevoked", "alice")
	if streams, _ := f.transmitter.Streams().EventStreams(ctx); len(streams) != 2 || streams[0].StreamID() != streamID || streams[1].Receiver != "other" {
		t.Fatalf("%v", streams)
	}
	if err := f.transmitter.Streams().Delete(ctx, streamID); err != nil {
		t.Fatal(err)
	}
	waiting, _ := f.transmitter.Outbox().Entries(ctx, transmitter.OutboxPoll, transmitter.OutboxPending, 10)
	if f.call("GET", "/streams?stream_id="+streamID, bearer, nil).status != 404 || len(waiting) != 1 || waiting[0].Container != "other" {
		t.Fatalf("%v", waiting)
	}
	if deleted, err := f.transmitter.Streams().DeleteStreams(ctx); err != nil || deleted != 1 {
		t.Fatalf("%d %v", deleted, err)
	}
	if counts, _ := f.transmitter.Outbox().Counts(ctx, transmitter.OutboxPoll); len(counts) != 0 {
		t.Fatalf("%v", counts)
	}
}

func TestReceiverMayChangeAStatusTheTransmitterSet(t *testing.T) {
	f := newFixture(t)
	streamID := f.createStream(nil)
	if _, err := f.transmitter.Streams().SetStatus(ctx, streamID, "disabled", ""); err != nil {
		t.Fatal(err)
	}
	if answer := f.call("POST", "/status", bearer, ssf.Claims{"stream_id": streamID, "status": "enabled"}); answer.status != 200 {
		t.Fatal(answer.status)
	}
	if jtis := f.publish("CaepSessionRevoked", "alice"); len(jtis) != 1 {
		t.Fatalf("%v", jtis)
	}
}

// SsfSubjectExclusionTests and SsfStreamSubjectStoreTests

func TestRemovedSubjectIsNotDeliveredAnyMore(t *testing.T) {
	f := newFixture(t)
	streamID := f.createStream(nil)
	streams := f.transmitter.Streams()
	if err := streams.RemoveSubject(ctx, receiverName, streamID, ssf.IssSub(issuer, "alice")); err != nil {
		t.Fatal(err)
	}
	if len(f.publish("CaepSessionRevoked", "alice")) != 0 || len(f.publish("CaepSessionRevoked", "bob")) != 1 {
		t.Fatal("the subject that was removed")
	}
	// not as a member of another either
	jtis, err := f.transmitter.Publish(ctx, ssf.NewGenericEvent("CaepSessionRevoked", nil), ssf.Complex(ssf.IssSub(issuer, "alice"), ssf.Opaque("session-1")))
	if err != nil || len(jtis) != 0 {
		t.Fatalf("%v %v", jtis, err)
	}
	// added again: delivered again; and adding one the stream gets anyway changes nothing
	if err := streams.AddSubject(ctx, receiverName, streamID, ssf.Claims{"sub": "alice", "iss": issuer, "format": "iss_sub"}); err != nil {
		t.Fatal(err)
	}
	if err := streams.AddSubject(ctx, receiverName, streamID, ssf.IssSub(issuer, "carol")); err != nil {
		t.Fatal(err)
	}
	if len(f.publish("CaepSessionRevoked", "alice")) != 1 || len(f.publish("CaepSessionRevoked", "carol")) != 1 {
		t.Fatal("the subject that was added again")
	}
}

func TestRemovalOfOneStreamDoesNotCountForAnother(t *testing.T) {
	f := newFixture(t)
	streamID := f.createStream(nil)
	other, err := f.transmitter.Streams().CreateStream(ctx, "other", ssf.NewStreamRequestBuilder().MustBuild())
	if err != nil {
		t.Fatal(err)
	}
	if err := f.transmitter.Streams().RemoveSubject(ctx, receiverName, streamID, ssf.Email("alice@example.com")); err != nil {
		t.Fatal(err)
	}
	jtis, err := f.transmitter.Publish(ctx, ssf.NewGenericEvent("CaepSessionRevoked", nil), ssf.Email("alice@example.com"))
	waiting, _ := f.transmitter.Outbox().Entries(ctx, transmitter.OutboxPoll, transmitter.OutboxPending, 10)
	if err != nil || len(jtis) != 1 || len(waiting) != 1 || waiting[0].Owner != other.StreamID() {
		t.Fatalf("%v %v %v", jtis, waiting, err)
	}
}

func TestRegistrationOfASubjectIsOfOneKind(t *testing.T) {
	store := transmitter.NewInMemoryStreamSubjectStore()
	alice := ssf.IssSub(issuer, "alice")
	find := func(kind transmitter.SubjectKind) int {
		found, _ := store.FindStreams(ctx, issuer, []ssf.Claims{alice}, kind)
		return len(found)
	}
	_ = store.Register(ctx, issuer, "stream-1", alice, transmitter.Followed)
	_ = store.Register(ctx, issuer, "stream-1", alice, transmitter.Followed)
	_ = store.Register(ctx, issuer, "stream-1", alice, transmitter.Excluded)
	if find(transmitter.Followed) != 0 || find(transmitter.Excluded) != 1 {
		t.Fatal("one registration of a subject with a stream")
	}
	// the same in whatever order its members come, and not that of another tenant
	if found, _ := store.FindStreams(ctx, issuer, []ssf.Claims{{"iss": issuer, "sub": "alice", "format": "iss_sub"}}, transmitter.Excluded); len(found) != 1 {
		t.Fatal("order of the members")
	}
	if found, _ := store.FindStreams(ctx, "https://other.example", []ssf.Claims{alice}, transmitter.Excluded); len(found) != 0 {
		t.Fatal("another tenant")
	}
	_ = store.Register(ctx, issuer, "stream-2", alice, transmitter.Excluded)
	if removed, _ := store.Unregister(ctx, issuer, "stream-1", alice); !removed || find(transmitter.Excluded) != 1 {
		t.Fatal("unregister")
	}
	if removed, _ := store.Unregister(ctx, issuer, "stream-1", alice); removed {
		t.Fatal("unregistered twice")
	}
	_ = store.Clear(ctx, issuer, "stream-2")
	if find(transmitter.Excluded) != 0 {
		t.Fatal("the registrations of a deleted stream are gone")
	}
}

func TestComplexSubjectOfAStreamNeedsAllItsMembersInTheEvent(t *testing.T) {
	f := newFixture(t, func(settings *transmitter.Settings, _ *transmitter.Options) {
		settings.DefaultSubjects = transmitter.DefaultSubjectsNone
	})
	streamID := f.createStream(nil)
	user, session, tenant := ssf.IssSub(issuer, "alice"), ssf.Opaque("session-1"), ssf.Opaque("acme")
	registered := ssf.ComplexMembers(map[string]ssf.Claims{"user": user, "tenant": tenant})
	if err := f.transmitter.Streams().AddSubject(ctx, receiverName, streamID, registered); err != nil {
		t.Fatal(err)
	}
	publish := func(subject ssf.Claims) int {
		jtis, err := f.transmitter.Publish(ctx, ssf.NewGenericEvent("CaepSessionRevoked", nil), subject)
		if err != nil {
			t.Fatal(err)
		}
		return len(jtis)
	}
	if publish(user) != 0 || publish(ssf.Complex(user, session)) != 0 {
		t.Fatal("an event without the tenant is none for the stream")
	}
	if publish(ssf.ComplexMembers(map[string]ssf.Claims{"user": user, "tenant": tenant, "session": session})) != 1 || publish(registered) != 1 {
		t.Fatal("an event with all the members of the registered subject")
	}
	if matching := transmitter.MatchingSubjects(ssf.SubjectFrom(ssf.Complex(user, session))); len(matching) != 6 {
		t.Fatalf("%v", matching)
	}
}

// SsfStreamEventFilterTests

func TestStreamDoesNotGetWhatTheFilterRefusesAlthoughItGetsEverySubject(t *testing.T) {
	var asked []string
	f := newFixture(t, func(_ *transmitter.Settings, options *transmitter.Options) {
		options.EventFilter = func(stream *transmitter.EventStream, eventType string, subject *ssf.Subject) bool {
			asked = append(asked, stream.Receiver+" "+eventtypes.AliasOf(eventType)+" "+subject.Sub())
			return subject.Sub() != "secret-agent"
		}
	})
	streamID := f.createStream(ssf.Claims{"events_requested": []string{eventtypes.CaepSessionRevoked}})
	if len(f.publish("CaepSessionRevoked", "secret-agent")) != 0 || len(f.publish("CaepSessionRevoked", "alice")) != 1 {
		t.Fatal("the filter")
	}
	// asked only for streams that would get the event, and not for events about the stream
	f.publish("CaepCredentialChange", "alice")
	if err := f.transmitter.Streams().SendVerification(ctx, streamID); err != nil {
		t.Fatal(err)
	}
	if len(asked) != 2 || asked[0] != "receiver CaepSessionRevoked secret-agent" {
		t.Fatalf("%v", asked)
	}
}

// SsfPushEndpointPolicyTests, SsfLocalTransmitterTests

func TestAddressThatIsNotPublicIsRefused(t *testing.T) {
	policy := transmitter.StandardPushEndpointPolicy().And(transmitter.PublicAddressesOnly(func(_ context.Context, host string) []net.IP {
		switch host {
		case "internal.example":
			return []net.IP{net.ParseIP("93.184.216.34"), net.ParseIP("10.0.0.7")}
		case "public.example":
			return []net.IP{net.ParseIP("93.184.216.34"), net.ParseIP("2606:2800:220:1:248:1893:25c8:1946")}
		}
		return nil
	}))
	settings := transmitter.NewSettings(issuer)
	refusal := func(endpoint string) string {
		parsed, _ := url.Parse(endpoint)
		return policy(ctx, parsed, transmitter.PushEndpointContext{Settings: settings, Receiver: receiverName})
	}
	for _, endpoint := range []string{"https://127.0.0.1/push", "https://10.1.2.3/push", "https://192.168.1.1/push", "https://172.16.0.1/push",
		"https://169.254.169.254/latest/meta-data", "https://100.64.0.1/push", "https://0.0.0.0/push", "https://[::1]/push", "https://[fd00::1]/push",
		"https://[fe80::1]/push", "https://224.0.0.1/push", "https://internal.example/push"} {
		if !strings.Contains(refusal(endpoint), "private network") {
			t.Fatalf("%s: %q", endpoint, refusal(endpoint))
		}
	}
	for _, endpoint := range []string{"https://93.184.216.34/push", "https://public.example/push", "https://unknown.example/push", "https://100.128.0.1/push"} {
		if refusal(endpoint) != "" {
			t.Fatalf("%s: %q", endpoint, refusal(endpoint))
		}
	}
	// the reason of the first that refuses
	if got := refusal("http://10.1.2.3/push"); !strings.Contains(got, "https") {
		t.Fatal(got)
	}
}

func TestPolicyOfTheApplicationSaysWhereTheTransmitterPushesForAReceiver(t *testing.T) {
	f := newFixture(t, func(_ *transmitter.Settings, options *transmitter.Options) {
		options.PushEndpointPolicy = transmitter.StandardPushEndpointPolicy().And(
			func(_ context.Context, endpoint *url.URL, of transmitter.PushEndpointContext) string {
				if endpoint.Hostname() != of.Receiver+".example" {
					return "delivery.endpoint_url is not one this receiver may use"
				}
				return ""
			})
	})
	if answer := f.call("POST", "/streams", bearer, pushDelivery("https://other.example/push", "")); answer.status != 400 || !strings.Contains(answer.body, "may use") {
		t.Fatalf("%d %s", answer.status, answer.body)
	}
	f.createStream(pushDelivery("https://receiver.example/push", ""))
}

func TestDoesNotPushWithoutTLSUnlessItIsToldTo(t *testing.T) {
	local := func(patterns ...string) *fixture {
		return newFixture(t, func(settings *transmitter.Settings, _ *transmitter.Options) {
			*settings = transmitter.NewSettings("http://localhost:9000")
			settings.InsecurePushEndpointPatterns = patterns
		})
	}
	create := func(f *fixture, endpoint string) int {
		return callHandler(t, f.endpoints, "POST", "http://localhost:9000/streams", bearer, pushDelivery(endpoint, "")).status
	}
	// a transmitter on the machine of a developer publishes its endpoints without TLS, and
	// pushes over https all the same
	f := local()
	metadata := callHandler(t, f.endpoints, "GET", "http://localhost:9000/.well-known/ssf-configuration", "", nil)
	if !f.transmitter.Settings().IsLocal() || metadata.status != 200 || metadata.json(t)["jwks_uri"] != "http://localhost:9000/jwks" {
		t.Fatalf("%d %s", metadata.status, metadata.body)
	}
	if create(f, "http://localhost:9001/ssf/push") != 400 || create(f, "https://rx.example/push") != 201 {
		t.Fatal("https only")
	}
	// and is not reached under another host
	if callHandler(t, f.endpoints, "GET", "http://tx.example:9000/.well-known/ssf-configuration", "", nil).status != 404 {
		t.Fatal("another host")
	}
	// to the URLs it is told and to no other
	f = local("http://localhost:9001/ssf/*")
	if create(f, "http://localhost:9002/ssf/push") != 400 || create(f, "http://localhost:9001/other") != 400 ||
		create(f, "http://localhost:9001/ssf/../admin") != 400 || create(f, "http://localhost:9001/ssf/push") != 201 {
		t.Fatal("the URLs it is told")
	}
	// anywhere if it is told so
	if f = local("http://*"); create(f, "http://rx.example/push") != 201 {
		t.Fatal("anywhere")
	}
}

func TestPatternForURLsWithTLSIsNoneForInsecureOnes(t *testing.T) {
	for _, pattern := range []string{"https://rx.example/*", "https://*", "localhost", "http://*.example/push", "http://rx.example", " "} {
		settings := transmitter.NewSettings(issuer)
		settings.InsecurePushEndpointPatterns = []string{pattern}
		if err := settings.Validate(); err == nil {
			t.Fatal(pattern)
		}
	}
	patterns := []string{"https://rx.example/ssf/push", "https://other.example:8443/hooks/*"}
	if err := transmitter.ValidatePushEndpointPatterns(patterns); err != nil {
		t.Fatal(err)
	}
	for endpoint, expected := range map[string]bool{"https://rx.example/ssf/push": true, "https://RX.example:443/ssf/push": true,
		"https://rx.example/ssf/push?x=1": false, "https://rx.example/ssf/push/more": false, "https://other.example:8443/hooks/a/b?c=d": true,
		"https://other.example/hooks/a": false, "https://user@rx.example/ssf/push": false, "https://other.example:8443/hooks/%2e%2e/x": false} {
		parsed, _ := url.Parse(endpoint)
		if transmitter.MatchesPushEndpointPattern(patterns, parsed) != expected {
			t.Fatal(endpoint)
		}
	}
}

// SsfSecretStoreTests

// vault is a secret store that keeps the secrets apart and hands out references.
type vault struct {
	secrets map[string]string
	away    bool
}

func (v *vault) Store(_ context.Context, of transmitter.SecretContext, secret string) (string, error) {
	if v.away {
		return "", errors.New("the vault is away")
	}
	reference := "vault:" + of.Receiver + "/" + of.StreamID
	v.secrets[reference] = secret
	return reference, nil
}

func (v *vault) Resolve(_ context.Context, _ transmitter.SecretContext, reference string) (string, error) {
	if v.away {
		return "", errors.New("the vault is away: https://vault.example/v1/secret?token=v4ult")
	}
	return v.secrets[reference], nil
}

func (v *vault) Delete(_ context.Context, _ transmitter.SecretContext, reference string) error {
	delete(v.secrets, reference)
	return nil
}

func withVault(secrets *vault) func(*transmitter.Settings, *transmitter.Options) {
	return func(_ *transmitter.Settings, options *transmitter.Options) { options.SecretStore = secrets }
}

func TestStreamIsKeptWithWhatStandsForItsHeader(t *testing.T) {
	secrets := &vault{secrets: map[string]string{}}
	f := newFixture(t, withVault(secrets))
	streamID := f.createStream(pushDelivery("https://rx.example/push", "Bearer of-the-receiver"))
	stream, _ := f.transmitter.Streams().FindEventStream(ctx, streamID)
	if reference := stream.PushAuthorizationReference(); reference != "vault:receiver/"+streamID || secrets.secrets[reference] != "Bearer of-the-receiver" {
		t.Fatalf("%q %v", reference, secrets.secrets)
	}
	// the push carries the header, and nobody reads it
	f.publish("CaepSessionRevoked", "alice")
	f.push()
	if pushed := f.pusher.requests(); len(pushed) != 1 || pushed[0].AuthorizationHeader != "Bearer of-the-receiver" {
		t.Fatalf("%+v", pushed)
	}
	if read := f.call("GET", "/streams?stream_id="+streamID, bearer, nil); strings.Contains(read.body, "of-the-receiver") || strings.Contains(read.body, "vault:") {
		t.Fatal(read.body)
	}
}

func TestNothingIsPushedWithoutTheHeaderWhenItCannotBeHad(t *testing.T) {
	secrets := &vault{secrets: map[string]string{}}
	f := newFixture(t, withVault(secrets))
	f.createStream(pushDelivery("https://rx.example/push", "Bearer of-the-receiver"))
	f.publish("CaepSessionRevoked", "alice")
	secrets.away = true
	if summary := f.push(); summary.Retried != 1 || len(f.pusher.requests()) != 0 {
		t.Fatalf("%+v", summary)
	}
	secrets.away = false
	f.clock.Advance(time.Second)
	if summary := f.push(); summary.Delivered != 1 || len(f.pusher.requests()) != 1 {
		t.Fatalf("%+v", summary)
	}
}

func TestChangedHeaderIsPutAwayAndAChangeOfSomethingElseLeavesItAlone(t *testing.T) {
	secrets := &vault{secrets: map[string]string{}}
	f := newFixture(t, withVault(secrets))
	streamID := f.createStream(pushDelivery("https://rx.example/push", "Bearer first"))
	f.call("PATCH", "/streams", bearer, ssf.Claims{"stream_id": streamID, "description": "changed"})
	if len(secrets.secrets) != 1 || secrets.secrets["vault:receiver/"+streamID] != "Bearer first" {
		t.Fatalf("%v", secrets.secrets)
	}
	change := pushDelivery("https://rx.example/push", "Bearer second")
	change["stream_id"] = streamID
	if f.call("PATCH", "/streams", bearer, change).status != 200 || secrets.secrets["vault:receiver/"+streamID] != "Bearer second" {
		t.Fatalf("%v", secrets.secrets)
	}
	// a delivery without a header takes it away, and so does the end of the stream
	change = pushDelivery("https://rx.example/push", "")
	change["stream_id"] = streamID
	if f.call("PATCH", "/streams", bearer, change).status != 200 || len(secrets.secrets) != 0 {
		t.Fatalf("%v", secrets.secrets)
	}
	change = pushDelivery("https://rx.example/push", "Bearer third")
	change["stream_id"] = streamID
	f.call("PATCH", "/streams", bearer, change)
	if f.call("DELETE", "/streams?stream_id="+streamID, bearer, nil).status != 204 || len(secrets.secrets) != 0 {
		t.Fatalf("%v", secrets.secrets)
	}
}

func TestStreamThatIsRefusedLeavesNoSecret(t *testing.T) {
	secrets := &vault{secrets: map[string]string{}}
	f := newFixture(t, withVault(secrets))
	f.createStream(nil)
	if answer := f.call("POST", "/streams", bearer, pushDelivery("https://rx.example/push", "Bearer of-the-receiver")); answer.status != 409 || len(secrets.secrets) != 0 {
		t.Fatalf("%d %v", answer.status, secrets.secrets)
	}
	// and a stream without a header asks for no secret
	secrets.away = true
	other, err := f.transmitter.Streams().CreateStream(ctx, "other", ssf.PushRequest(mustURL(t, "https://rx.example/push"), "", nil, ""))
	if err != nil || other == nil {
		t.Fatal(err)
	}
}

// SsfEventStreamTests

func TestStreamIsPrintedWithoutItsSecrets(t *testing.T) {
	f := newFixture(t)
	streamID := f.createStream(pushDelivery("https://rx.example/push", "Bearer of-the-receiver"))
	stream, _ := f.transmitter.Streams().FindEventStream(ctx, streamID)
	stream.Metadata = stream.Metadata.WithAttribute("approved-by", "carol")
	if text := stream.String(); strings.Contains(text, "of-the-receiver") || strings.Contains(text, "carol") || !strings.Contains(text, "approved-by") {
		t.Fatal(text)
	}
	if removed := stream.Metadata.WithAttribute("approved-by", ""); len(removed.Attributes) != 0 || len(stream.Metadata.Attributes) != 1 {
		t.Fatal("attributes are changed in a copy")
	}
	if !stream.IsPush() || stream.Issuer() != issuer || !stream.Delivers(eventtypes.CaepSessionRevoked) || stream.Delivers("https://vendor.example/other") {
		t.Fatalf("%v", stream)
	}
}

// What a secret store returns may name where it keeps the secrets, a vault that is away its
// URL with a token. The last error of the entry has its type.
func TestSecretStoreThatFailsIsNamedByItsTypeInTheOutbox(t *testing.T) {
	secrets := &vault{secrets: map[string]string{}}
	var outbox *transmitter.InMemoryOutboxStore
	f := newFixture(t, withVault(secrets), func(_ *transmitter.Settings, options *transmitter.Options) {
		outbox = transmitter.NewInMemoryOutboxStore(options.Clock)
		options.OutboxStore = outbox
	})
	streamID := f.createStream(pushDelivery("https://rx.example/push", "Bearer of-the-receiver"))
	jti := f.publish("CaepSessionRevoked", "alice")[0]
	secrets.away = true
	if summary := f.push(); summary.Retried != 1 || len(f.pusher.requests()) != 0 {
		t.Fatalf("%+v", summary)
	}
	waiting, err := outbox.Find(ctx, transmitter.OutboxOwner{Kind: transmitter.OutboxPush, Issuer: issuer, Name: streamID}, jti)
	if err != nil || waiting == nil || waiting.Attempts != 1 || waiting.LastError != "the authorization of the push could not be had: *errors.errorString" {
		t.Fatalf("%+v %v", waiting, err)
	}
}

// Nothing of SSF logs in with a password in a URL: a push is authorized with the
// authorization_header of the stream (SSF 1.0, section 6.1.1). A push endpoint with user
// information is refused where a stream names it, and by the rule of the library for one that
// is kept from before that was so.
func TestPushEndpointWithUserInformationIsRefusedForAStream(t *testing.T) {
	f := newFixture(t)
	refused := f.call("POST", "/streams", bearer, pushDelivery("https://user:pw0rd@rx.example/push", "Bearer of-the-receiver"))
	if refused.status != 400 || !strings.Contains(refused.body, "user information") || strings.Contains(refused.body, "pw0rd") {
		t.Fatalf("%d %s", refused.status, refused.body)
	}
	settings := transmitter.NewSettings(issuer)
	policy := transmitter.StandardPushEndpointPolicy()
	if refusal := policy(ctx, mustURL(t, "https://user:pw0rd@rx.example/push"), transmitter.PushEndpointContext{Settings: settings}); refusal != "delivery.endpoint_url must not have user information" {
		t.Fatal(refusal)
	}
	if refusal := policy(ctx, mustURL(t, "https://rx.example/push"), transmitter.PushEndpointContext{Settings: settings}); refusal != "" {
		t.Fatal(refusal)
	}
}
