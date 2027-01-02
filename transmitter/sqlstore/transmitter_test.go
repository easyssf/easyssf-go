package sqlstore_test

import (
	"context"
	"database/sql"
	"errors"
	"github.com/easyssf/easyssf-go/sqlcore"
	"github.com/easyssf/easyssf-go/ssftest"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/transmitter"
	"github.com/easyssf/easyssf-go/transmitter/sqlstore"
)

// JdbcSsfTransmitterTests: a transmitter that keeps what it knows in a database

var (
	signerOnce   sync.Once
	sharedSigner *transmitter.KeySigner
)

func signer(t *testing.T) *transmitter.KeySigner {
	t.Helper()
	signerOnce.Do(func() {
		generated, err := transmitter.GenerateKeySigner()
		must(t, err)
		sharedSigner = generated
	})
	return sharedSigner
}

// counting is a pusher that counts what it pushes, by jti.
type counting struct {
	mu     sync.Mutex
	pushed []string
}

func (c *counting) Push(_ context.Context, request transmitter.PushRequest) transmitter.PushResult {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pushed = append(c.pushed, request.EncodedSET)
	return transmitter.PushResult{Outcome: transmitter.PushAccepted, Status: 202}
}

func (c *counting) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.pushed)
}

// node is a transmitter on the database, as one of the instances of an application.
func node(t *testing.T, db database, clock *testClock, pusher transmitter.SETPusher, change func(settings *transmitter.Settings)) *transmitter.Transmitter {
	t.Helper()
	settings := transmitter.NewSettings(issuer)
	if change != nil {
		change(&settings)
	}
	stores := sqlstore.NewStores(db.ops, prefix, clock.Now)
	// nothing is pushed behind the back of a test: it pushes when it says so
	built, err := transmitter.New(settings, signer(t), stores.Options(transmitter.Options{Pusher: pusher, Clock: clock.Now, Execute: func(func()) {}}))
	must(t, err)
	t.Cleanup(func() { built.Stop(ctx) })
	return built
}

func publish(t *testing.T, tx *transmitter.Transmitter, user string) []string {
	t.Helper()
	jtis, err := tx.Publish(ctx, ssf.NewGenericEvent("CaepSessionRevoked", nil), ssf.IssSub(issuer, user))
	must(t, err)
	return jtis
}

func poll(t *testing.T, tx *transmitter.Transmitter, streamID string, request ssf.Claims) map[string]any {
	t.Helper()
	if request == nil {
		request = ssf.Claims{}
	}
	answer, err := tx.PollService().Poll(ctx, rx, streamID, request)
	must(t, err)
	return answer["sets"].(map[string]any)
}

func TestStreamAndWhatWaitsForItSurviveARestart(t *testing.T) {
	each(t, func(t *testing.T, db database) {
		clock := newTestClock()
		first := node(t, db, clock, &counting{}, nil)
		created, err := first.Streams().CreateStream(ctx, rx, ssf.NewStreamRequestBuilder().EventsRequested("CaepSessionRevoked").Description("mine").MustBuild())
		must(t, err)
		must(t, first.Streams().RemoveSubject(ctx, rx, created.StreamID(), ssf.IssSub(issuer, "mallory")))
		jtis := publish(t, first, "alice")
		first.Stop(ctx)

		second := node(t, db, clock, &counting{}, nil)
		read, err := second.Streams().Stream(ctx, rx, created.StreamID())
		if err != nil || read.Description() != "mine" || read.DeliveryEndpointURL().String() != issuer+"/poll/"+created.StreamID() {
			t.Fatalf("%v %v", read, err)
		}
		if sets := poll(t, second, created.StreamID(), nil); len(sets) != 1 || sets[jtis[0]] == nil {
			t.Fatalf("%v", sets)
		}
		if len(publish(t, second, "mallory")) != 0 || len(publish(t, second, "bob")) != 1 {
			t.Fatal("the subjects a receiver removed are remembered")
		}
	})
}

func TestPolledSetsAreFetchedAndAcknowledged(t *testing.T) {
	each(t, func(t *testing.T, db database) {
		tx := node(t, db, newTestClock(), &counting{}, nil)
		created, err := tx.Streams().CreateStream(ctx, rx, ssf.NewStreamRequestBuilder().MustBuild())
		must(t, err)
		first, second := publish(t, tx, "alice")[0], publish(t, tx, "bob")[0]
		sets := poll(t, tx, created.StreamID(), ssf.Claims{"maxEvents": 1})
		if len(sets) != 1 || sets[first] == nil {
			t.Fatalf("%v", sets)
		}
		sets = poll(t, tx, created.StreamID(), ssf.Claims{"ack": []any{first}})
		if len(sets) != 1 || sets[second] == nil {
			t.Fatalf("%v", sets)
		}
		// under an idempotency key an event is queued once, also after it was acknowledged
		key := transmitter.Publication{IdempotencyKey: "logout-4711"}
		for range 2 {
			jtis, err := tx.PublishWith(ctx, ssf.NewGenericEvent("CaepSessionRevoked", nil), ssf.IssSub(issuer, "carol"), key)
			if err != nil || len(jtis) != 1 {
				t.Fatalf("%v %v", jtis, err)
			}
		}
		counts, err := tx.Outbox().Counts(ctx, transmitter.OutboxPoll)
		if err != nil || counts[transmitter.OutboxDelivered] != 1 || counts[transmitter.OutboxPending] != 2 {
			t.Fatalf("%v %v", counts, err)
		}
	})
}

func TestPausedStreamKeepsItsSetsAndADisabledOneDropsThem(t *testing.T) {
	each(t, func(t *testing.T, db database) {
		tx := node(t, db, newTestClock(), &counting{}, nil)
		created, err := tx.Streams().CreateStream(ctx, rx, ssf.NewStreamRequestBuilder().MustBuild())
		must(t, err)
		streamID := created.StreamID()
		publish(t, tx, "alice")
		_, err = tx.Streams().UpdateStatus(ctx, rx, streamID, "paused", "")
		must(t, err)
		publish(t, tx, "bob")
		if sets := poll(t, tx, streamID, nil); len(sets) != 0 {
			t.Fatalf("%v", sets)
		}
		_, err = tx.Streams().UpdateStatus(ctx, rx, streamID, "enabled", "")
		must(t, err)
		if sets := poll(t, tx, streamID, nil); len(sets) != 2 {
			t.Fatalf("%v", sets)
		}
		// the transmitter disables it: what waits is dropped, and the event that says so stays
		_, err = tx.Streams().SetStatus(ctx, streamID, "disabled", "abuse")
		must(t, err)
		sets := poll(t, tx, streamID, nil)
		stream, _ := tx.Streams().FindEventStream(ctx, streamID)
		if len(sets) != 1 || stream.Metadata.Generation != 1 || len(publish(t, tx, "carol")) != 0 {
			t.Fatalf("%v %v", sets, stream)
		}
	})
}

func TestStreamThatBecomesPushedGetsWhatWaitedToBeFetched(t *testing.T) {
	each(t, func(t *testing.T, db database) {
		pusher := &counting{}
		tx := node(t, db, newTestClock(), pusher, nil)
		created, err := tx.Streams().CreateStream(ctx, rx, ssf.NewStreamRequestBuilder().MustBuild())
		must(t, err)
		publish(t, tx, "alice")
		_, err = tx.Streams().UpdateStream(ctx, rx, created.StreamID(),
			ssf.NewStreamRequestBuilder().Delivery(ssf.PushDelivery(mustURL(t, "https://rx.example/push")).WithAuthorizationHeader("Bearer of-the-receiver")).MustBuild())
		must(t, err)
		if summary := tx.OutboxDelivery().PushDrainer().Tick(ctx); summary.Delivered != 1 || pusher.count() != 1 {
			t.Fatalf("%+v", summary)
		}
	})
}

func TestTwoNodesPushASetOnce(t *testing.T) {
	each(t, func(t *testing.T, db database) {
		clock := newTestClock()
		pusher := &counting{}
		one, two := node(t, db, clock, pusher, nil), node(t, db, clock, pusher, nil)
		// a stream a receiver created at one node is known to the other
		_, err := one.Streams().CreateStream(ctx, rx, ssf.NewStreamRequestBuilder().Delivery(ssf.PushDelivery(mustURL(t, "https://rx.example/push"))).MustBuild())
		must(t, err)
		_, err = one.Streams().CreateStream(ctx, "other", ssf.NewStreamRequestBuilder().Delivery(ssf.PushDelivery(mustURL(t, "https://rx.example/other"))).MustBuild())
		must(t, err)
		if streams, err := two.Streams().EventStreams(ctx); err != nil || len(streams) != 2 {
			t.Fatalf("%v %v", streams, err)
		}
		for range 5 {
			publish(t, one, "alice")
			publish(t, two, "bob")
		}
		// both drain at the same moment: an entry is one node's at a time
		var draining sync.WaitGroup
		for _, tx := range []*transmitter.Transmitter{one, two} {
			draining.Add(1)
			go func() {
				defer draining.Done()
				for range 3 {
					tx.OutboxDelivery().PushDrainer().Tick(ctx)
				}
			}()
		}
		draining.Wait()
		// ten events for each of the two streams, each pushed once
		counts, err := one.Outbox().Counts(ctx, transmitter.OutboxPush)
		if err != nil || pusher.count() != 20 || counts[transmitter.OutboxDelivered] != 20 || counts[transmitter.OutboxPending] != 0 {
			t.Fatalf("%d pushed, %v %v", pusher.count(), counts, err)
		}
	})
}

func TestNodesThatCreateAStreamForOneReceiverAtTheSameMomentCreateOne(t *testing.T) {
	each(t, func(t *testing.T, db database) {
		clock := newTestClock()
		one, two := node(t, db, clock, &counting{}, nil), node(t, db, clock, &counting{}, nil)
		var creating sync.WaitGroup
		var mu sync.Mutex
		created, conflicts := 0, 0
		for _, tx := range []*transmitter.Transmitter{one, two, one, two} {
			creating.Add(1)
			go func() {
				defer creating.Done()
				_, err := tx.Streams().CreateStream(ctx, rx, ssf.NewStreamRequestBuilder().MustBuild())
				mu.Lock()
				defer mu.Unlock()
				switch refusal := transmitter.RefusalOf(err); {
				case err == nil:
					created++
				case refusal != nil && refusal.Reason == transmitter.Conflict:
					conflicts++
				default:
					t.Error(err)
				}
			}()
		}
		creating.Wait()
		streams, err := one.Streams().EventStreams(ctx)
		if err != nil || created != 1 || conflicts != 3 || len(streams) != 1 {
			t.Fatalf("%d created, %d refused, %v %v", created, conflicts, streams, err)
		}
	})
}

func TestStreamsOfAReceiverThatWentQuietExpireOnWhicheverNodeLooks(t *testing.T) {
	each(t, func(t *testing.T, db database) {
		clock := newTestClock()
		quiet := func(settings *transmitter.Settings) { settings.InactivityTimeout = time.Hour }
		one, two := node(t, db, clock, &counting{}, quiet), node(t, db, clock, &counting{}, quiet)
		created, err := one.Streams().CreateStream(ctx, rx, ssf.NewStreamRequestBuilder().MustBuild())
		must(t, err)
		clock.Advance(30 * time.Minute)
		poll(t, two, created.StreamID(), nil)
		clock.Advance(45 * time.Minute)
		// seen at the other node in time
		if expired, err := one.Streams().ExpireInactiveStreams(ctx); err != nil || len(expired) != 0 {
			t.Fatalf("%v %v", expired, err)
		}
		clock.Advance(time.Hour)
		if expired, err := two.Streams().ExpireInactiveStreams(ctx); err != nil || len(expired) != 1 {
			t.Fatalf("%v %v", expired, err)
		}
		status, err := one.Streams().Status(ctx, rx, created.StreamID())
		if err != nil || !status.IsPaused() {
			t.Fatalf("%v %v", status, err)
		}
	})
}

// A store over a transaction queues and claims nothing: a transmitter that is given one, where
// it is to be given a store over the database, pushes nothing through that transaction.
func TestStoreOverATransactionHasNothingPushedThatIsRolledBack(t *testing.T) {
	each(t, func(t *testing.T, db database) {
		tx, err := db.ops.DB().(*sql.DB).BeginTx(ctx, nil)
		must(t, err)
		defer func() { _ = tx.Rollback() }()
		store := sqlstore.NewOutboxStore(sqlcore.NewOperations(tx, db.ops.Dialect()), prefix, nil)
		p := &counting{}
		done := make(chan struct{}, 1)
		sender, err := transmitter.New(transmitter.NewSettings(issuer), signer(t), transmitter.Options{
			OutboxStore:    store,
			Pusher:         p,
			OutboxListener: transmitter.OutboxListener{OnTickEnd: func(transmitter.OutboxTickSummary) { done <- struct{}{} }},
		})
		must(t, err)
		defer sender.Stop(ctx)
		_, err = sender.Streams().CreateStream(ctx, rx, ssf.NewStreamRequestBuilder().Delivery(ssf.PushDelivery(mustURL(t, "https://rx.example/push"))).MustBuild())
		must(t, err)
		publish(t, sender, "alice")
		// Give the default drainer time to finish a tick if enqueue woke it.
		select {
		case <-done:
		case <-time.After(time.Second):
		}
		must(t, tx.Rollback())
		counts, err := sqlstore.NewOutboxStore(db.ops, prefix, nil).CountByStatus(ctx, transmitter.OutboxPush, issuer)
		must(t, err)
		if p.count() > 0 || counts[transmitter.OutboxPending] != 0 || counts[transmitter.OutboxDelivered] != 0 {
			t.Fatalf("%d push before rollback, rows after rollback %v", p.count(), counts)
		}
	})
}

// An event that is published in a transaction of the application is in the outbox if and only
// if that is committed, and is not pushed before: the drainer is not woken for it until the
// application says that it committed, and looks from outside of the transaction when it ticks.
func TestEventPublishedInATransactionIsPushedOnlyOnceThatIsCommitted(t *testing.T) {
	each(t, func(t *testing.T, db database) {
		pool := db.ops.DB().(*sql.DB)
		p := &counting{}
		stores := sqlstore.NewStores(db.ops, prefix, nil)
		sender, err := transmitter.New(transmitter.NewSettings(issuer), signer(t), stores.Options(transmitter.Options{Pusher: p}))
		must(t, err)
		defer sender.Stop(ctx)
		stream, err := sender.Streams().CreateStream(ctx, rx, ssf.NewStreamRequestBuilder().Delivery(ssf.PushDelivery(mustURL(t, "https://rx.example/push"))).MustBuild())
		must(t, err)
		defer func() { _ = sender.Streams().DeleteStream(ctx, rx, stream.StreamID()) }()
		kept := func() int64 {
			counts, err := sqlstore.NewOutboxStore(db.ops, prefix, nil).CountByStatus(ctx, transmitter.OutboxPush, issuer)
			must(t, err)
			return counts[transmitter.OutboxPending] + counts[transmitter.OutboxDelivered]
		}
		publishIn := func(tx *sql.Tx, user string) (committed func()) {
			t.Helper()
			inTransaction, committed := sqlstore.InTransaction(ctx, tx)
			jtis, err := sender.Publish(inTransaction, ssf.NewGenericEvent("CaepSessionRevoked", nil), ssf.IssSub(issuer, user))
			must(t, err)
			if len(jtis) != 1 {
				t.Fatalf("%v", jtis)
			}
			return committed
		}

		tx, err := pool.BeginTx(ctx, nil)
		must(t, err)
		publishIn(tx, "alice")
		if !db.ops.IsEmbeddedDatabase() {
			// one connection has no outside to look from
			sender.OutboxDelivery().PushDrainer().Tick(ctx)
		}
		if p.count() != 0 {
			t.Fatal("pushed before the transaction was committed")
		}
		must(t, tx.Rollback())
		sender.OutboxDelivery().PushDrainer().Tick(ctx)
		if p.count() != 0 || kept() != 0 {
			t.Fatalf("%d pushed and %d kept of a transaction that was rolled back", p.count(), kept())
		}

		tx, err = pool.BeginTx(ctx, nil)
		must(t, err)
		committed := publishIn(tx, "bob")
		must(t, tx.Commit())
		if p.count() != 0 {
			t.Fatal("pushed before the application said that it committed")
		}
		committed()
		ssftest.Eventually(t, 5*time.Second, "the SET of the committed transaction is pushed", func() bool { return p.count() == 1 })
	})
}

// A transaction holds a connection, and a pool may have no other, as the one of the example
// has: what a publication reads of streams and subjects runs in the transaction as well, and
// does not wait for a connection its caller holds.
func TestEventIsPublishedInATransactionThatHoldsTheOnlyConnection(t *testing.T) {
	each(t, func(t *testing.T, db database) {
		pool := db.ops.DB().(*sql.DB)
		if !db.ops.IsEmbeddedDatabase() {
			pool.SetMaxOpenConns(1)
			defer pool.SetMaxOpenConns(0)
		}
		stores := sqlstore.NewStores(db.ops, prefix, nil)
		sender, err := transmitter.New(transmitter.NewSettings(issuer), signer(t), stores.Options(transmitter.Options{Pusher: &counting{}}))
		must(t, err)
		defer sender.Stop(ctx)
		stream, err := sender.Streams().CreateStream(ctx, rx, ssf.NewStreamRequestBuilder().MustBuild())
		must(t, err)
		defer func() { _ = sender.Streams().DeleteStream(ctx, rx, stream.StreamID()) }()
		tx, err := pool.BeginTx(ctx, nil)
		must(t, err)
		defer func() { _ = tx.Rollback() }()
		timeout, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		inTransaction, committed := sqlstore.InTransaction(timeout, tx)
		ids, err := sender.Publish(inTransaction, ssf.NewGenericEvent("CaepSessionRevoked", nil), ssf.IssSub(issuer, "alice"))
		if err != nil {
			t.Fatalf("publish failed with %d open, %d in use and %d waits: %v", pool.Stats().OpenConnections, pool.Stats().InUse, pool.Stats().WaitCount, err)
		}
		must(t, tx.Commit())
		committed()
		if len(ids) != 1 || poll(t, sender, stream.StreamID(), nil)[ids[0]] == nil {
			t.Fatal("missing committed event")
		}
	})
}

// A stream that is enabled while a transaction is open that published for it does not see the
// SET that is held for it: the stream is looked at once more when the application says that
// it committed, and the SET is released.
func TestSETHeldInATransactionIsReleasedForAStreamThatWasEnabledBeforeTheCommit(t *testing.T) {
	each(t, func(t *testing.T, db database) {
		for _, when := range []string{"afterCommit", "beforeCommit"} {
			t.Run(when, func(t *testing.T) {
				before := when == "beforeCommit"
				if before && db.ops.IsEmbeddedDatabase() {
					t.Skip("one connection: nobody else changes a stream while the transaction is open")
				}
				stores := sqlstore.NewStores(db.ops, prefix, nil)
				sender, err := transmitter.New(transmitter.NewSettings(issuer), signer(t), stores.Options(transmitter.Options{Pusher: &counting{}}))
				must(t, err)
				defer sender.Stop(ctx)
				stream, err := sender.Streams().CreateStream(ctx, when, ssf.NewStreamRequestBuilder().MustBuild())
				must(t, err)
				id := stream.StreamID()
				defer func() { _ = sender.Streams().DeleteStream(ctx, when, id) }()
				status := func(state string) error {
					_, err := sender.Streams().UpdateStatus(ctx, when, id, state, "")
					return err
				}
				must(t, status("paused"))
				tx, err := db.ops.DB().(*sql.DB).BeginTx(ctx, nil)
				must(t, err)
				defer func() { _ = tx.Rollback() }()
				inTransaction, committed := sqlstore.InTransaction(ctx, tx)
				ids, err := sender.Publish(inTransaction, ssf.NewGenericEvent("CaepSessionRevoked", nil), ssf.IssSub(issuer, "alice"))
				must(t, err)
				if len(ids) != 1 {
					t.Fatalf("unexpected SETs %v", ids)
				}
				enabled := make(chan error, 1)
				if before {
					// by another instance, or a receiver: a database that locks the row of
					// the SET has it wait for the commit, the others do not see the SET
					go func() { enabled <- status("enabled") }()
					select {
					case err := <-enabled:
						enabled <- err
					case <-time.After(500 * time.Millisecond):
					}
				}
				must(t, tx.Commit())
				committed()
				if before {
					must(t, <-enabled)
				} else {
					must(t, status("enabled"))
				}
				ssftest.Eventually(t, 5*time.Second, "the committed event on the enabled stream", func() bool {
					answer, err := sender.PollService().Poll(ctx, when, id, ssf.Claims{})
					must(t, err)
					return answer["sets"].(map[string]any)[ids[0]] != nil
				})
			})
		}
	})
}

// A stream may be changed from push to poll while a transaction is open that published for
// it. After the commit the drainer that pushes may find the SET before the look at its stream
// moved it: the SET is not given up, and is there for the receiver to fetch.
func TestSETOfATransactionFollowsItsStreamThatWasChangedFromPushToPollBeforeTheCommit(t *testing.T) {
	each(t, func(t *testing.T, db database) {
		if db.ops.IsEmbeddedDatabase() {
			t.Skip("one connection: nobody else changes a stream while the transaction is open")
		}
		stores := sqlstore.NewStores(db.ops, prefix, nil)
		pusher := &counting{}
		// the tick the drainer is woken for runs at once, before the look at the stream
		sender, err := transmitter.New(transmitter.NewSettings(issuer), signer(t), stores.Options(transmitter.Options{Pusher: pusher, Execute: func(tick func()) { tick() }}))
		must(t, err)
		defer sender.Stop(ctx)
		stream, err := sender.Streams().CreateStream(ctx, rx, ssf.NewStreamRequestBuilder().Delivery(ssf.PushDelivery(mustURL(t, "https://rx.example/push"))).MustBuild())
		must(t, err)
		id := stream.StreamID()
		defer func() { _ = sender.Streams().DeleteStream(ctx, rx, id) }()
		tx, err := db.ops.DB().(*sql.DB).BeginTx(ctx, nil)
		must(t, err)
		defer func() { _ = tx.Rollback() }()
		inTransaction, committed := sqlstore.InTransaction(ctx, tx)
		ids, err := sender.Publish(inTransaction, ssf.NewGenericEvent("CaepSessionRevoked", nil), ssf.IssSub(issuer, "alice"))
		must(t, err)
		if len(ids) != 1 {
			t.Fatalf("unexpected SETs %v", ids)
		}
		// by another instance, or the receiver: a database that locks the row of the SET has
		// it wait for the commit, the others do not see the SET
		changed := make(chan error, 1)
		go func() {
			_, err := sender.Streams().UpdateStream(ctx, rx, id, ssf.NewStreamRequestBuilder().Delivery(ssf.PollDelivery()).MustBuild())
			changed <- err
		}()
		select {
		case err := <-changed:
			changed <- err
		case <-time.After(500 * time.Millisecond):
		}
		must(t, tx.Commit())
		committed()
		must(t, <-changed)
		ssftest.Eventually(t, 5*time.Second, "the committed SET is there to be fetched", func() bool {
			dead, err := sender.Outbox().DeadLetters(ctx, transmitter.OutboxPush, 10)
			must(t, err)
			for _, entry := range dead {
				if entry.CorrelationID == ids[0] {
					t.Fatalf("committed SET given up: %s", entry.LastError)
				}
			}
			return poll(t, sender, id, nil)[ids[0]] != nil
		})
		if pusher.count() != 0 {
			t.Fatal("pushed to a stream that is polled")
		}
	})
}

// One node publishes for a pushed stream, and pushes at once, while another makes the stream a
// polled one, again and again. Whichever is first: the SET is pushed, or it is there to be
// fetched, and it is never given up or left where nobody delivers it. Not both: the change
// leaves a SET whose push is under way to the tick that pushes it.
func TestSETPublishedWhileItsStreamBecomesPolledIsPushedOrFetched(t *testing.T) {
	each(t, func(t *testing.T, db database) {
		clock := newTestClock()
		pusher := &counting{}
		immediate := func(t *testing.T) *transmitter.Transmitter {
			t.Helper()
			stores := sqlstore.NewStores(db.ops, prefix, clock.Now)
			// the tick the drainer is woken for runs at once
			built, err := transmitter.New(transmitter.NewSettings(issuer), signer(t),
				stores.Options(transmitter.Options{Pusher: pusher, Clock: clock.Now, Execute: func(tick func()) { tick() }}))
			must(t, err)
			t.Cleanup(func() { built.Stop(ctx) })
			return built
		}
		one, other := immediate(t), immediate(t)
		endpoint := ssf.PushDelivery(mustURL(t, "https://rx.example/push"))
		stream, err := one.Streams().CreateStream(ctx, rx, ssf.NewStreamRequestBuilder().Delivery(endpoint).MustBuild())
		must(t, err)
		id := stream.StreamID()
		defer func() { _ = one.Streams().DeleteStream(ctx, rx, id) }()
		toPush := func() map[transmitter.OutboxStatus]int64 {
			t.Helper()
			counts, err := one.Outbox().Counts(ctx, transmitter.OutboxPush)
			must(t, err)
			return counts
		}
		const rounds = 40
		pushedSETs, fetchedSETs := 0, 0
		for round := range rounds {
			_, err := one.Streams().UpdateStream(ctx, rx, id, ssf.NewStreamRequestBuilder().Delivery(endpoint).MustBuild())
			must(t, err)
			pushedBefore := pusher.count()
			start := make(chan struct{})
			type publication struct {
				jtis []string
				err  error
			}
			published, polledNow := make(chan publication, 1), make(chan error, 1)
			go func() {
				<-start
				jtis, err := other.Publish(ctx, ssf.NewGenericEvent("CaepSessionRevoked", nil), ssf.IssSub(issuer, "alice"))
				published <- publication{jtis, err}
			}()
			// a little later each round, so that the change comes before the SET is queued,
			// while it is pushed and after
			delay := time.Duration(round) * 250 * time.Microsecond
			go func() {
				<-start
				time.Sleep(delay)
				_, err := one.Streams().UpdateStream(ctx, rx, id, ssf.NewStreamRequestBuilder().Delivery(ssf.PollDelivery()).MustBuild())
				polledNow <- err
			}()
			close(start)
			sent := <-published
			must(t, sent.err)
			must(t, <-polledNow)
			if len(sent.jtis) != 1 {
				t.Fatalf("round %d: unexpected SETs %v", round, sent.jtis)
			}
			jti := sent.jtis[0]
			// what could not be handed over at once, as the streams were being changed, is put
			// off and handed over with the next look. The clock of the test stands still: the
			// SET is due when it is moved on, and the drainer looks when it is told to
			for look := 0; look < 3 && toPush()[transmitter.OutboxPending] != 0; look++ {
				clock.Advance(6 * time.Second)
				other.OutboxDelivery().PushDrainer().Tick(ctx)
			}
			// the look at the stream after a publication is one of the background here
			ssftest.Eventually(t, 10*time.Second, "no SET is left to be pushed", func() bool {
				return toPush()[transmitter.OutboxPending] == 0
			})
			if given := toPush()[transmitter.OutboxDeadLetter]; given != 0 {
				t.Fatalf("round %d: %d given up", round, given)
			}
			waiting := poll(t, one, id, nil)
			if pushed := pusher.count() - pushedBefore; pushed == 0 {
				if len(waiting) != 1 || waiting[jti] == nil {
					t.Fatalf("round %d: not pushed, and to be fetched: %v", round, waiting)
				}
				fetchedSETs++
			} else {
				// a push that was under way when the stream changed is noted when it is
				// over: the SET is not there to be fetched as well
				if pushed != 1 || len(waiting) != 0 {
					t.Fatalf("round %d: pushed %d times, and to be fetched: %v", round, pushed, waiting)
				}
				pushedSETs++
			}
			poll(t, one, id, ssf.Claims{"ack": []any{jti}, "maxEvents": 0})
			toFetch, err := one.Outbox().Counts(ctx, transmitter.OutboxPoll)
			must(t, err)
			if toFetch[transmitter.OutboxPending] != 0 {
				t.Fatalf("round %d: %v left to be fetched", round, toFetch)
			}
		}
		t.Logf("%d pushed, %d fetched", pushedSETs, fetchedSETs)
	})
}

func TestFailedLastPushIsFetchedWhenTheStreamBecamePolledDuringThePush(t *testing.T) {
	checkFailedPushAcrossChange(t, 0)
}

func TestRetryAfterOfPreviousEndpointDoesNotExpireASETOfAPolledStream(t *testing.T) {
	checkFailedPushAcrossChange(t, time.Hour)
}

// changingPusher is a pusher during whose push something happens, and whose push fails unless
// it is accepted.
type changingPusher struct {
	during     func()
	retryAfter time.Duration
	accepted   bool
	pushes     int
}

func (p *changingPusher) Push(context.Context, transmitter.PushRequest) transmitter.PushResult {
	p.pushes++
	p.during()
	if p.accepted {
		return transmitter.PushResult{Outcome: transmitter.PushAccepted, Status: 202}
	}
	return transmitter.PushResult{Outcome: transmitter.PushFailed, Status: 503, Error: "HTTP 503", RetryAfter: p.retryAfter, AsksToWait: p.retryAfter > 0}
}

// A stream is paused, and made a polled one, by another node while a SET is pushed for it, and
// the receiver accepts the SET. The push is noted: the SET is not there to be fetched as well
// when the stream is enabled again.
func TestSETPushedWhileItsStreamIsPausedIsNotDeliveredAgainWhenTheStreamIsEnabled(t *testing.T) {
	each(t, func(t *testing.T, db database) {
		clock := newTestClock()
		other := node(t, db, clock, &counting{}, nil)
		var id string
		during := func() {
			if _, err := other.Streams().SetStatus(ctx, id, ssf.StreamPaused, "maintenance"); err != nil {
				t.Error(err)
			}
			if _, err := other.Streams().UpdateStream(ctx, rx, id, ssf.NewStreamRequestBuilder().Delivery(ssf.PollDelivery()).MustBuild()); err != nil {
				t.Error(err)
			}
		}
		pusher := &changingPusher{accepted: true, during: func() {
			if change := during; change != nil {
				during = nil
				change()
			}
		}}
		publisher := node(t, db, clock, pusher, nil)
		stream, err := other.Streams().CreateStream(ctx, rx, ssf.NewStreamRequestBuilder().Delivery(ssf.PushDelivery(mustURL(t, "https://rx.example/push"))).MustBuild())
		must(t, err)
		id = stream.StreamID()
		defer func() { _ = other.Streams().DeleteStream(ctx, rx, id) }()
		jti := publish(t, publisher, "alice")[0]
		if summary := publisher.OutboxDelivery().PushDrainer().Tick(ctx); summary.Delivered != 1 {
			t.Fatalf("%+v", summary)
		}
		_, err = other.Streams().SetStatus(ctx, id, ssf.StreamEnabled, "")
		must(t, err)
		if waiting := poll(t, other, id, nil); waiting[jti] != nil {
			t.Fatal("pushed, and there to be fetched as well")
		}
		if pusher.pushes != 1 {
			t.Fatalf("%d pushes", pusher.pushes)
		}
	})
}

// A push fails, its last attempt or with a Retry-After longer than a SET may wait, for a
// stream that became a polled one while the push was under way: the SET is handed over and
// fetched, and not given up by the rules of a push.
func checkFailedPushAcrossChange(t *testing.T, retryAfter time.Duration) {
	each(t, func(t *testing.T, db database) {
		clock := newTestClock()
		other := node(t, db, clock, &counting{}, nil)
		var id string
		pusher := &changingPusher{retryAfter: retryAfter, during: func() {
			if _, err := other.Streams().UpdateStream(ctx, rx, id, ssf.NewStreamRequestBuilder().Delivery(ssf.PollDelivery()).MustBuild()); err != nil {
				t.Error(err)
			}
		}}
		push := transmitter.DefaultOutboxSettings(transmitter.OutboxPush)
		push.Backoff = transmitter.OutboxBackoff{MaxAttempts: 1, Delays: []time.Duration{time.Second}}
		push.PendingMaxAge = 5 * time.Minute
		stores := sqlstore.NewStores(db.ops, prefix, clock.Now)
		publisher, err := transmitter.New(transmitter.NewSettings(issuer), signer(t),
			stores.Options(transmitter.Options{Pusher: pusher, Clock: clock.Now, Execute: func(func()) {}, PushSettings: &push}))
		must(t, err)
		t.Cleanup(func() { publisher.Stop(ctx) })
		stream, err := other.Streams().CreateStream(ctx, rx, ssf.NewStreamRequestBuilder().Delivery(ssf.PushDelivery(mustURL(t, "https://rx.example/push"))).MustBuild())
		must(t, err)
		id = stream.StreamID()
		defer func() { _ = other.Streams().DeleteStream(ctx, rx, id) }()
		jti := publish(t, publisher, "alice")[0]
		drainer := publisher.OutboxDelivery().PushDrainer()
		drainer.Tick(ctx)
		clock.Advance(6 * time.Second)
		drainer.Tick(ctx)
		clock.Advance(5 * time.Minute)
		drainer.Tick(ctx)
		counts, err := publisher.Outbox().Counts(ctx, transmitter.OutboxPush)
		must(t, err)
		if pusher.pushes != 1 || counts[transmitter.OutboxDeadLetter] != 0 {
			t.Fatalf("%d pushes, %v", pusher.pushes, counts)
		}
		if waiting := poll(t, other, id, nil); len(waiting) != 1 || waiting[jti] == nil {
			t.Fatalf("to be fetched: %v", waiting)
		}
	})
}

// pauseOnFirstPush is a pusher during whose first push something happens, and that accepts
// every SET.
type pauseOnFirstPush struct {
	accepted []string
	pause    func()
}

func (p *pauseOnFirstPush) Push(_ context.Context, request transmitter.PushRequest) transmitter.PushResult {
	if len(p.accepted) == 0 {
		p.pause()
	}
	p.accepted = append(p.accepted, ssftest.JTIOf(request.EncodedSET))
	return transmitter.PushResult{Outcome: transmitter.PushAccepted, Status: 202}
}

// transientRegistration is a store of registrations that is away for one read.
type transientRegistration struct {
	transmitter.ReceiverRegistrationStore
	fail bool
}

func (r *transientRegistration) FindByName(c context.Context, iss, name string) (*transmitter.ReceiverRegistration, error) {
	if r.fail {
		r.fail = false
		return nil, errors.New("temporary registration read failure")
	}
	return r.ReceiverRegistrationStore.FindByName(c, iss, name)
}

func TestPauseDuringBatchDoesNotConsumeAnUnsentSETOnRegistrationReadFailure(t *testing.T) {
	checkPausedBatch(t, true)
}

func TestResumeAfterPauseDuringBatchMakesTheUnsentSETDue(t *testing.T) {
	checkPausedBatch(t, false)
}

// The tick claims both entries before the first push. Only that push has started
// when another node pauses the stream. The receiver accepts it.
func checkPausedBatch(t *testing.T, toPoll bool) {
	run := func(t *testing.T, clock *testClock, opts transmitter.Options) {
		opts.Clock, opts.Execute, opts.Pusher = clock.Now, func(func()) {}, &counting{}
		other, err := transmitter.New(transmitter.NewSettings(issuer), signer(t), opts)
		must(t, err)
		defer other.Stop(ctx)
		stream, err := other.Streams().CreateStream(ctx, rx, ssf.NewStreamRequestBuilder().Delivery(ssf.PushDelivery(mustURL(t, "https://rx.example/push"))).MustBuild())
		must(t, err)
		id := stream.StreamID()
		status := func(state string) { _, err := other.Streams().UpdateStatus(ctx, rx, id, state, ""); must(t, err) }
		regs := &transientRegistration{ReceiverRegistrationStore: opts.ReceiverRegistrations}
		p := &pauseOnFirstPush{}
		p.pause = func() {
			status("paused")
			if toPoll {
				_, err := other.Streams().UpdateStream(ctx, rx, id, ssf.NewStreamRequestBuilder().Delivery(ssf.PollDelivery()).MustBuild())
				must(t, err)
				regs.fail = true
			}
		}
		settings := transmitter.DefaultOutboxSettings(transmitter.OutboxPush)
		if toPoll {
			settings.Backoff.MaxAttempts = 1
		}
		opts.Pusher, opts.PushSettings = p, &settings
		opts.ReceiverRegistrations = regs
		sender, err := transmitter.New(transmitter.NewSettings(issuer), signer(t), opts)
		must(t, err)
		defer sender.Stop(ctx)
		first := publish(t, other, "alice")[0]
		clock.Advance(time.Millisecond)
		second := publish(t, other, "bob")[0]
		if !toPoll {
			// Simulate a backlog with 20 seconds left on the ordinary three-day push deadline.
			clock.Advance(settings.PendingMaxAge - 20*time.Second)
		}
		d := sender.OutboxDelivery().PushDrainer()
		batch := d.Tick(ctx)
		if batch.Claimed != 2 || !slices.Equal(p.accepted, []string{first}) {
			t.Fatalf("expected one accepted push in a batch of two: %+v", batch)
		}
		clock.Advance(time.Second)
		status("enabled")
		d.Tick(ctx)
		for i := 0; i < 5; i++ {
			clock.Advance(5 * time.Second)
			d.Tick(ctx)
		}
		if toPoll {
			if poll(t, other, id, nil)[second] != nil && len(p.accepted) == 1 {
				return
			}
		} else if slices.Contains(p.accepted, second) {
			return
		}
		entry, err := opts.OutboxStore.Find(ctx, owner(id), second)
		must(t, err)
		if entry == nil {
			t.Fatal("missing second entry")
		}
		t.Fatalf("pushes=%d, second SET: status=%s attempts=%d cause=%v reason=%s", len(p.accepted), entry.Status, entry.Attempts, entry.DeadLetterCause, entry.LastError)
	}
	t.Run("memory", func(t *testing.T) {
		clock := newTestClock()
		run(t, clock, transmitter.Options{
			StreamStore:           transmitter.NewInMemoryStreamStore(),
			ReceiverRegistrations: transmitter.NewInMemoryReceiverRegistrationStore(),
			OutboxStore:           transmitter.NewInMemoryOutboxStore(clock.Now),
		})
	})
	each(t, func(t *testing.T, db database) {
		clock := newTestClock()
		run(t, clock, sqlstore.NewStores(db.ops, prefix, clock.Now).Options(transmitter.Options{}))
	})
}

// A drainer does not push what a transaction has not committed, also when it is run by hand
// with the context of that transaction: its claim is refused.
func TestDrainerPushesNothingWithTheContextOfATransaction(t *testing.T) {
	each(t, func(t *testing.T, db database) {
		p := &counting{}
		sender := node(t, db, newTestClock(), p, nil)
		stream, err := sender.Streams().CreateStream(ctx, rx, ssf.NewStreamRequestBuilder().Delivery(ssf.PushDelivery(mustURL(t, "https://rx.example/push"))).MustBuild())
		must(t, err)
		defer func() { _ = sender.Streams().DeleteStream(ctx, rx, stream.StreamID()) }()
		tx, err := db.ops.DB().(*sql.DB).BeginTx(ctx, nil)
		must(t, err)
		defer func() { _ = tx.Rollback() }()
		inTransaction, _ := sqlstore.InTransaction(ctx, tx)
		ids, err := sender.Publish(inTransaction, ssf.NewGenericEvent("CaepSessionRevoked", nil), ssf.IssSub(issuer, "alice"))
		must(t, err)
		if len(ids) != 1 {
			t.Fatalf("unexpected SETs %v", ids)
		}
		summary := sender.OutboxDelivery().PushDrainer().Tick(inTransaction)
		must(t, tx.Rollback())
		if p.count() != 0 {
			t.Fatalf("%d pushes for a rolled-back transaction, tick delivered %d", p.count(), summary.Delivered)
		}
	})
}
