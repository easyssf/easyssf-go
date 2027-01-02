package sqlstore_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	_ "github.com/go-sql-driver/mysql"
	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"

	"github.com/easyssf/easyssf-go/sqlcore"
	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/ssf/eventtypes"
	"github.com/easyssf/easyssf-go/transmitter"
	"github.com/easyssf/easyssf-go/transmitter/sqlstore"
)

const (
	prefix = sqlstore.DefaultTablePrefix
	issuer = "https://tx.example"
	rx     = "receiver"
)

var ctx = context.Background()

// The databases with a server are shared by all tests, which are kept from dropping and
// creating the same tables at the same time. SQLite is in memory and private to the test.
var sharedDatabases sync.Mutex

type database struct {
	name string
	ops  *sqlcore.Operations
}

var testTables = append(append(sqlstore.Tables(prefix), sqlstore.SchemaVersionTable(prefix)),
	append(sqlstore.Tables("MY_"), sqlstore.SchemaVersionTable("MY_"))...)

// databases are every database the tests run on, each empty: SQLite in memory always, the
// others when opted in, with the settings the tests of the receiver stores have.
func databases(t *testing.T) []database {
	t.Helper()
	sqlite, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	sqlite.SetMaxOpenConns(1)
	t.Cleanup(func() { sqlite.Close() })
	all := []database{{"sqlite", sqlcore.NewOperations(sqlite, sqlcore.SQLite)}}
	if os.Getenv("EASYSSF_DATABASE_TESTS") != "true" {
		return all
	}
	sharedDatabases.Lock()
	t.Cleanup(sharedDatabases.Unlock)
	for _, candidate := range []struct {
		name, driver, env string
		dialect           sqlcore.Dialect
	}{
		{"postgres", "pgx", "EASYSSF_POSTGRES_URL", sqlcore.PostgreSQL},
		{"mysql", "mysql", "EASYSSF_MYSQL_URL", sqlcore.MySQL},
		{"mariadb", "mysql", "EASYSSF_MARIADB_URL", sqlcore.MariaDB},
	} {
		url := os.Getenv(candidate.env)
		if url == "" {
			continue
		}
		db, err := sql.Open(candidate.driver, url)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		ops := sqlcore.NewOperations(db, candidate.dialect)
		for _, table := range testTables {
			must(t, ops.Execute(ctx, "DROP TABLE IF EXISTS "+table))
		}
		all = append(all, database{candidate.name, ops})
	}
	return all
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// each runs a test on every database, with the tables in place.
func each(t *testing.T, test func(t *testing.T, db database)) {
	t.Helper()
	for _, db := range databases(t) {
		if _, err := sqlstore.Migrate(ctx, db.ops, prefix); err != nil {
			t.Fatalf("%s: %v", db.name, err)
		}
		t.Run(db.name, func(t *testing.T) { test(t, db) })
	}
}

// testClock is a clock the tests move by hand.
type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func newTestClock() *testClock { return &testClock{now: time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)} }

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func owner(name string) transmitter.OutboxOwner {
	return transmitter.OutboxOwner{Kind: transmitter.OutboxPush, Issuer: issuer, Name: name}
}

func queue(t *testing.T, store transmitter.OutboxStore, of transmitter.OutboxOwner, id string) transmitter.OutboxEntry {
	t.Helper()
	stored, queued, err := store.Enqueue(ctx, transmitter.NewOutboxEntry(of, id, eventtypes.CaepSessionRevoked, "payload-"+id))
	if err != nil || !queued || stored == nil {
		t.Fatalf("%v %v", queued, err)
	}
	return *stored
}

func ids(entries []transmitter.OutboxEntry) string {
	all := make([]string, 0, len(entries))
	for _, entry := range entries {
		all = append(all, entry.CorrelationID)
	}
	return strings.Join(all, " ")
}

// JdbcSsfOutboxStoreTests, and what InMemorySsfOutboxStoreTests asks of every outbox

func TestEntryIsQueuedOnceAndReadAsItWasStored(t *testing.T) {
	each(t, func(t *testing.T, db database) {
		clock := newTestClock()
		store := sqlstore.NewOutboxStore(db.ops, prefix, clock.Now)
		entry := transmitter.NewOutboxEntry(owner("stream-1"), "jti-1", eventtypes.CaepSessionRevoked, "a.b.c")
		entry.Container, entry.Metadata, entry.NextAttemptAt = rx, `{"generation":2}`, clock.Now().Add(time.Minute)
		stored, queued, err := store.Enqueue(ctx, entry)
		if err != nil || !queued || len(stored.ID) != 36 || stored.Status != transmitter.OutboxPending || stored.Payload != "a.b.c" || stored.Container != rx ||
			stored.Metadata != `{"generation":2}` || !stored.CreatedAt.Equal(clock.Now()) || !stored.NextAttemptAt.Equal(clock.Now().Add(time.Minute)) ||
			stored.Attempts != 0 || !stored.SettledAt.IsZero() || stored.ClaimToken != "" || stored.OwnedBy() != owner("stream-1") {
			t.Fatalf("%v %v %v", stored, queued, err)
		}
		// once for an owner, whatever its kind and whatever became of the entry
		again, queued, err := store.Enqueue(ctx, transmitter.NewOutboxEntry(owner("stream-1").WithKind(transmitter.OutboxPoll), "jti-1", "other", "x.y.z"))
		if err != nil || queued || again.ID != stored.ID || again.Payload != "a.b.c" {
			t.Fatalf("%v %v %v", again, queued, err)
		}
		byID, _ := store.FindByID(ctx, stored.ID)
		byOwner, _ := store.Find(ctx, owner("stream-1"), "jti-1")
		if byID == nil || byOwner == nil || byID.ID != byOwner.ID {
			t.Fatalf("%v %v", byID, byOwner)
		}
		if nothing, err := store.Find(ctx, owner("stream-2"), "jti-1"); nothing != nil || err != nil {
			t.Fatalf("%v %v", nothing, err)
		}
		held := transmitter.NewOutboxEntry(owner("stream-1"), "jti-2", "event", "p")
		held.Status = transmitter.OutboxDelivered
		if _, _, err := store.Enqueue(ctx, held); err == nil {
			t.Fatal("an entry is queued as PENDING or HELD")
		}
	})
}

// A SET an application queues in a transaction of its own is a row that is written and not
// committed until that transaction ends. The databases Go has stores for read what was
// committed and do not wait for it; SQL Server, which Java has as well, did.
func TestLookThroughTheOutboxDoesNotWaitForATransactionThatQueuedASet(t *testing.T) {
	each(t, func(t *testing.T, db database) {
		pool, shared := db.ops.DB().(*sql.DB)
		if !shared || db.ops.IsEmbeddedDatabase() {
			t.Skip("one connection: there is no other transaction to look from")
		}
		clock := newTestClock()
		store := sqlstore.NewOutboxStore(db.ops, prefix, clock.Now)
		committed := queue(t, store, owner("alice"), "committed")
		clock.Advance(time.Millisecond)
		queue(t, store, owner("bob"), "of-bob")
		tx, err := pool.BeginTx(ctx, nil)
		must(t, err)
		defer func() { _ = tx.Rollback() }()
		// the store of the application, on the connection of its transaction
		queue(t, sqlstore.NewOutboxStore(sqlcore.NewOperations(tx, db.ops.Dialect()), prefix, clock.Now), owner("alice"), "not-committed")

		looked := make(chan string, 1)
		go func() {
			claimed, err := store.ClaimDue(ctx, transmitter.OutboxClaim{Kind: transmitter.OutboxPush, Token: "t1", Lease: time.Minute, Limit: 10})
			if err != nil {
				looked <- err.Error()
				return
			}
			held := make([]string, 0, len(claimed))
			for _, entry := range claimed {
				held = append(held, entry.ID)
			}
			_, releaseErr := store.ReleaseClaims(ctx, held, "t1")
			pending, pendingErr := store.FindPending(ctx, owner("alice"), 10)
			count, countErr := store.Count(ctx, owner("alice"), transmitter.OutboxPending)
			byStatus, statusErr := store.CountByStatus(ctx, transmitter.OutboxPush, "")
			expired, expireErr := store.ExpireQueued(ctx, transmitter.OutboxPush, "", clock.Now().Add(-time.Hour), 10, "too old")
			if err := errors.Join(releaseErr, pendingErr, countErr, statusErr, expireErr); err != nil {
				looked <- err.Error()
				return
			}
			pendingIDs := make([]string, 0, len(pending))
			for _, entry := range pending {
				pendingIDs = append(pendingIDs, entry.ID)
			}
			looked <- fmt.Sprintf("%s|%s|%d|%d|%d", ids(claimed), strings.Join(pendingIDs, " "), count, byStatus[transmitter.OutboxPending], len(expired))
		}()
		// what is committed, and nothing of the transaction that is open
		select {
		case found := <-looked:
			if expected := fmt.Sprintf("committed of-bob|%s|1|2|0", committed.ID); found != expected {
				t.Fatalf("%s, not %s", found, expected)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the look through the outbox waits for the transaction that queued a SET")
		}
	})
}

func TestIdentifiersThatDifferInCaseOnlyAreDifferentEntries(t *testing.T) {
	each(t, func(t *testing.T, db database) {
		store := sqlstore.NewOutboxStore(db.ops, prefix, nil)
		queue(t, store, owner("Stream"), "JTI")
		queue(t, store, owner("stream"), "JTI")
		queue(t, store, owner("stream"), "jti")
		// an issuer of any length is kept
		long := transmitter.OutboxOwner{Kind: transmitter.OutboxPush, Issuer: "https://idp.example/" + strings.Repeat("t", 1500), Name: "stream"}
		queue(t, store, long, "jti")
		if count, err := store.Count(ctx, owner("stream"), transmitter.OutboxPending); err != nil || count != 2 {
			t.Fatalf("%d %v", count, err)
		}
		if found, _ := store.Find(ctx, long, "jti"); found == nil || found.Issuer != long.Issuer {
			t.Fatalf("%v", found)
		}
	})
}

func TestLongErrorIsCutToWhatTheColumnHolds(t *testing.T) {
	each(t, func(t *testing.T, db database) {
		store := sqlstore.NewOutboxStore(db.ops, prefix, nil)
		entry := queue(t, store, owner("stream"), "jti")
		if _, err := store.ClaimDue(ctx, transmitter.OutboxClaim{Kind: transmitter.OutboxPush, Token: "tick", Lease: time.Minute, Limit: 10}); err != nil {
			t.Fatal(err)
		}
		failed, err := store.RecordFailure(ctx, entry.ID, "tick", time.Now().Add(time.Minute), strings.Repeat("x", 499)+"\U0001F511"+strings.Repeat("y", 3000))
		if err != nil || failed == nil || failed.LastError != strings.Repeat("x", 499)+"..." || failed.Attempts != 1 || failed.ClaimToken != "" {
			t.Fatalf("%v %v", failed, err)
		}
	})
}

func TestEntriesAreClaimedSettledAndHandedBackByTheTokenOfATick(t *testing.T) {
	each(t, func(t *testing.T, db database) {
		clock := newTestClock()
		store := sqlstore.NewOutboxStore(db.ops, prefix, clock.Now)
		for _, queued := range [][2]string{{"a", "a1"}, {"a", "a2"}, {"b", "b1"}, {"a", "a3"}, {"b", "b2"}} {
			queue(t, store, owner(queued[0]), queued[1])
			clock.Advance(time.Millisecond)
		}
		claim := transmitter.OutboxClaim{Kind: transmitter.OutboxPush, Issuer: issuer, Token: "one", Lease: time.Minute, Limit: 3}
		first, err := store.ClaimDue(ctx, claim)
		if err != nil || ids(first) != "a1 a2 b1" || first[0].ClaimToken != "one" || !first[0].ClaimedUntil.Equal(clock.Now().Add(time.Minute)) {
			t.Fatalf("%v %v", ids(first), err)
		}
		// nothing of an owner another tick delivers to, and nothing of another issuer or kind
		claim.Token = "two"
		if second, err := store.ClaimDue(ctx, claim); err != nil || len(second) != 0 {
			t.Fatalf("%v %v", ids(second), err)
		}
		claim.Issuer = "https://other.example"
		if other, _ := store.ClaimDue(ctx, claim); len(other) != 0 {
			t.Fatal(ids(other))
		}
		// settled by the tick that holds it, and by no other
		if stolen, err := store.MarkDelivered(ctx, first[0].ID, "two"); stolen != nil || err != nil {
			t.Fatalf("%v %v", stolen, err)
		}
		delivered, err := store.MarkDelivered(ctx, first[0].ID, "one")
		if err != nil || delivered.Status != transmitter.OutboxDelivered || delivered.Attempts != 1 || !delivered.SettledAt.Equal(clock.Now()) {
			t.Fatalf("%v %v", delivered, err)
		}
		if claimed, _ := store.FindClaimed(ctx, first[1].ID, "one"); claimed == nil {
			t.Fatal("held by the tick")
		}
		deferred, _ := store.Defer(ctx, first[1].ID, "one", clock.Now().Add(time.Hour), "asked to wait")
		dead, _ := store.MarkDeadLetter(ctx, first[2].ID, "one", "refused", true, transmitter.RefusedByHandler)
		if deferred.Attempts != 0 || deferred.LastError != "asked to wait" || dead.Status != transmitter.OutboxDeadLetter ||
			dead.DeadLetterCause != transmitter.RefusedByHandler || dead.Attempts != 1 || dead.SettledAt.IsZero() {
			t.Fatalf("%v %v", deferred, dead)
		}
		// a share for every owner, and what a tick does not get to is handed back
		claim = transmitter.OutboxClaim{Kind: transmitter.OutboxPush, Token: "three", Lease: time.Minute, Limit: 2, PerOwnerLimit: 1}
		shared, err := store.ClaimDue(ctx, claim)
		if err != nil || ids(shared) != "a3 b2" {
			t.Fatalf("%v %v", ids(shared), err)
		}
		if released, err := store.ReleaseClaims(ctx, []string{shared[0].ID, shared[1].ID, "of-nobody"}, "three"); err != nil || released != 2 {
			t.Fatalf("%d %v", released, err)
		}
		// a lease that ran out lets another tick take the entry
		claim.Token = "four"
		taken, _ := store.ClaimDue(ctx, claim)
		clock.Advance(2 * time.Minute)
		claim.Token = "five"
		if again, err := store.ClaimDue(ctx, claim); err != nil || len(taken) != 2 || ids(again) != "a3 b2" {
			t.Fatalf("%v %v", ids(again), err)
		}
		counts, err := store.CountByStatus(ctx, transmitter.OutboxPush, issuer)
		if err != nil || counts[transmitter.OutboxPending] != 3 || counts[transmitter.OutboxDelivered] != 1 || counts[transmitter.OutboxDeadLetter] != 1 {
			t.Fatalf("%v %v", counts, err)
		}
	})
}

func TestClaimForHeadsTakesTheOldestDueEntryOfEachOwner(t *testing.T) {
	each(t, func(t *testing.T, db database) {
		clock := newTestClock()
		store := sqlstore.NewOutboxStore(db.ops, prefix, clock.Now)
		for _, queued := range [][2]string{{"a", "a1"}, {"a", "a2"}, {"b", "b1"}, {"c", "c1"}, {"b", "b2"}} {
			queue(t, store, owner(queued[0]), queued[1])
			clock.Advance(time.Millisecond)
		}
		heads := func(token string, limit int, excluded ...transmitter.OutboxOwner) string {
			claimed, err := store.ClaimDue(ctx, transmitter.OutboxClaim{Kind: transmitter.OutboxPush, Issuer: issuer, Token: token, Lease: time.Minute,
				Limit: limit, HeadsOnly: true, ExcludedOwners: excluded})
			if err != nil {
				t.Fatal(err)
			}
			return ids(claimed)
		}
		if first := heads("one", 2); first != "a1 b1" {
			t.Fatal(first)
		}
		// nothing of an owner that has an entry under way, whoever has it. A round later: what a
		// claim took is told from what the tick holds of an earlier one by the end of its lease
		clock.Advance(time.Millisecond)
		if second := heads("one", 10); second != "c1" {
			t.Fatal(second)
		}
		if other := heads("two", 10); other != "" {
			t.Fatal(other)
		}
		for _, id := range []string{"a1", "b1", "c1"} {
			entry, _ := store.Find(ctx, owner(id[:1]), id)
			if _, err := store.MarkDelivered(ctx, entry.ID, "one"); err != nil {
				t.Fatal(err)
			}
		}
		// and nothing of the owners a tick has tried in vain
		if next := heads("one", 10, owner("b")); next != "a2" {
			t.Fatal(next)
		}
	})
}

func TestEntriesOfAnOwnerAreHeldReleasedMovedAndDiscardedWithItsStream(t *testing.T) {
	each(t, func(t *testing.T, db database) {
		clock := newTestClock()
		store := sqlstore.NewOutboxStore(db.ops, prefix, clock.Now)
		of := owner("stream")
		queue(t, store, of, "one")
		updated, _, err := store.Enqueue(ctx, transmitter.NewOutboxEntry(of, "updated", eventtypes.SSFStreamUpdated, "p"))
		must(t, err)
		queue(t, store, owner("other"), "theirs")
		if held, err := store.Hold(ctx, of, []string{eventtypes.SSFStreamUpdated}); err != nil || held != 1 {
			t.Fatalf("%d %v", held, err)
		}
		pending, _ := store.FindPending(ctx, of, 10)
		if ids(pending) != "updated" || pending[0].ID != updated.ID {
			t.Fatal(ids(pending))
		}
		if none, _ := store.FindPending(ctx, of, 0); len(none) != 0 {
			t.Fatal("no entries for a limit of 0")
		}
		clock.Advance(time.Minute)
		if released, err := store.Release(ctx, of); err != nil || released != 1 {
			t.Fatalf("%d %v", released, err)
		}
		// delivered in another way now: what waits goes with the stream
		if moved, err := store.ChangeKind(ctx, of, transmitter.OutboxPoll); err != nil || moved != 2 {
			t.Fatalf("%d %v", moved, err)
		}
		polled := of.WithKind(transmitter.OutboxPoll)
		if pending, _ := store.FindPending(ctx, polled, 10); ids(pending) != "one updated" {
			t.Fatal(ids(pending))
		}
		// acknowledged in any order, and what is not the owner's is passed over without a word
		acknowledged, err := store.Acknowledge(ctx, polled, []string{"updated", "theirs", "nothing"})
		if err != nil || strings.Join(acknowledged, " ") != "updated" {
			t.Fatalf("%v %v", acknowledged, err)
		}
		rejected, err := store.Reject(ctx, polled, map[string]string{"one": `{"err":"invalid_key"}`, "theirs": "no"})
		if err != nil || len(rejected) != 1 || rejected[0].DeadLetterCause != transmitter.ReceiverError || rejected[0].LastError != `{"err":"invalid_key"}` {
			t.Fatalf("%v %v", rejected, err)
		}
		// queued anew by whoever operates the transmitter
		if requeued, err := store.Requeue(ctx, transmitter.OutboxPoll, []string{rejected[0].ID}); err != nil || requeued != 1 {
			t.Fatalf("%d %v", requeued, err)
		}
		again, _ := store.FindByID(ctx, rejected[0].ID)
		if again.Status != transmitter.OutboxPending || again.Attempts != 0 || again.LastError != "" || again.DeadLetterCause != "" || !again.SettledAt.IsZero() {
			t.Fatalf("%v", again)
		}
		if discarded, err := store.DiscardQueued(ctx, polled, nil); err != nil || discarded != 1 {
			t.Fatalf("%d %v", discarded, err)
		}
		if theirs, _ := store.Count(ctx, owner("other"), transmitter.OutboxPending); theirs != 1 {
			t.Fatal("the entries of another owner")
		}
	})
}

// An entry a tick holds does not change its kind with its stream: a push may be under way for
// it, and what the tick says of it afterwards has to count, or the SET would be delivered the
// other way as well. One whose tick is gone, its claim run out, goes with the others.
func TestEntryATickHoldsKeepsItsKindWhenItsStreamChangesUntilTheClaimHasRunOut(t *testing.T) {
	each(t, func(t *testing.T, db database) {
		clock := newTestClock()
		store := sqlstore.NewOutboxStore(db.ops, prefix, clock.Now)
		of := owner("alice")
		claim := func(token string) []transmitter.OutboxEntry {
			t.Helper()
			claimed, err := store.ClaimDue(ctx, transmitter.OutboxClaim{Kind: transmitter.OutboxPush, Token: token, Lease: time.Minute, Limit: 1})
			must(t, err)
			return claimed
		}
		polled := of.WithKind(transmitter.OutboxPoll)
		pendingToPoll := func() string {
			t.Helper()
			pending, err := store.FindPending(ctx, polled, 10)
			must(t, err)
			return ids(pending)
		}
		queue(t, store, of, "a1")
		held := claim("t1")
		if len(held) != 1 {
			t.Fatalf("%d claimed", len(held))
		}
		clock.Advance(time.Millisecond)
		queue(t, store, of, "a2")
		if moved, err := store.ChangeKind(ctx, of, transmitter.OutboxPoll); err != nil || moved != 1 || pendingToPoll() != "a2" {
			t.Fatalf("%d %v, %s", moved, err, pendingToPoll())
		}
		// the push went well, and the tick says so
		if delivered, err := store.MarkDelivered(ctx, held[0].ID, "t1"); err != nil || delivered == nil {
			t.Fatalf("%v %v", delivered, err)
		}
		if count, err := store.Count(ctx, of, transmitter.OutboxDelivered); err != nil || count != 1 {
			t.Fatalf("%d %v", count, err)
		}

		clock.Advance(time.Millisecond)
		queue(t, store, of, "a3")
		claim("t2")
		clock.Advance(time.Minute + time.Second)
		if moved, err := store.ChangeKind(ctx, of, transmitter.OutboxPoll); err != nil || moved != 1 || pendingToPoll() != "a2 a3" {
			t.Fatalf("%d %v, %s", moved, err, pendingToPoll())
		}
	})
}

// An entry a tick holds is not held when its stream is paused: a push may be under way for it,
// and what the tick says of it afterwards has to count, or the SET would be delivered again
// when the stream is enabled. One whose tick is gone, its claim run out, is held with the
// others.
func TestEntryATickHoldsIsNotHeldWhenItsStreamIsPausedUntilTheClaimHasRunOut(t *testing.T) {
	each(t, func(t *testing.T, db database) {
		clock := newTestClock()
		store := sqlstore.NewOutboxStore(db.ops, prefix, clock.Now)
		of := owner("alice")
		claim := func(token string) []transmitter.OutboxEntry {
			t.Helper()
			claimed, err := store.ClaimDue(ctx, transmitter.OutboxClaim{Kind: transmitter.OutboxPush, Token: token, Lease: time.Minute, Limit: 1})
			must(t, err)
			return claimed
		}
		queue(t, store, of, "a1")
		clock.Advance(time.Millisecond)
		queue(t, store, of, "a2")
		held := claim("t1")
		if ids(held) != "a1" {
			t.Fatalf("%s claimed", ids(held))
		}
		// the event that says so stays due, and so does what a tick holds
		if paused, err := store.Hold(ctx, of, []string{eventtypes.SSFStreamUpdated}); err != nil || paused != 1 {
			t.Fatalf("%d %v", paused, err)
		}
		// the push went well, and the tick says so
		if delivered, err := store.MarkDelivered(ctx, held[0].ID, "t1"); err != nil || delivered == nil {
			t.Fatalf("%v %v", delivered, err)
		}
		if released, err := store.Release(ctx, of); err != nil || released != 1 {
			t.Fatalf("%d %v", released, err)
		}
		if again := claim("t2"); ids(again) != "a2" {
			t.Fatalf("%s claimed", ids(again))
		}
		clock.Advance(time.Minute + time.Second)
		if paused, err := store.Hold(ctx, of, nil); err != nil || paused != 1 {
			t.Fatalf("%d %v", paused, err)
		}
		// the tick that finds it has not begun with an entry it holds takes it as well
		clock.Advance(time.Millisecond)
		queue(t, store, of, "a3")
		unsent := claim("t3")
		if ids(unsent) != "a3" {
			t.Fatalf("%s claimed", ids(unsent))
		}
		if paused, err := store.HoldClaimed(ctx, of, []string{eventtypes.SSFStreamUpdated}); err != nil || paused != 1 {
			t.Fatalf("%d %v", paused, err)
		}
		// what the tick says of it afterwards changes nothing
		if deferred, err := store.Defer(ctx, unsent[0].ID, "t3", clock.Now().Add(30*time.Second), "the stream is paused"); err != nil || deferred != nil {
			t.Fatalf("%v %v", deferred, err)
		}
		if released, err := store.Release(ctx, of); err != nil || released != 2 {
			t.Fatalf("%d %v", released, err)
		}
	})
}

// A tick that finds an entry it holds to be of a stream that is not pushed to any more hands
// it over with the others, and the entry is not that tick's any more.
func TestEntryATickHoldsIsHandedOverAndIsNotThatTicksAnyMore(t *testing.T) {
	each(t, func(t *testing.T, db database) {
		clock := newTestClock()
		store := sqlstore.NewOutboxStore(db.ops, prefix, clock.Now)
		of := owner("alice")
		queue(t, store, of, "a1")
		claim := func(token string) []transmitter.OutboxEntry {
			claimed, err := store.ClaimDue(ctx, transmitter.OutboxClaim{Kind: transmitter.OutboxPush, Token: token, Lease: time.Minute, Limit: 10})
			must(t, err)
			return claimed
		}
		held := claim("t1")
		if len(held) != 1 {
			t.Fatalf("%d claimed", len(held))
		}
		if moved, err := store.HandOver(ctx, of, transmitter.OutboxPoll); err != nil || moved != 1 {
			t.Fatalf("%d %v", moved, err)
		}
		// what the tick says of it afterwards changes nothing
		if deferred, err := store.Defer(ctx, held[0].ID, "t1", clock.Now().Add(5*time.Second), "handed over"); err != nil || deferred != nil {
			t.Fatalf("%v %v", deferred, err)
		}
		if given, err := store.MarkDeadLetter(ctx, held[0].ID, "t1", "orphaned", false, transmitter.Orphaned); err != nil || given != nil {
			t.Fatalf("%v %v", given, err)
		}
		polled := of.WithKind(transmitter.OutboxPoll)
		pending, err := store.FindPending(ctx, polled, 10)
		must(t, err)
		count, err := store.Count(ctx, polled, transmitter.OutboxPending)
		must(t, err)
		if ids(pending) != "a1" || count != 1 || len(claim("t2")) != 0 {
			t.Fatalf("%s pending, %d counted", ids(pending), count)
		}
		if again, err := store.HandOver(ctx, polled, transmitter.OutboxPoll); err != nil || again != 0 {
			t.Fatalf("%d %v", again, err)
		}
	})
}

// changingDB is a database before whose statements something happens: what another node does
// between two statements of a store.
type changingDB struct {
	sqlcore.DB
	before func(query string)
}

func (d *changingDB) ExecContext(c context.Context, query string, args ...any) (sql.Result, error) {
	d.before(query)
	return d.DB.ExecContext(c, query, args...)
}

// The store reads the entries that are due and claims each by its id. An entry another node
// moved to the poll in between is not claimed by a tick that pushes: nothing moves an entry a
// tick holds, so a stream that became a pushed one again would leave it behind as one to be
// fetched.
func TestStalePushClaimCannotStrandAnEntryOnThePollSide(t *testing.T) {
	each(t, func(t *testing.T, db database) {
		clock := newTestClock()
		store := sqlstore.NewOutboxStore(db.ops, prefix, clock.Now)
		of := owner("alice")
		polled := of.WithKind(transmitter.OutboxPoll)
		entry := queue(t, store, of, "a1")
		switched := false
		changing := &changingDB{DB: db.ops.DB(), before: func(query string) {
			if switched || !strings.Contains(query, "SET CLAIM_TOKEN = ") {
				return
			}
			switched = true
			// another node changes the stream after the entry was read and before it is
			// claimed
			if moved, err := store.ChangeKind(ctx, of, transmitter.OutboxPoll); err != nil || moved != 1 {
				t.Errorf("%d %v", moved, err)
			}
		}}
		drainer := sqlstore.NewOutboxStore(sqlcore.NewOperations(changing, db.ops.Dialect()), prefix, clock.Now)
		_, err := drainer.ClaimDue(ctx, transmitter.OutboxClaim{Kind: transmitter.OutboxPush, Token: "tick", Lease: time.Minute, Limit: 1})
		must(t, err)
		if !switched {
			t.Fatal("nothing was claimed by a statement")
		}
		// the stream is changed back before this tick lets go of what it did not get to
		_, err = store.ChangeKind(ctx, polled, transmitter.OutboxPush)
		must(t, err)
		_, err = drainer.ReleaseClaims(ctx, []string{entry.ID}, "tick")
		must(t, err)
		clock.Advance(time.Minute + time.Second)
		found, err := store.FindByID(ctx, entry.ID)
		must(t, err)
		if found == nil || found.Kind != transmitter.OutboxPush {
			t.Fatalf("%+v", found)
		}
		next, err := store.ClaimDue(ctx, transmitter.OutboxClaim{Kind: transmitter.OutboxPush, Token: "next", Lease: time.Minute, Limit: 1})
		must(t, err)
		if ids(next) != "a1" {
			t.Fatalf("claimed %q", ids(next))
		}
	})
}

// The store reads the entries that waited too long and gives up each by its id. An entry
// another node moved to the poll in between is not given up by the age an entry may wait to be
// pushed: what waits to be fetched may wait for another time.
func TestEntryThatWentToThePollMeanwhileIsNotGivenUpByTheAgeOfAPush(t *testing.T) {
	each(t, func(t *testing.T, db database) {
		clock := newTestClock()
		store := sqlstore.NewOutboxStore(db.ops, prefix, clock.Now)
		of := owner("alice")
		entry := queue(t, store, of, "a1")
		clock.Advance(4 * 24 * time.Hour)
		switched := false
		changing := &changingDB{DB: db.ops.DB(), before: func(query string) {
			if switched || !strings.Contains(query, "'PENDING_MAX_AGE'") {
				return
			}
			switched = true
			// another node changes the stream after the entry was read and before it is
			// given up
			if moved, err := store.ChangeKind(ctx, of, transmitter.OutboxPoll); err != nil || moved != 1 {
				t.Errorf("%d %v", moved, err)
			}
		}}
		drainer := sqlstore.NewOutboxStore(sqlcore.NewOperations(changing, db.ops.Dialect()), prefix, clock.Now)
		expired, err := drainer.ExpireQueued(ctx, transmitter.OutboxPush, "", clock.Now().Add(-3*24*time.Hour), 10, "waited longer than 72h")
		must(t, err)
		if !switched || len(expired) != 0 {
			t.Fatalf("switched %v, %d given up", switched, len(expired))
		}
		found, err := store.FindByID(ctx, entry.ID)
		must(t, err)
		if found == nil || found.Kind != transmitter.OutboxPoll || found.Status != transmitter.OutboxPending {
			t.Fatalf("%+v", found)
		}
	})
}

func TestEntriesThatWaitedTooLongAreGivenUpAndSettledOnesRemoved(t *testing.T) {
	each(t, func(t *testing.T, db database) {
		clock := newTestClock()
		store := sqlstore.NewOutboxStore(db.ops, prefix, clock.Now)
		old := queue(t, store, owner("stream"), "old")
		clock.Advance(2 * time.Hour)
		queue(t, store, owner("stream"), "new")
		expired, err := store.ExpireQueued(ctx, transmitter.OutboxPush, issuer, clock.Now().Add(-time.Hour), 10, "waited longer than 1h0m0s")
		if err != nil || len(expired) != 1 || expired[0].ID != old.ID || expired[0].DeadLetterCause != transmitter.PendingMaxAge ||
			expired[0].LastError != "waited longer than 1h0m0s" {
			t.Fatalf("%v %v", expired, err)
		}
		dead, _ := store.FindByStatus(ctx, transmitter.OutboxPush, "", transmitter.OutboxDeadLetter, 10)
		if len(dead) != 1 {
			t.Fatalf("%v", dead)
		}
		if _, err := store.Purge(ctx, transmitter.OutboxPush, issuer, transmitter.OutboxPending, clock.Now()); err == nil {
			t.Fatal("only settled entries are purged")
		}
		if purged, _ := store.Purge(ctx, transmitter.OutboxPush, issuer, transmitter.OutboxDeadLetter, clock.Now()); purged != 0 {
			t.Fatal("kept from when it was given up")
		}
		clock.Advance(time.Second)
		if purged, err := store.Purge(ctx, transmitter.OutboxPush, issuer, transmitter.OutboxDeadLetter, clock.Now()); err != nil || purged != 1 {
			t.Fatalf("%d %v", purged, err)
		}
		pending, _ := store.FindByStatus(ctx, transmitter.OutboxPush, issuer, transmitter.OutboxPending, 10)
		if deleted, err := store.Delete(ctx, transmitter.OutboxPush, []string{pending[0].ID, "of-nobody"}); err != nil || deleted != 1 {
			t.Fatalf("%d %v", deleted, err)
		}
	})
}

func TestLockIsOneNodesUntilItIsGivenBackOrRunsOut(t *testing.T) {
	each(t, func(t *testing.T, db database) {
		clock := newTestClock()
		lock := sqlstore.NewLock(db.ops, prefix, clock.Now)
		acquire := func(name, holder string) bool {
			acquired, err := lock.TryAcquire(ctx, name, holder, time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			return acquired
		}
		name := transmitter.StreamsLockName(issuer)
		if !acquire(name, "node-1") || acquire(name, "node-2") || !acquire(name, "node-1") || !acquire("another", "node-2") {
			t.Fatal("one holder at a time, which may take its lock again")
		}
		must(t, lock.Release(ctx, name, "node-2"))
		if acquire(name, "node-2") {
			t.Fatal("given back by its holder only")
		}
		must(t, lock.Release(ctx, name, "node-1"))
		if !acquire(name, "node-2") {
			t.Fatal("free once it is given back")
		}
		clock.Advance(61 * time.Second)
		if !acquire(name, "node-1") {
			t.Fatal("free once its lease ran out")
		}
		if _, err := lock.TryAcquire(ctx, name, "node-1", 0); err == nil {
			t.Fatal("no lease")
		}
	})
}

// JdbcSsfStreamStoresTests

func stream(t *testing.T, of, streamID, receiver string) *transmitter.EventStream {
	t.Helper()
	request := ssf.PushRequest(mustURL(t, "https://rx.example/push"), "Bearer of-the-receiver", []string{"CaepSessionRevoked"}, "a stream")
	configuration, err := ssf.NewStreamConfigurationBuilder(request).StreamID(streamID).Issuer(of).Audience(receiver).
		EventsSupported(eventtypes.Deliverable()...).Build()
	must(t, err)
	return &transmitter.EventStream{Receiver: receiver, Configuration: configuration, Request: request,
		Status:   ssf.StreamStatus{StreamID: streamID, Status: "enabled"},
		Metadata: transmitter.NewStreamMetadata(time.Date(2026, 6, 1, 12, 0, 0, 500, time.UTC))}
}

func TestStreamIsReadAsItWasStored(t *testing.T) {
	each(t, func(t *testing.T, db database) {
		store := sqlstore.NewStreamStore(db.ops, prefix)
		if nothing, err := store.Find(ctx, issuer, "stream-1"); nothing != nil || err != nil {
			t.Fatalf("%v %v", nothing, err)
		}
		stored := stream(t, issuer, "stream-1", rx)
		stored.Status = ssf.StreamStatus{StreamID: "stream-1", Status: "paused", Reason: "maintenance"}
		stored.Metadata = stored.Metadata.WithAttribute("approved-by", "carol").WithUpdatedAt(stored.Metadata.CreatedAt.Add(time.Minute))
		stored.Metadata.Generation = 3
		must(t, store.Save(ctx, stored))
		read, err := store.Find(ctx, issuer, "stream-1")
		if err != nil || read.Receiver != rx || read.Issuer() != issuer || !read.IsPush() || !read.IsPaused() || read.Status.Reason != "maintenance" ||
			read.PushAuthorizationReference() != "Bearer of-the-receiver" || read.Configuration.Delivery().AuthorizationHeader() != "" ||
			read.Configuration.DeliveryEndpointURL().String() != "https://rx.example/push" || len(read.Configuration.EventsDelivered()) != 1 ||
			read.Metadata.Generation != 3 || read.Metadata.Attributes["approved-by"] != "carol" || !read.Metadata.CreatedAt.Equal(stored.Metadata.CreatedAt) ||
			read.Metadata.UpdatedAt.Sub(read.Metadata.CreatedAt) != time.Minute || !read.Request.Equal(stored.Request) {
			t.Fatalf("%v %v", read, err)
		}
		// an identifier in another spelling is another stream, and so is one of another issuer
		if other, _ := store.Find(ctx, issuer, "STREAM-1"); other != nil {
			t.Fatalf("%v", other)
		}
		if other, _ := store.Find(ctx, "https://other.example", "stream-1"); other != nil {
			t.Fatalf("%v", other)
		}
	})
}

func TestSavingAgainReplacesTheStream(t *testing.T) {
	each(t, func(t *testing.T, db database) {
		clock := newTestClock()
		store := sqlstore.NewStreamStore(db.ops, prefix)
		first := stream(t, issuer, "stream-1", rx)
		must(t, store.Save(ctx, first))
		later := stream(t, issuer, "stream-2", rx)
		later.Metadata = transmitter.NewStreamMetadata(first.Metadata.CreatedAt.Add(time.Hour))
		must(t, store.Save(ctx, later))
		must(t, store.Save(ctx, stream(t, issuer, "stream-3", "other")))
		must(t, store.Save(ctx, stream(t, "https://other.example", "stream-1", rx)))
		// the receiver being seen is noted apart from what else changes a stream
		must(t, store.Touch(ctx, issuer, "stream-1", clock.Now()))
		changed := stream(t, issuer, "stream-1", rx)
		changed.Status = ssf.StreamStatus{StreamID: "stream-1", Status: "disabled"}
		must(t, store.Save(ctx, changed))
		read, _ := store.Find(ctx, issuer, "stream-1")
		if !read.IsDisabled() || !read.Metadata.LastActivityAt.Equal(clock.Now()) {
			t.Fatalf("%v %v", read, read.Metadata.LastActivityAt)
		}
		ofReceiver, err := store.FindByReceiver(ctx, issuer, rx)
		all, _ := store.FindAll(ctx, issuer)
		if err != nil || len(ofReceiver) != 2 || ofReceiver[0].StreamID() != "stream-1" || ofReceiver[1].StreamID() != "stream-2" || len(all) != 3 {
			t.Fatalf("%v %v %v", ofReceiver, all, err)
		}
		if deleted, _ := store.Delete(ctx, "https://other.example", "stream-2"); deleted {
			t.Fatal("the stream of another issuer")
		}
		if deleted, err := store.Delete(ctx, issuer, "stream-2"); err != nil || !deleted {
			t.Fatal(err)
		}
		if again, _ := store.Delete(ctx, issuer, "stream-2"); again {
			t.Fatal("deleted twice")
		}
	})
}

func TestStreamWithoutAStatusIsEnabled(t *testing.T) {
	each(t, func(t *testing.T, db database) {
		store := sqlstore.NewStreamStore(db.ops, prefix)
		without := stream(t, issuer, "stream-1", rx)
		without.Status = ssf.StreamStatus{}
		must(t, store.Save(ctx, without))
		// and one that was stored before the schema had the generation has the first
		_, err := db.ops.Update(ctx, "UPDATE "+sqlstore.StreamTable(prefix)+" SET GENERATION = NULL, UPDATED_AT = NULL, LAST_ACTIVITY_AT = NULL")
		must(t, err)
		read, err := store.Find(ctx, issuer, "stream-1")
		if err != nil || !read.IsEnabled() || read.Status.StreamID != "stream-1" || read.Metadata.Generation != 0 ||
			!read.Metadata.UpdatedAt.Equal(read.Metadata.CreatedAt) || !read.Metadata.LastActivityAt.Equal(read.Metadata.CreatedAt) {
			t.Fatalf("%v %v", read, err)
		}
	})
}

func TestSubjectOfOneStreamIssuerOrKindIsNotThatOfAnother(t *testing.T) {
	each(t, func(t *testing.T, db database) {
		store := sqlstore.NewStreamSubjectStore(db.ops, prefix)
		alice := ssf.IssSub(issuer, "alice")
		find := func(of string, kind transmitter.SubjectKind, subjects ...ssf.Claims) int {
			found, err := store.FindStreams(ctx, of, subjects, kind)
			must(t, err)
			return len(found)
		}
		must(t, store.Register(ctx, issuer, "stream-1", alice, transmitter.Followed))
		must(t, store.Register(ctx, issuer, "stream-1", alice, transmitter.Followed))
		must(t, store.Register(ctx, issuer, "stream-2", alice, transmitter.Excluded))
		if find(issuer, transmitter.Followed, alice) != 1 || find(issuer, transmitter.Excluded, alice) != 1 || find("https://other.example", transmitter.Followed, alice) != 0 ||
			find(issuer, transmitter.Followed, ssf.IssSub(issuer, "Alice")) != 0 || find(issuer, transmitter.Followed) != 0 {
			t.Fatal("a registration is of one stream, issuer and kind")
		}
		// the same in whatever order its members come
		if find(issuer, transmitter.Followed, ssf.Claims{"sub": "alice", "iss": issuer, "format": "iss_sub"}) != 1 ||
			sqlstore.SubjectKey(alice) != sqlstore.SubjectKey(ssf.Claims{"sub": "alice", "iss": issuer, "format": "iss_sub"}) {
			t.Fatal("the order of the members")
		}
		// registering again changes the kind
		must(t, store.Register(ctx, issuer, "stream-1", alice, transmitter.Excluded))
		if find(issuer, transmitter.Followed, alice) != 0 || find(issuer, transmitter.Excluded, alice) != 2 {
			t.Fatal("one registration of a subject with a stream")
		}
		// many subjects are asked for at once
		many := make([]ssf.Claims, 0, 250)
		for index := range 250 {
			many = append(many, ssf.Opaque(strings.Repeat("s", index+1)))
		}
		must(t, store.Register(ctx, issuer, "stream-3", many[249], transmitter.Followed))
		if find(issuer, transmitter.Followed, many...) != 1 {
			t.Fatal("many subjects")
		}
		if removed, err := store.Unregister(ctx, issuer, "stream-1", alice); err != nil || !removed {
			t.Fatal(err)
		}
		if removed, _ := store.Unregister(ctx, issuer, "stream-1", alice); removed {
			t.Fatal("unregistered twice")
		}
		must(t, store.Clear(ctx, issuer, "stream-2"))
		if find(issuer, transmitter.Excluded, alice) != 0 || find(issuer, transmitter.Followed, many[249]) != 1 {
			t.Fatal("the registrations of a deleted stream are gone, and no other")
		}
	})
}

func TestKeyOfASubjectIsTheOneTheJavaLibraryMakes(t *testing.T) {
	// the SHA-256 of {"format":"iss_sub","iss":"https://idp.example/a&b","sub":"<alice>"}: the
	// names sorted, and nothing escaped that JSON does not ask for
	key := sqlstore.SubjectKey(ssf.Claims{"sub": "<alice>", "format": "iss_sub", "iss": "https://idp.example/a&b"})
	if key != sqlcore.KeyOfText(`{"format":"iss_sub","iss":"https://idp.example/a&b","sub":"<alice>"}`) {
		t.Fatal(key)
	}
	nested := sqlstore.SubjectKey(ssf.Complex(ssf.Email("a@example.com"), ssf.Opaque("s")))
	if nested != sqlcore.KeyOfText(`{"format":"complex","session":{"format":"opaque","id":"s"},"user":{"email":"a@example.com","format":"email"}}`) {
		t.Fatal(nested)
	}
}

// ---- the receivers

func TestReceiverIsFoundByNameAndByClientAndReadAsItWasStored(t *testing.T) {
	each(t, func(t *testing.T, db database) {
		receivers := sqlstore.NewReceiverRegistrationStore(db.ops, prefix)
		nothing, err := receivers.FindByName(ctx, issuer, "acme")
		must(t, err)
		all, err := receivers.FindAll(ctx, issuer)
		must(t, err)
		deleted, err := receivers.Delete(ctx, issuer, "acme")
		must(t, err)
		if nothing != nil || len(all) != 0 || deleted {
			t.Fatalf("%v %v %v", nothing, all, deleted)
		}
		acme := transmitter.NewReceiverRegistration("acme")
		acme.ClientID, acme.Description, acme.Audience = "acme-client", "The receiver of Acme", []string{"https://acme.example"}
		acme.Events, acme.DeliveryMethods, acme.Access = []string{"CaepSessionRevoked", "CaepCredentialChange"}, []ssf.DeliveryMethod{ssf.Push}, transmitter.AccessRead
		acme.PushEndpointPatterns, acme.Profile = []string{"https://acme.example/ssf/*"}, ssf.ProfileSSECAEP
		acme.MinVerificationInterval, acme.VerifyStreamAfterCreation, acme.InactivityTimeout = new(5*time.Minute), new(true), new(2*time.Hour)
		acme.DefaultStreamStatus, acme.VerificationRegardlessOfStatus, acme.TracePropagation = ssf.StatePaused, true, true
		acme.Attributes = map[string]any{"tenant": "acme", "limits": map[string]any{"streams": 1}}
		must(t, receivers.Save(ctx, issuer, acme))
		must(t, receivers.Save(ctx, issuer, transmitter.NewReceiverRegistration("plain")))

		read, err := receivers.FindByName(ctx, issuer, "acme")
		must(t, err)
		if read == nil || read.Name != "acme" || read.ClientID != "acme-client" || read.Description != "The receiver of Acme" ||
			len(read.Audience) != 1 || read.Audience[0] != "https://acme.example" ||
			len(read.Events) != 2 || read.Events[0] != eventtypes.CaepSessionRevoked || read.Events[1] != eventtypes.CaepCredentialChange ||
			len(read.DeliveryMethods) != 1 || read.DeliveryMethods[0] != ssf.Push || read.Access != transmitter.AccessRead ||
			len(read.PushEndpointPatterns) != 1 || read.PushEndpointPatterns[0] != "https://acme.example/ssf/*" || read.Profile != ssf.ProfileSSECAEP ||
			read.MinVerificationInterval == nil || *read.MinVerificationInterval != 5*time.Minute ||
			read.VerifyStreamAfterCreation == nil || !*read.VerifyStreamAfterCreation ||
			read.InactivityTimeout == nil || *read.InactivityTimeout != 2*time.Hour || read.DefaultStreamStatus != ssf.StatePaused ||
			!read.VerificationRegardlessOfStatus || !read.TracePropagation || read.Attributes["tenant"] != "acme" {
			t.Fatalf("%+v", read)
		}
		if limits, ok := read.Attributes["limits"].(map[string]any); !ok || fmt.Sprint(limits["streams"]) != "1" {
			t.Fatalf("%v", read.Attributes)
		}
		byClient, err := receivers.FindByClientID(ctx, issuer, "acme-client")
		must(t, err)
		inAnotherCase, err := receivers.FindByClientID(ctx, issuer, "ACME-CLIENT")
		must(t, err)
		if byClient == nil || byClient.Name != "acme" || inAnotherCase != nil {
			t.Fatalf("%v %v", byClient, inAnotherCase)
		}
		// what a registration leaves open stays open
		plain, err := receivers.FindByName(ctx, issuer, "plain")
		must(t, err)
		if plain.ClientID != "" || plain.Events != nil || plain.DeliveryMethods != nil || plain.MinVerificationInterval != nil ||
			plain.VerifyStreamAfterCreation != nil || plain.InactivityTimeout != nil || plain.DefaultStreamStatus != "" ||
			plain.VerificationRegardlessOfStatus || plain.TracePropagation || plain.Access != transmitter.AccessManage || plain.Profile != ssf.ProfileSSF1_0 {
			t.Fatalf("%+v", plain)
		}
		all, err = receivers.FindAll(ctx, issuer)
		must(t, err)
		if len(all) != 2 || all[0].Name != "acme" || all[1].Name != "plain" {
			t.Fatalf("%v", all)
		}
		// no events at all is something else than no limit
		none := transmitter.NewReceiverRegistration("none")
		none.Events, none.DeliveryMethods = []string{}, []ssf.DeliveryMethod{}
		must(t, receivers.Save(ctx, issuer, none))
		if none, err = receivers.FindByName(ctx, issuer, "none"); err != nil || none.Events == nil || len(none.Events) != 0 ||
			none.DeliveryMethods == nil || len(none.DeliveryMethods) != 0 {
			t.Fatalf("%+v %v", none, err)
		}
		// of one transmitter, not of another
		elsewhere, err := receivers.FindByName(ctx, "https://other.example", "acme")
		must(t, err)
		clientElsewhere, err := receivers.FindByClientID(ctx, "https://other.example", "acme-client")
		must(t, err)
		if elsewhere != nil || clientElsewhere != nil {
			t.Fatal("the receiver of one transmitter is found at another")
		}
		deleted, err = receivers.Delete(ctx, issuer, "acme")
		must(t, err)
		gone, err := receivers.FindByClientID(ctx, issuer, "acme-client")
		must(t, err)
		if !deleted || gone != nil {
			t.Fatalf("%v %v", deleted, gone)
		}
	})
}

func TestClientIsOneReceiverOfATransmitter(t *testing.T) {
	each(t, func(t *testing.T, db database) {
		receivers := sqlstore.NewReceiverRegistrationStore(db.ops, prefix)
		client := func(name, clientID, description string) *transmitter.ReceiverRegistration {
			registration := transmitter.NewReceiverRegistration(name)
			registration.ClientID, registration.Description = clientID, description
			return registration
		}
		must(t, receivers.Save(ctx, issuer, client("acme", "client", "")))
		if err := receivers.Save(ctx, issuer, client("other", "client", "")); !errors.Is(err, transmitter.ErrReceiverClientTaken) ||
			!strings.Contains(err.Error(), "acme") {
			t.Fatalf("%v", err)
		}
		// the same receiver again, also as it is, with another client, and the client at another
		// transmitter
		must(t, receivers.Save(ctx, issuer, client("acme", "client", "again")))
		must(t, receivers.Save(ctx, issuer, client("acme", "client", "again")))
		must(t, receivers.Save(ctx, issuer, client("acme", "new-client", "")))
		must(t, receivers.Save(ctx, issuer, client("other", "client", "")))
		must(t, receivers.Save(ctx, "https://other.example", client("third", "client", "")))
		ofClient, err := receivers.FindByClientID(ctx, issuer, "client")
		must(t, err)
		ofNewClient, err := receivers.FindByClientID(ctx, issuer, "new-client")
		must(t, err)
		if ofClient == nil || ofClient.Name != "other" || ofNewClient == nil || ofNewClient.Name != "acme" {
			t.Fatalf("%v %v", ofClient, ofNewClient)
		}
		// several receivers without a client are no clash
		must(t, receivers.Save(ctx, issuer, transmitter.NewReceiverRegistration("no-client-1")))
		must(t, receivers.Save(ctx, issuer, transmitter.NewReceiverRegistration("no-client-2")))
		if all, err := receivers.FindAll(ctx, issuer); err != nil || len(all) != 4 {
			t.Fatalf("%v %v", all, err)
		}
		// and a registration that is not valid is not kept
		if receivers.Save(ctx, issuer, transmitter.NewReceiverRegistration(" ")) == nil {
			t.Fatal("a receiver without a name is kept")
		}
	})
}

// A registration the Java library wrote is read, and what is written is what it reads.
func TestRegistrationIsStoredAsTheJavaLibraryStoresIt(t *testing.T) {
	each(t, func(t *testing.T, db database) {
		receivers := sqlstore.NewReceiverRegistrationStore(db.ops, prefix)
		java := `{"name":"java","client_id":"java-client","audience":["https://java.example"],"events":[],"delivery_methods":["POLL"],` +
			`"access":"READ","push_endpoint_patterns":[],"profile":"SSF_1_0","min_verification_interval":0,"inactivity_timeout":600,` +
			`"default_stream_status":"disabled","verification_regardless_of_status":false,"attributes":{}}`
		_, err := db.ops.Update(ctx, "INSERT INTO "+sqlstore.ReceiverTable(prefix)+
			" (ISSUER_KEY, NAME_KEY, ISSUER, NAME, CLIENT_KEY, REGISTRATION) VALUES (?, ?, ?, ?, ?, ?)",
			sqlcore.Key(issuer), sqlcore.Key("java"), issuer, "java", sqlcore.Key("java-client"), java)
		must(t, err)
		read, err := receivers.FindByClientID(ctx, issuer, "java-client")
		must(t, err)
		if read == nil || read.Name != "java" || read.Access != transmitter.AccessRead || read.Events == nil || len(read.Events) != 0 ||
			len(read.DeliveryMethods) != 1 || read.DeliveryMethods[0] != ssf.Poll || read.MinVerificationInterval == nil ||
			*read.MinVerificationInterval != 0 || *read.InactivityTimeout != 10*time.Minute || read.DefaultStreamStatus != ssf.StateDisabled ||
			read.VerificationRegardlessOfStatus {
			t.Fatalf("%+v", read)
		}
		must(t, receivers.Save(ctx, issuer, read))
		rows, err := db.ops.Query(ctx, "SELECT REGISTRATION FROM "+sqlstore.ReceiverTable(prefix)+" WHERE NAME = ?", -1, "java")
		must(t, err)
		var written map[string]any
		must(t, json.Unmarshal([]byte(rows[0].String(0)), &written))
		for member, expected := range map[string]string{"access": "READ", "profile": "SSF_1_0", "delivery_methods": "[POLL]", "events": "[]",
			"audience": "[https://java.example]", "push_endpoint_patterns": "[]", "min_verification_interval": "0", "inactivity_timeout": "600",
			"default_stream_status": "disabled", "attributes": "map[]", "client_id": "java-client", "name": "java"} {
			if got := fmt.Sprint(written[member]); got != expected {
				t.Errorf("%s = %s", member, got)
			}
		}
		// what the Java library does not find it cannot read: a registration that is not stored
		// as it should be is an error, and no registration with what could be read of it
		_, err = db.ops.Update(ctx, "UPDATE "+sqlstore.ReceiverTable(prefix)+" SET REGISTRATION = ? WHERE NAME = ?",
			`{"name":"java","access":"ROOT","profile":"SSF_1_0"}`, "java")
		must(t, err)
		if _, err := receivers.FindByName(ctx, issuer, "java"); err == nil {
			t.Fatal("a registration with an access that is none is read")
		}
	})
}

// A push endpoint with user information was taken before it was refused. A stream that was
// kept with one must not keep the streams of its issuer from being read, or no event of the
// issuer is dispatched.
func TestStreamOfBeforeUserInformationWasRefusedDoesNotKeepTheOthersFromBeingRead(t *testing.T) {
	each(t, func(t *testing.T, db database) {
		store := sqlstore.NewStreamStore(db.ops, prefix)
		must(t, store.Save(ctx, stream(t, issuer, "legacy", "alice")))
		must(t, store.Save(ctx, stream(t, issuer, "s2", "bob")))
		changed, err := db.ops.Update(ctx, "UPDATE "+sqlstore.StreamTable(prefix)+" SET REQUEST = ? WHERE STREAM_ID = ?",
			`{"delivery":{"method":"`+ssf.PushURI+`","endpoint_url":"https://user:pw0rd@receiver.example/push"}}`, "legacy")
		if err != nil || changed != 1 {
			t.Fatalf("%d %v", changed, err)
		}
		all, err := store.FindAll(ctx, issuer)
		if err != nil || len(all) != 2 {
			t.Fatalf("%v %v", all, err)
		}
		legacy, err := store.Find(ctx, issuer, "legacy")
		if err != nil || legacy == nil || legacy.Request.Delivery() == nil || legacy.Request.Delivery().EndpointURL() != nil {
			t.Fatalf("%v %v", legacy, err)
		}
	})
}
