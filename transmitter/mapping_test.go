package transmitter_test

import (
	"context"
	"errors"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/transmitter"
)

// SsfSubjectMapperTests: receivers that know the subjects of a transmitter by identifiers of
// their own: here pairwise ones, a different identifier of a user for every receiver.

// pairwise gives every receiver an identifier of its own for a user, and finds the user again
// for an identifier a receiver names; a receiver called "stranger" knows no user.
type pairwise struct{}

// as an identity provider does: by the client the receiver is, if it is one
func prefixOf(ctx context.Context, of *transmitter.MappingContext) (string, error) {
	clientID, err := of.ClientID(ctx)
	if err != nil {
		return "", err
	}
	if clientID == "" {
		clientID = of.Receiver()
	}
	return clientID + "~", nil
}

func (pairwise) ToReceiver(ctx context.Context, of *transmitter.MappingContext, subject *ssf.Subject) (ssf.Claims, error) {
	if of.Receiver() == "stranger" {
		return nil, nil
	}
	prefix, err := prefixOf(ctx, of)
	return ssf.IssSub(issuer, prefix+subject.Sub()), err
}

func (pairwise) FromReceiver(ctx context.Context, of *transmitter.MappingContext, subject ssf.Claims) (ssf.Claims, error) {
	prefix, err := prefixOf(ctx, of)
	named, _ := subject["sub"].(string)
	if err != nil || !strings.HasPrefix(named, prefix) {
		return nil, err
	}
	return ssf.IssSub(issuer, strings.TrimPrefix(named, prefix)), nil
}

// actor names the "actor" of an event as the receiver knows it, with the subject mapper of the
// transmitter, and keeps events with a "secret" member from the receiver called "globex".
func actor(ctx context.Context, of *transmitter.MappingContext, payload ssf.Claims) (ssf.Claims, error) {
	if _, secret := payload["secret"]; secret && of.Receiver() == "globex" {
		return nil, nil
	}
	named, ok := payload["actor"].(ssf.Claims)
	if !ok {
		return payload, nil
	}
	known, err := of.ToReceiver(ctx, ssf.SubjectFrom(named))
	if err != nil {
		return nil, err
	}
	mapped := ssf.Claims{}
	for name, value := range payload {
		mapped[name] = value
	}
	mapped["actor"] = known
	return mapped, nil
}

var admin = ssf.IssSub(issuer, "admin-1")

// mapping is a transmitter with the two mappers, whose pushes run when it publishes.
func mapping(t *testing.T, store transmitter.ReceiverRegistrationStore, customize ...func(settings *transmitter.Settings, options *transmitter.Options)) *fixture {
	t.Helper()
	return newFixture(t, append([]func(settings *transmitter.Settings, options *transmitter.Options){
		func(settings *transmitter.Settings, options *transmitter.Options) {
			settings.MinVerificationInterval = 0
			options.SubjectMapper, options.EventMapper, options.ReceiverRegistrations = pairwise{}, actor, store
			options.Execute = func(tick func()) { tick() }
		}}, customize...)...)
}

func registeringSubjectsOnly(settings *transmitter.Settings, _ *transmitter.Options) {
	settings.DefaultSubjects = transmitter.DefaultSubjectsNone
}

func (f *fixture) publishEvent(payload ssf.Claims, user string) []string {
	f.t.Helper()
	jtis, err := f.transmitter.Publish(ctx, ssf.NewGenericEvent("CaepSessionRevoked", payload), ssf.IssSub(issuer, user))
	if err != nil {
		f.t.Fatal(err)
	}
	return jtis
}

// pushedTo are the sub of the sub_id of the SETs that were pushed, sorted, and their events.
func (f *fixture) pushedTo() (subjects []string, events []ssf.Claims) {
	f.t.Helper()
	for _, push := range f.pusher.requests() {
		claims := claimsOf(f.t, push.EncodedSET)
		sub, _ := ssf.ObjectMember(claims, "sub_id")["sub"].(string)
		subjects = append(subjects, sub)
		for _, event := range ssf.ObjectMember(claims, "events") {
			events = append(events, event.(map[string]any))
		}
	}
	sort.Strings(subjects)
	return subjects, events
}

func actorsOf(events []ssf.Claims) []string {
	actors := make([]string, 0, len(events))
	for _, event := range events {
		sub, _ := ssf.ObjectMember(event, "actor")["sub"].(string)
		actors = append(actors, sub)
	}
	sort.Strings(actors)
	return actors
}

func TestReceiverThatIsNotToHearOfASubjectGetsNoSET(t *testing.T) {
	metrics := &recordingMetrics{}
	f := mapping(t, nil, func(_ *transmitter.Settings, options *transmitter.Options) { options.Metrics = metrics })
	f.create("stranger", pushTo(t, "stranger"))
	if jtis := f.publishEvent(nil, "user-1"); len(jtis) != 0 || len(f.pusher.requests()) != 0 {
		t.Fatalf("%v", jtis)
	}
	metrics.assert(t, 1, "events.suppressed stranger subject")
}

func TestReceiverTheEventMapperLeavesOutGetsNoSET(t *testing.T) {
	metrics := &recordingMetrics{}
	f := mapping(t, nil, func(_ *transmitter.Settings, options *transmitter.Options) { options.Metrics = metrics })
	f.create("acme", pushTo(t, "acme"))
	f.create("globex", pushTo(t, "globex"))
	if jtis := f.publishEvent(ssf.Claims{"secret": "x"}, "user-1"); len(jtis) != 1 {
		t.Fatalf("%v", jtis)
	}
	if subjects, _ := f.pushedTo(); !reflect.DeepEqual(subjects, []string{"acme~user-1"}) {
		t.Fatalf("%v", subjects)
	}
	metrics.assert(t, 1, "events.suppressed globex filter")
}

func TestSubjectInThePayloadIsTheOneTheReceiverKnows(t *testing.T) {
	f := mapping(t, nil)
	f.create("acme", pushTo(t, "acme"))
	f.create("globex", pushTo(t, "globex"))
	payload := ssf.Claims{"actor": admin, "reason": "policy"}
	if jtis := f.publishEvent(payload, "user-1"); len(jtis) != 2 {
		t.Fatalf("%v", jtis)
	}
	subjects, events := f.pushedTo()
	if !reflect.DeepEqual(subjects, []string{"acme~user-1", "globex~user-1"}) {
		t.Fatalf("%v", subjects)
	}
	// the same mapping as for sub_id, and nothing else of the payload changed
	if !reflect.DeepEqual(actorsOf(events), []string{"acme~admin-1", "globex~admin-1"}) || events[0]["reason"] != "policy" {
		t.Fatalf("%v", events)
	}
	// what the application published is as it was
	if !reflect.DeepEqual(payload["actor"], admin) {
		t.Fatalf("%v", payload)
	}
}

func TestEventWithoutPayloadReachesTheEventMapperAsAnEmptyOne(t *testing.T) {
	var seen []ssf.Claims
	f := mapping(t, nil, func(_ *transmitter.Settings, options *transmitter.Options) {
		options.EventMapper = func(_ context.Context, _ *transmitter.MappingContext, payload ssf.Claims) (ssf.Claims, error) {
			seen = append(seen, payload)
			return payload, nil
		}
	})
	f.create("acme", pushTo(t, "acme"))
	if jtis := f.publishEvent(nil, "user-1"); len(jtis) != 1 {
		t.Fatalf("%v", jtis)
	}
	if _, events := f.pushedTo(); len(events) != 1 || len(events[0]) != 0 || len(seen) != 1 || seen[0] == nil {
		t.Fatalf("%v %v", events, seen)
	}
}

func TestReceiverThatIsAClientGetsTheIdentifierOfItsClient(t *testing.T) {
	// an identity provider with pairwise identifiers: the receiver is one of its clients and
	// finds in a SET the sub of its ID tokens
	f := mapping(t, registrations(t, registered("acme", withClient("acme-client"))), registeringSubjectsOnly)
	acme := f.create("acme", pushTo(t, "acme"))
	if err := f.transmitter.Streams().AddSubject(ctx, "acme", acme.StreamID(), ssf.IssSub(issuer, "acme-client~user-1")); err != nil {
		t.Fatal(err)
	}
	if jtis := f.publishEvent(ssf.Claims{"actor": admin}, "user-1"); len(jtis) != 1 {
		t.Fatalf("%v", jtis)
	}
	subjects, events := f.pushedTo()
	if !reflect.DeepEqual(subjects, []string{"acme-client~user-1"}) || !reflect.DeepEqual(actorsOf(events), []string{"acme-client~admin-1"}) {
		t.Fatalf("%v %v", subjects, events)
	}
}

func TestEveryReceiverGetsTheSubjectAsItKnowsIt(t *testing.T) {
	f := mapping(t, nil)
	f.create("acme", pushTo(t, "acme"))
	f.create("globex", pushTo(t, "globex"))
	if jtis := f.publishEvent(nil, "user-1"); len(jtis) != 2 {
		t.Fatalf("%v", jtis)
	}
	// two receivers, two identifiers for the one user, and never the application's own
	if subjects, _ := f.pushedTo(); !reflect.DeepEqual(subjects, []string{"acme~user-1", "globex~user-1"}) {
		t.Fatalf("%v", subjects)
	}
}

func TestSubjectAReceiverNamesIsTheOneTheApplicationPublishes(t *testing.T) {
	// streams get the events of the subjects their receiver added, and of no other
	f := mapping(t, nil, registeringSubjectsOnly)
	acme := f.create("acme", pushTo(t, "acme"))
	f.create("globex", pushTo(t, "globex"))
	streams := f.transmitter.Streams()

	// an identifier of another receiver, or a made up one, is none of its subjects
	var refused *transmitter.Error
	if err := streams.AddSubject(ctx, "acme", acme.StreamID(), ssf.IssSub(issuer, "globex~user-1")); !errors.As(err, &refused) ||
		refused.Reason != transmitter.NotFound {
		t.Fatalf("%v", err)
	}
	if jtis := f.publishEvent(nil, "user-1"); len(jtis) != 0 {
		t.Fatalf("%v", jtis)
	}

	// acme adds the user by the identifier it has for it
	if err := streams.AddSubject(ctx, "acme", acme.StreamID(), ssf.IssSub(issuer, "acme~user-1")); err != nil {
		t.Fatal(err)
	}
	if jtis := f.publishEvent(nil, "user-1"); len(jtis) != 1 {
		t.Fatalf("%v", jtis)
	}
	if subjects, _ := f.pushedTo(); !reflect.DeepEqual(subjects, []string{"acme~user-1"}) {
		t.Fatalf("%v", subjects)
	}
	if err := streams.RemoveSubject(ctx, "acme", acme.StreamID(), ssf.IssSub(issuer, "acme~user-1")); err != nil {
		t.Fatal(err)
	}
	if jtis := f.publishEvent(nil, "user-1"); len(jtis) != 0 {
		t.Fatalf("%v", jtis)
	}
	// over the endpoints a subject that is none of the receiver's is not found
	if err := streams.RemoveSubject(ctx, "acme", acme.StreamID(), ssf.IssSub(issuer, "made-up")); !errors.As(err, &refused) ||
		refused.Reason != transmitter.NotFound {
		t.Fatalf("%v", err)
	}
}

func TestEventsAboutAStreamItselfKeepTheStreamAsTheirSubject(t *testing.T) {
	f := mapping(t, nil)
	stream := f.create("acme", pushTo(t, "acme"))
	if err := f.verify("acme", stream, "state"); err != nil {
		t.Fatal(err)
	}
	pushes := f.pusher.requests()
	if len(pushes) != 1 {
		t.Fatalf("%d pushes", len(pushes))
	}
	if subject := ssf.ObjectMember(claimsOf(t, pushes[0].EncodedSET), "sub_id"); subject["format"] != "opaque" || subject["id"] != stream.StreamID() {
		t.Fatalf("%v", subject)
	}
}

func TestEventMappersAreAskedOneAfterAnotherUntilOneKeepsTheEventBack(t *testing.T) {
	first := transmitter.EventMapper(func(_ context.Context, _ *transmitter.MappingContext, payload ssf.Claims) (ssf.Claims, error) {
		if _, drop := payload["drop"]; drop {
			return nil, nil
		}
		return ssf.Claims{"first": true}, nil
	})
	var seen []ssf.Claims
	second := transmitter.EventMapper(func(_ context.Context, _ *transmitter.MappingContext, payload ssf.Claims) (ssf.Claims, error) {
		seen = append(seen, payload)
		mapped := ssf.Claims{"second": true}
		for name, value := range payload {
			mapped[name] = value
		}
		return mapped, nil
	})
	both := first.Then(second)
	// the second gets what the first made of the payload
	if mapped, err := both(ctx, nil, ssf.Claims{"x": 1}); err != nil || len(mapped) != 2 || mapped["first"] != true || mapped["second"] != true {
		t.Fatalf("%v %v", mapped, err)
	}
	if len(seen) != 1 || !reflect.DeepEqual(seen[0], ssf.Claims{"first": true}) {
		t.Fatalf("%v", seen)
	}
	// and is not asked for an event the first keeps from the receiver
	if mapped, err := both(ctx, nil, ssf.Claims{"drop": true}); mapped != nil || err != nil || len(seen) != 1 {
		t.Fatalf("%v %v %v", mapped, err, seen)
	}
	// a mapper without a next is itself, and one without a first is the next
	if mapped, _ := first.Then(nil)(ctx, nil, ssf.Claims{}); len(mapped) != 1 {
		t.Fatalf("%v", mapped)
	}
	if mapped, _ := transmitter.EventMapper(nil).Then(second)(ctx, nil, ssf.Claims{}); mapped["second"] != true {
		t.Fatalf("%v", mapped)
	}
}

// SsfTransmitterEndpointsTests, the subjects that stand for another

func uriSubject(uri string) ssf.Claims { return ssf.Claims{"format": "uri", "uri": uri} }

func (f *fixture) publishAbout(subject ssf.Claims) int {
	f.t.Helper()
	jtis, err := f.transmitter.Publish(ctx, ssf.NewGenericEvent("CaepSessionRevoked", nil), subject)
	if err != nil {
		f.t.Fatal(err)
	}
	return len(jtis)
}

func matching(matcher transmitter.SubjectMatcher, defaultSubjects string) func(settings *transmitter.Settings, options *transmitter.Options) {
	return func(settings *transmitter.Settings, options *transmitter.Options) {
		settings.DefaultSubjects, options.SubjectMatcher = defaultSubjects, matcher
	}
}

func TestStreamThatAddedAnOriginGetsTheEventsOfWhatIsUnderItWhereThatIsAskedFor(t *testing.T) {
	workload := uriSubject("wimse://trust.example.com/workload/payment-service")
	domain := uriSubject("wimse://trust.example.com")
	elsewhere := uriSubject("wimse://other.example.com/workload/payment-service")
	lookalike := uriSubject("wimse://trust.example.com.evil.example/workload/payment-service")

	// not unless the transmitter is told: SSF 1.0 matches a subject with itself
	exact := newFixture(t, matching(nil, transmitter.DefaultSubjectsNone))
	stream := exact.createStream(nil)
	if added := exact.call("POST", "/subjects/add", bearer, ssf.Claims{"stream_id": stream, "subject": domain}); added.status != 200 {
		t.Fatalf("%d %s", added.status, added.body)
	}
	if exact.publishAbout(workload) != 0 {
		t.Fatal("a subject stands for another without being told")
	}

	f := newFixture(t, matching(transmitter.URIOriginMatcher(), transmitter.DefaultSubjectsNone))
	stream = f.createStream(nil)
	if f.publishAbout(workload) != 0 {
		t.Fatal("published before the origin was added")
	}
	if added := f.call("POST", "/subjects/add", bearer, ssf.Claims{"stream_id": stream, "subject": domain}); added.status != 200 {
		t.Fatalf("%d %s", added.status, added.body)
	}
	// what is under the domain, and the domain itself, as an event about its trust anchors
	// names it
	if f.publishAbout(workload) != 1 || f.publishAbout(domain) != 1 {
		t.Fatal("the origin does not stand for what is under it")
	}
	if f.publishAbout(elsewhere) != 0 || f.publishAbout(lookalike) != 0 {
		t.Fatal("the origin stands for another one")
	}
	// a subject of another format that happens to hold such a URI is not one
	if f.publishAbout(ssf.Opaque("wimse://trust.example.com/workload/payment-service")) != 0 {
		t.Fatal("an opaque subject is taken for a URI")
	}
}

// And the other way: a receiver that gets all subjects and removed a trust domain gets
// nothing of its workloads.
func TestStreamThatRemovedAnOriginGetsNoEventsOfWhatIsUnderItWhereThatIsAskedFor(t *testing.T) {
	f := newFixture(t, matching(transmitter.URIOriginMatcher(), transmitter.DefaultSubjectsAll))
	stream := f.createStream(nil)
	workload := uriSubject("spiffe://trust.example.com/ns/production/sa/payment-service")
	if f.publishAbout(workload) != 1 {
		t.Fatal("not published")
	}
	if removed := f.call("POST", "/subjects/remove", bearer, ssf.Claims{"stream_id": stream, "subject": uriSubject("spiffe://trust.example.com/")}); removed.status != 204 {
		t.Fatalf("%d %s", removed.status, removed.body)
	}
	if f.publishAbout(workload) != 0 || f.publishAbout(ssf.IssSub(issuer, "alice")) != 1 {
		t.Fatal("the origin that was removed does not stand for what is under it, or for more")
	}
}

// What stands for a subject is the application's to say: here every path above a uri subject
// does, next to its origin.
func TestApplicationSaysWhichSubjectsStandForAnother(t *testing.T) {
	parents := func(subject *ssf.Subject) []ssf.Claims {
		var standingFor []ssf.Claims
		uri, _ := subject.Raw()["uri"].(string)
		for slash := strings.LastIndex(uri, "/"); slash > strings.Index(uri, "://")+2; slash = strings.LastIndex(uri[:slash], "/") {
			standingFor = append(standingFor, uriSubject(uri[:slash]))
		}
		return standingFor
	}
	f := newFixture(t, matching(transmitter.AnySubjectMatcher(transmitter.URIOriginMatcher(), parents), transmitter.DefaultSubjectsNone))
	stream := f.createStream(nil)
	if added := f.call("POST", "/subjects/add", bearer, ssf.Claims{"stream_id": stream,
		"subject": uriSubject("spiffe://trust.example.com/ns/production")}); added.status != 200 {
		t.Fatalf("%d %s", added.status, added.body)
	}
	if f.publishAbout(uriSubject("spiffe://trust.example.com/ns/production/sa/payment")) != 1 ||
		f.publishAbout(uriSubject("spiffe://trust.example.com/ns/staging/sa/payment")) != 0 {
		t.Fatal("the paths above a subject do not stand for it, or more does")
	}
	if transmitter.AnySubjectMatcher() != nil || transmitter.AnySubjectMatcher(nil, nil) != nil {
		t.Fatal("no matcher is a matcher")
	}
}

// The configuration asks for the origin of a uri subject to stand for what is under it.
func TestOriginStandsForWhatIsUnderItWhereTheConfigurationSaysSo(t *testing.T) {
	built, err := transmitter.NewFromConfig(ctx, configured(t,
		`{"match-subjects-by-origin": true, "default-subjects": "none", "receivers": {"ops": {"access-token": "t"}}}`), withSigner(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { built.Transmitter.Stop(ctx) })
	stream, err := built.Transmitter.Streams().CreateStream(ctx, "ops", polling())
	if err != nil {
		t.Fatal(err)
	}
	if err := built.Transmitter.Streams().AddSubject(ctx, "ops", stream.StreamID(), uriSubject("wimse://trust.example.com")); err != nil {
		t.Fatal(err)
	}
	jtis, err := built.Transmitter.Publish(ctx, ssf.NewGenericEvent("CaepSessionRevoked", nil), uriSubject("wimse://trust.example.com/workload/a"))
	if err != nil || len(jtis) != 1 {
		t.Fatalf("%v %v", jtis, err)
	}
}

// Keycloak names all sessions of a user with a session member that is no session
// (ssf.AllSessions): the subject is resolved to its user, and matched by that.
func TestEventAboutAllSessionsOfAUserIsPublishedAsOneAboutTheUser(t *testing.T) {
	f := newFixture(t)
	id := f.createStream(nil)
	subject := ssf.Complex(ssf.IssSub(issuer, "alice"), ssf.Opaque(ssf.AllSessions))
	jtis, err := f.transmitter.Publish(ctx, sessionRevoked(t), subject)
	must(t, err)
	sets, _ := f.poll(id, nil)
	if len(jtis) != 1 || sets[jtis[0]] == "" {
		t.Fatal("expected a SET for all of the user's sessions")
	}
}
