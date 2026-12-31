package transmitter

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"sort"
	"sync"
	"time"

	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/ssf/scim"
)

// The paths of the endpoints of a transmitter below its issuer: what Endpoints serves and
// what the metadata publishes.
const (
	// WellKnownPath is where the metadata is published; the path of the issuer follows (SSF
	// 1.0, section 7.2).
	WellKnownPath = "/.well-known/ssf-configuration"
	// SSEWellKnownPath is where the metadata of the legacy profile is published, by a
	// transmitter that speaks it; the path of the issuer follows, as for the one of SSF 1.0.
	SSEWellKnownPath = "/.well-known/sse-configuration"
	// JWKSPath is where the JWK Set is published, below the issuer.
	JWKSPath = "/jwks"
	// ConfigurationPath is the configuration endpoint (SSF 1.0, section 8.1.1), below the
	// issuer.
	ConfigurationPath = "/streams"
	// StatusPath is the status endpoint (SSF 1.0, section 8.1.2), below the issuer.
	StatusPath = "/status"
	// AddSubjectPath is the endpoint to add a subject (SSF 1.0, section 8.1.3.2), below the
	// issuer. The specification does not say where it is: a receiver has it from the metadata
	// (add_subject_endpoint, section 7.1). Its examples have a colon in the path
	// (/subjects:add), which this one has not: some HTTP clients and proxies send a colon
	// percent-encoded, and a path without one is the same for all of them.
	AddSubjectPath = "/subjects/add"
	// RemoveSubjectPath is the endpoint to remove a subject (SSF 1.0, section 8.1.3.3), below
	// the issuer, see AddSubjectPath.
	RemoveSubjectPath = "/subjects/remove"
	// VerificationPath is the verification endpoint (SSF 1.0, section 8.1.4.2), below the
	// issuer.
	VerificationPath = "/verify"
	// PollPath are the poll endpoints (RFC 8936), below the issuer; the identifier of the
	// stream follows as a path segment.
	PollPath = "/poll"
)

// Options are what a Transmitter works with: stores, outbox, pusher, clock. What is not set
// keeps streams, subjects and SETs in memory and pushes with an http.Client of its own.
// Several transmitters, one per tenant, may be given the same stores, outbox and pusher.
type Options struct {
	// StreamStore is where the streams are kept.
	StreamStore StreamStore
	// SubjectStore is where the subject registrations of the streams are kept.
	SubjectStore StreamSubjectStore
	// OutboxStore is where the SETs wait for delivery.
	OutboxStore OutboxStore
	// ReceiverRegistrations is where the registrations of receivers are kept: what a receiver
	// may have of what the transmitter offers. Give the same store to the authenticator that
	// knows receivers by it (AccessTokenAuthenticator.Registrations).
	ReceiverRegistrations ReceiverRegistrationStore
	// Pusher sends a SET to a push endpoint (RFC 8935).
	Pusher SETPusher
	// Delivery takes the place of the outbox as a whole: it sees that the signed SETs reach
	// their receivers. With one that is no *OutboxSETDelivery the poll endpoints answer from
	// the OutboxStore all the same, which is then the application's to fill.
	Delivery SETDelivery
	// PushSettings and PollSettings say how the outbox is drained, see
	// OutboxSETDeliveryOptions. The issuer of the transmitter is set in both.
	PushSettings, PollSettings *OutboxSettings
	// PushEndpointPolicy says where the transmitter pushes, asked when a stream is created or
	// its delivery changed and again before every push; StandardPushEndpointPolicy by default.
	PushEndpointPolicy PushEndpointPolicy
	// SecretStore keeps the Authorization header a receiver wants on its pushes, PlainSecrets
	// by default.
	SecretStore SecretStore
	// EventFilter says whether an event about a subject is one for a stream at all.
	EventFilter StreamEventFilter
	// SubjectMapper says how a receiver knows a subject: every receiver knows it as the
	// application does if nil.
	SubjectMapper SubjectMapper
	// EventMapper says what the payload of an event is for a receiver: what the application
	// published if nil.
	EventMapper EventMapper
	// SubjectMatcher says which subjects a receiver may have added or removed that stand for
	// the subject of an event, besides that subject itself; none if nil. See URIOriginMatcher
	// and AnySubjectMatcher.
	SubjectMatcher SubjectMatcher
	// Lock keeps the drainers of several nodes apart and the streams from being changed by two
	// at once; LocalLock by default, which is for one process.
	Lock Lock
	// OutboxListener is told what became of the SETs: an alarm for dead letters.
	OutboxListener OutboxListener
	// VerificationListener is told of a verification a receiver asked for, once its event is
	// queued, with the stream it is for: a transmitter under test sends the events a
	// conformance suite waits for then, for instance.
	VerificationListener func(ctx context.Context, stream *EventStream)
	// Execute runs the push a SET is queued for, and every other tick the outbox is woken for;
	// in a goroutine of its own if nil. For an application that has a pool for such work, and
	// for a test that pushes when it says so.
	Execute func(tick func())
	// Metrics is told what the transmitter does, to count and time it; NoopMetrics by default.
	Metrics Metrics
	// NewID makes the jti of a SET, a random UUID by default, and NewTransactionID the txn of
	// the SETs of one event, NewID by default and "" for none; see DispatcherOptions.
	NewID, NewTransactionID func() string
	// Polls answers the poll requests of receivers in place of the PollService of the
	// transmitter: to hold a request until there is something to deliver (long polling, RFC
	// 8936, section 2.2), or to count what receivers fetch. It may hand on to PollService.
	Polls PollResponder
	// Observations lets a tracer follow an event from its publication to its pushes;
	// NoopObservations by default.
	Observations Observations
	// Authorizer says whether whoever calls may operate the transmitter: look at its streams
	// and its outbox and change them, with the methods of Streams that name no receiver and
	// with Outbox. Everything is allowed if nil.
	Authorizer Authorizer
	// Clock tells the time.
	Clock Clock
	// Log is where the transmitter logs; discarded if nil.
	Log *slog.Logger
}

// Transmitter is a minimal SSF transmitter (SSF 1.0): an application publishes security
// events, receivers manage their stream (section 8.1) and get the events as signed SETs,
// polled (RFC 8936) or pushed (RFC 8935). SsfTransmitter in Java.
//
// Streams is the stream management API without HTTP; Endpoints maps requests onto it and says
// where the endpoints are. A receiver has one stream, a second one is refused. Streams and the
// SETs that wait for delivery are kept in memory unless the Options name other stores and
// another outbox.
//
// A transmitter is one issuer. An application with tenants has one per tenant, see
// Transmitters; they may share their store, outbox and pusher, as everything a transmitter
// keeps there is kept for its issuer.
//
// A SET is pushed when it is queued. Start adds what happens by the clock: failed pushes are
// tried again, the outbox is kept tidy and streams whose receiver went quiet expire; Stop ends
// it. What waits for delivery stays in the outbox.
type Transmitter struct {
	settings   Settings
	signer     SETSigner
	options    Options
	log        *slog.Logger
	streams    *StreamService
	dispatcher *Dispatcher
	delivery   SETDelivery
	outbox     *OutboxSETDelivery
	polls      *PollService
	healthOnce sync.Once
	health     *OutboxHealth

	mu      sync.Mutex
	cancel  context.CancelFunc
	stopped bool
	running sync.WaitGroup

	// the look for streams whose receiver went quiet, started once
	checkMu      sync.Mutex
	checkCtx     context.Context //nolint:containedctx // the context of Start, for what is started later
	checking     bool
	checkStopped bool
	seenTimeout  time.Duration
}

// New builds a transmitter from its settings, its signer and what it works with. settings are
// what makes this transmitter differ from another: its issuer, the events it supports, ...;
// signer signs the SETs. It fails for settings that are not valid.
func New(settings Settings, signer SETSigner, options Options) (*Transmitter, error) {
	if err := settings.Validate(); err != nil {
		return nil, fmt.Errorf("the settings of the transmitter are not valid: %w", err)
	}
	if signer == nil {
		return nil, errors.New("signer must not be nil")
	}
	settings = settings.normalized()
	if options.Clock == nil {
		options.Clock = time.Now
	}
	if options.StreamStore == nil {
		options.StreamStore = NewInMemoryStreamStore()
	}
	if options.SubjectStore == nil {
		options.SubjectStore = NewInMemoryStreamSubjectStore()
	}
	if options.OutboxStore == nil {
		options.OutboxStore = NewInMemoryOutboxStore(options.Clock)
	}
	if options.ReceiverRegistrations == nil {
		options.ReceiverRegistrations = NewInMemoryReceiverRegistrationStore()
	}
	if options.PushEndpointPolicy == nil {
		options.PushEndpointPolicy = StandardPushEndpointPolicy()
	}
	if options.SecretStore == nil {
		options.SecretStore = PlainSecrets{}
	}
	if options.Lock == nil {
		options.Lock = LocalLock()
	}
	options.Metrics = orNoMetrics(options.Metrics)
	registrations := options.ReceiverRegistrations
	// the event types a stream gets whatever its status: the stream updated event, and a
	// verification event where the registration of its receiver says so
	whatever := func(ctx context.Context, stream *EventStream) ([]string, error) {
		registration, err := registrations.FindByName(ctx, settings.Issuer, stream.Receiver)
		if err != nil {
			return nil, err
		}
		return StatusIndependentEventTypesOf(registration != nil && registration.VerificationRegardlessOfStatus), nil
	}
	// the profile of the receiver a SET is for: looked up only by a transmitter that speaks
	// more than SSF 1.0
	var profileOf func(ctx context.Context, stream *EventStream) (ssf.Profile, error)
	if settings.Speaks(ssf.ProfileSSECAEP) {
		profileOf = func(ctx context.Context, stream *EventStream) (ssf.Profile, error) {
			registration, err := registrations.FindByName(ctx, settings.Issuer, stream.Receiver)
			if err != nil || registration == nil {
				return ssf.ProfileSSF1_0, err
			}
			return registration.Profile, nil
		}
	}
	t := &Transmitter{settings: settings, signer: signer, options: options, log: orDiscard(options.Log), delivery: options.Delivery}
	if t.delivery == nil {
		pushSettings, pollSettings := DefaultOutboxSettings(OutboxPush), DefaultOutboxSettings(OutboxPoll)
		pollSettings.PendingMaxAge, pollSettings.DeadLetterRetention, pollSettings.Interval = 7*24*time.Hour, 14*24*time.Hour, time.Minute
		if options.PushSettings != nil {
			pushSettings = *options.PushSettings
		}
		if options.PollSettings != nil {
			pollSettings = *options.PollSettings
		}
		// several transmitters may share an outbox: each drains what is its own
		pushSettings.Issuer, pollSettings.Issuer = settings.Issuer, settings.Issuer
		policy := options.PushEndpointPolicy
		outbox, err := NewOutboxSETDelivery(options.StreamStore, OutboxSETDeliveryOptions{Store: options.OutboxStore, Pusher: options.Pusher,
			PushSettings: &pushSettings, PollSettings: &pollSettings, SecretStore: options.SecretStore, Lock: options.Lock,
			Listener: options.OutboxListener, Execute: options.Execute, Clock: options.Clock, Log: options.Log, StatusIndependent: whatever,
			Metrics: options.Metrics, Observations: options.Observations, ReceiverRegistrations: registrations,
			// a SET the drainer found before its stream was looked at again
			DeliveryChanged: func(stream *EventStream) { t.dispatcher.reconcileLater(stream, true) },
			// what the policy says of the endpoint of a stream right before a push, with the
			// registration of the receiver as it is then
			PushEndpointRefusal: func(ctx context.Context, stream *EventStream) (string, error) {
				endpoint := stream.Configuration.DeliveryEndpointURL()
				if endpoint == nil {
					return "", nil
				}
				registration, err := registrations.FindByName(ctx, settings.Issuer, stream.Receiver)
				if err != nil {
					// nothing is pushed for a receiver nothing can be said of, and nothing is
					// given up for a store that is away
					return "", said(err, "the registration of the receiver could not be read")
				}
				return policy(ctx, endpoint, PushEndpointContext{Settings: settings, Receiver: stream.Receiver, Registration: registration}), nil
			}})
		if err != nil {
			return nil, err
		}
		t.outbox, t.delivery = outbox, outbox
	} else if outbox, ok := t.delivery.(*OutboxSETDelivery); ok {
		t.outbox = outbox
	}
	var err error
	if t.dispatcher, err = NewDispatcher(settings.Issuer, signer, DispatcherOptions{StreamStore: options.StreamStore, SubjectStore: options.SubjectStore,
		Delivery: t.delivery, RegisteredSubjectsOnly: settings.DeliversRegisteredSubjectsOnly(), EventFilter: options.EventFilter,
		MaxSETSize: settings.MaxSETSize, Lock: options.Lock, StatusIndependent: whatever, Metrics: options.Metrics, Clock: options.Clock,
		Profile: profileOf, SubjectMapper: options.SubjectMapper, EventMapper: options.EventMapper, SubjectMatcher: options.SubjectMatcher,
		ReceiverRegistrations: registrations, Observations: options.Observations, NewID: options.NewID, NewTransactionID: options.NewTransactionID,
		Log: options.Log}); err != nil {
		return nil, err
	}
	t.streams = NewStreamService(settings, t.dispatcher, StreamServiceOptions{StreamStore: options.StreamStore, SubjectStore: options.SubjectStore,
		PollEndpoint: t.pollEndpoint, PushEndpointPolicy: options.PushEndpointPolicy, SecretStore: options.SecretStore, Lock: options.Lock,
		ReceiverRegistrations: registrations, InactivityTimeoutSeen: t.startInactivityCheck,
		VerificationListener: options.VerificationListener, Metrics: options.Metrics, SubjectMapper: options.SubjectMapper, Authorizer: options.Authorizer,
		Clock: options.Clock,
		Log:   options.Log})
	t.polls = NewPollService(settings, t.streams, options.OutboxStore, options.OutboxListener, options.Log)
	t.polls.StatusIndependent, t.polls.Metrics = whatever, options.Metrics
	options.Metrics.TransmitterStarted(settings.Issuer, options.OutboxStore)
	return t, nil
}

func (t *Transmitter) pollEndpoint(streamID string) *url.URL {
	endpoint, _ := url.Parse(t.settings.Issuer + PollPath + "/" + url.PathEscape(streamID))
	return endpoint
}

// Settings are the settings of this transmitter.
func (t *Transmitter) Settings() Settings { return t.settings.normalized() }

// Issuer is the issuer of this transmitter.
func (t *Transmitter) Issuer() string { return t.settings.Issuer }

// Metadata is the transmitter configuration metadata (SSF 1.0, section 7.1), published at
// /.well-known/ssf-configuration followed by the path of the issuer.
func (t *Transmitter) Metadata() *ssf.TransmitterMetadata {
	at := func(path string) *url.URL {
		endpoint, _ := url.Parse(t.settings.Issuer + path)
		return endpoint
	}
	metadata := ssf.NewTransmitterMetadataBuilder(t.settings.Issuer).SpecVersion(ssf.Version1_0).JWKSURI(at(JWKSPath)).
		DeliveryMethodsSupported(t.settings.DeliveryMethods...).ConfigurationEndpoint(at(ConfigurationPath)).StatusEndpoint(at(StatusPath)).
		VerificationEndpoint(at(VerificationPath)).AuthorizationSchemes(t.settings.AuthorizationSchemes...).DefaultSubjects(t.settings.DefaultSubjects)
	// both are optional (SSF 1.0, section 7.1): a transmitter whose receivers do not manage
	// subjects names neither
	if t.settings.SubjectManagementEnabled {
		metadata.AddSubjectEndpoint(at(AddSubjectPath)).RemoveSubjectEndpoint(at(RemoveSubjectPath))
	}
	return metadata.MustBuild()
}

// JWKSet is the JWK Set receivers verify the SETs with, as JSON.
func (t *Transmitter) JWKSet(ctx context.Context) ([]byte, error) { return t.signer.JWKSet(ctx) }

// ReceiverRegistration is what the transmitter knows of a receiver, nil for one that is not
// registered.
func (t *Transmitter) ReceiverRegistration(ctx context.Context, receiver string) (*ReceiverRegistration, error) {
	return t.options.ReceiverRegistrations.FindByName(ctx, t.settings.Issuer, receiver)
}

// SSEMetadata is the transmitter metadata of the legacy profile, published at
// /.well-known/sse-configuration followed by the path of the issuer: the metadata of SSF 1.0
// without what the drafts did not have, so that a receiver of either profile calls the same
// transmitter. It leaves out spec_version, status_endpoint, authorization_schemes and
// default_subjects, and names the delivery methods as the drafts did. nil for a transmitter
// that does not speak ssf.ProfileSSECAEP.
func (t *Transmitter) SSEMetadata() ssf.Claims {
	if !t.settings.Speaks(ssf.ProfileSSECAEP) {
		return nil
	}
	legacy := ssf.Claims{}
	for name, value := range t.Metadata().Claims() {
		switch name {
		case "spec_version", "status_endpoint", "authorization_schemes", "default_subjects":
		default:
			legacy[name] = value
		}
	}
	methods := make([]any, 0, len(t.settings.DeliveryMethods))
	for _, method := range t.settings.DeliveryMethods {
		methods = append(methods, method.LegacyURI())
	}
	legacy["delivery_methods_supported"] = methods
	return legacy
}

// Streams is the stream management of this transmitter without HTTP: what a receiver reads
// and changes of its streams, and what the application itself does with the streams of all
// receivers.
func (t *Transmitter) Streams() *StreamService { return t.streams }

// PollService answers the poll requests of the receivers of this transmitter (RFC 8936).
func (t *Transmitter) PollService() *PollService { return t.polls }

// Polls is what answers the poll requests of receivers: Options.Polls, or the PollService.
func (t *Transmitter) Polls() PollResponder {
	if t.options.Polls != nil {
		return t.options.Polls
	}
	return t.polls
}

// OutboxDelivery is the delivery through the outbox, with the drainers that push and keep it
// tidy: to run a tick by hand, in a test or from a job of the application. nil for a
// transmitter that delivers in another way.
func (t *Transmitter) OutboxDelivery() *OutboxSETDelivery { return t.outbox }

// Outbox is what waits in the outbox of this transmitter and what became of it, for whoever
// operates it: counts, the SETs that were given up, and trying them again.
func (t *Transmitter) Outbox() *OutboxAdministration {
	return &OutboxAdministration{store: t.options.OutboxStore, issuer: t.settings.Issuer, requeued: t.wake, authorizer: t.options.Authorizer}
}

func (t *Transmitter) wake() {
	if t.outbox != nil {
		t.outbox.Wake()
	}
}

// Publish publishes an event of any family: a CAEP or a RISC event, a ssf.GenericEvent for a
// type of the application, or an event type of its own that implements ssf.Event. subject is
// whom or what the event is about, built with ssf.IssSub, ssf.Email, ssf.Complex, ... The
// Dispatcher gets the event to every stream it is for, as a SET of its own with the audience
// of the stream and a common txn. A paused stream keeps it for later, a disabled one does not
// get it. It returns the jtis of the SETs that were queued, one for each stream that gets the
// event, none if no stream wants it.
func (t *Transmitter) Publish(ctx context.Context, event ssf.Event, subject ssf.Claims) ([]string, error) {
	return t.PublishWith(ctx, event, subject, Publication{})
}

// PublishWith publishes an event with what its Publication says besides the event and its
// subject: under an idempotency key, with a txn of the application, or both.
//
// An idempotency key is for an event that may be published more than once: by a handler that
// is called again for what it handled, a job that is run again, an application that passes on
// the events it receives. The key names what happened, and an event that is published again
// under its key is the same SET for every stream, with the same jti: the outbox takes it once
// for as long as it keeps the entry (an hour after delivery by default), and after that the
// receiver knows the jti. The same key with another event type is another event; two events
// of one type under one key are one, so what publishes several of them for one cause adds to
// the key what tells them apart.
func (t *Transmitter) PublishWith(ctx context.Context, event ssf.Event, subject ssf.Claims, publication Publication) ([]string, error) {
	if event == nil {
		return nil, errors.New("event must not be nil")
	}
	return t.dispatcher.Publish(ctx, event.EventType(), ssf.SubjectFrom(subject), event.Payload(), publication)
}

// PublishSCIM publishes a SCIM event (RFC 9967); its subject is the SCIM subject of the event.
// An event has none when the SET it was read from named its subject in another format than
// scim, an opaque identifier or an email address for example; such an event is published with
// Publish, which is told the subject.
func (t *Transmitter) PublishSCIM(ctx context.Context, event *scim.Event, publication Publication) ([]string, error) {
	if event == nil {
		return nil, errors.New("event must not be nil")
	}
	if event.Subject() == nil || len(event.Subject().Claims()) == 0 {
		return nil, errors.New("the SCIM event has no SCIM subject: publish it with Publish")
	}
	return t.PublishWith(ctx, event, event.Subject().Claims(), publication)
}

// Start starts what the transmitter does by the clock, in the background, until Stop or until
// ctx is done: failed pushes are tried again, the outbox is kept tidy, and streams whose
// receiver went quiet expire. It also has the delivery told of every stream as it is, for what
// a node that stopped in the middle of a publication left. It returns at once, and does
// nothing when called again.
func (t *Transmitter) Start(ctx context.Context) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.cancel != nil || t.stopped {
		return
	}
	// a context that ends is a Stop
	context.AfterFunc(ctx, func() { t.Stop(context.Background()) })
	ctx, t.cancel = context.WithCancel(ctx)
	if t.outbox != nil && t.options.Delivery == nil {
		t.outbox.Start()
	}
	if err := t.dispatcher.ReconcileStreams(ctx); err != nil {
		// tried until the streams are read: what a node left held for a stream that is enabled
		// would wait for good otherwise
		t.log.Warn("Could not read the streams to see what waits for them, which is tried again", "transmitter", t.settings.Issuer, "error", reasonOf(err))
		t.running.Add(1)
		go func() {
			defer t.running.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case <-time.After(reconcilePause):
				}
				if t.dispatcher.ReconcileStreams(ctx) == nil {
					return
				}
			}
		}()
	}
	// for all receivers, or for one that is registered with a timeout of its own; a receiver
	// that is registered later starts the look when its stream is used
	timeout := t.settings.InactivityTimeout
	registrations, err := t.options.ReceiverRegistrations.FindAll(ctx, t.settings.Issuer)
	if err != nil {
		t.log.Warn("Could not read the registrations of the receivers", "transmitter", t.settings.Issuer, "error", reasonOf(err))
	}
	for _, registration := range registrations {
		if own := registration.InactivityTimeout; own != nil && *own > 0 && (timeout <= 0 || *own < timeout) {
			timeout = *own
		}
	}
	t.checkMu.Lock()
	t.checkCtx = ctx
	if seen := t.seenTimeout; seen > 0 && (timeout <= 0 || seen < timeout) {
		timeout = seen
	}
	t.checkMu.Unlock()
	t.startInactivityCheck(timeout)
}

// startInactivityCheck looks for streams whose receiver went quiet, every tenth of the
// inactivity timeout, once a minute at least and once a second at most; nothing for a
// transmitter without a timeout. It is started once, and with Start at the earliest.
func (t *Transmitter) startInactivityCheck(timeout time.Duration) {
	if timeout <= 0 {
		return
	}
	t.checkMu.Lock()
	defer t.checkMu.Unlock()
	if t.checking || t.checkStopped {
		return
	}
	ctx := t.checkCtx
	if ctx == nil {
		// not started yet: for Start
		if t.seenTimeout <= 0 || timeout < t.seenTimeout {
			t.seenTimeout = timeout
		}
		return
	}
	t.checking = true
	interval := min(max(timeout/10, time.Second), time.Minute)
	t.running.Add(1)
	go func() {
		defer t.running.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				// what the transmitter does by itself is not asked of an authorizer
				if _, err := t.streams.ExpireInactiveStreams(AsSystem(ctx)); err != nil && ctx.Err() == nil {
					t.log.Warn("Could not look for inactive streams", "transmitter", t.settings.Issuer, "error", reasonOf(err))
				}
			}
		}
	}()
}

// Stop stops pushing and what else the transmitter does in the background, and waits for it
// as long as ctx allows. What waits for delivery stays in the outbox. A transmitter that was
// stopped is not started again: it still answers its receivers and takes events, which wait in
// the outbox for another one that is built from the same stores.
func (t *Transmitter) Stop(ctx context.Context) {
	t.mu.Lock()
	cancel, stopped := t.cancel, t.stopped
	t.cancel, t.stopped = nil, true
	t.mu.Unlock()
	if !stopped {
		t.options.Metrics.TransmitterStopped(t.settings.Issuer)
	}
	t.checkMu.Lock()
	t.checkCtx, t.checkStopped = nil, true
	t.checkMu.Unlock()
	if cancel != nil {
		cancel()
	}
	t.dispatcher.Close()
	if t.outbox != nil && t.options.Delivery == nil {
		t.outbox.Stop(ctx)
	}
	done := make(chan struct{})
	go func() { t.running.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// OutboxAdministration is the outbox of a transmitter for whoever operates it: counts, dead
// letters, retry, delete (SsfOutboxAdministration in Java). It reaches the entries of its
// transmitter only, also in an outbox several transmitters share, and asks the Authorizer of
// the transmitter first, where it has one.
type OutboxAdministration struct {
	store      OutboxStore
	issuer     string
	requeued   func()
	authorizer Authorizer
}

func (a *OutboxAdministration) check(ctx context.Context, operation Operation) error {
	return a.authorizer.check(ctx, operation, OperationContext{Issuer: a.issuer})
}

// Counts is how many entries of a kind, OutboxPush or OutboxPoll, there are in each status.
func (a *OutboxAdministration) Counts(ctx context.Context, kind string) (map[OutboxStatus]int64, error) {
	if err := a.check(ctx, OperationOutboxRead); err != nil {
		return nil, err
	}
	return a.store.CountByStatus(ctx, kind, a.issuer)
}

// DeadLetters are the entries of a kind that were given up, oldest first, with why.
func (a *OutboxAdministration) DeadLetters(ctx context.Context, kind string, limit int) ([]OutboxEntry, error) {
	return a.Entries(ctx, kind, OutboxDeadLetter, limit)
}

// Entries are the entries of a kind in a status, oldest first.
func (a *OutboxAdministration) Entries(ctx context.Context, kind string, status OutboxStatus, limit int) ([]OutboxEntry, error) {
	if err := a.check(ctx, OperationOutboxRead); err != nil {
		return nil, err
	}
	return a.store.FindByStatus(ctx, kind, a.issuer, status, limit)
}

// Entry is the entry with the identifier, nil if this transmitter has none.
func (a *OutboxAdministration) Entry(ctx context.Context, id string) (*OutboxEntry, error) {
	entry, err := a.entry(ctx, id)
	if err != nil {
		return nil, err
	}
	// before the answer: whoever may not look does not learn whether it is there. Asked with
	// the receiver and the stream the entry belongs to, where there is one
	of := OperationContext{Issuer: a.issuer}
	if entry != nil {
		of.Receiver, of.StreamID = entry.Container, entry.Owner
	}
	if err := a.authorizer.check(ctx, OperationOutboxRead, of); err != nil {
		return nil, err
	}
	return entry, nil
}

func (a *OutboxAdministration) entry(ctx context.Context, id string) (*OutboxEntry, error) {
	entry, err := a.store.FindByID(ctx, id)
	if err != nil || entry == nil || entry.Issuer != a.issuer {
		return nil, err
	}
	return entry, nil
}

func (a *OutboxAdministration) own(ctx context.Context, ids []string) ([]string, error) {
	var own []string
	for _, id := range ids {
		entry, err := a.entry(ctx, id)
		if err != nil {
			return nil, err
		}
		if entry != nil {
			own = append(own, id)
		}
	}
	return own, nil
}

// Retry queues entries anew that were given up or delivered, and has them pushed at once. It
// returns how many were queued.
func (a *OutboxAdministration) Retry(ctx context.Context, kind string, ids []string) (int, error) {
	if err := a.check(ctx, OperationOutboxRetry); err != nil {
		return 0, err
	}
	own, err := a.own(ctx, ids)
	if err != nil {
		return 0, err
	}
	queued, err := a.store.Requeue(ctx, kind, own)
	if queued > 0 && a.requeued != nil {
		a.requeued()
	}
	return queued, err
}

// Delete removes entries of the outbox for good and returns how many.
func (a *OutboxAdministration) Delete(ctx context.Context, kind string, ids []string) (int, error) {
	if err := a.check(ctx, OperationOutboxDelete); err != nil {
		return 0, err
	}
	own, err := a.own(ctx, ids)
	if err != nil {
		return 0, err
	}
	return a.store.Delete(ctx, kind, own)
}

// Resolver finds the transmitter with an issuer: Transmitters for transmitters that are known,
// or the application's own for tenants it looks up when they are asked for, from a database
// for example (SsfTransmitterResolver in Java). nil for an issuer that is none.
type Resolver interface {
	Resolve(ctx context.Context, issuer string) (*Transmitter, error)
}

// Transmitters are the transmitters of an application, held in memory: the one object to find
// a transmitter by its issuer and to take transmitters in and out of service (SsfTransmitters
// in Java). Most applications have one transmitter. An application with tenants has one for
// each: every tenant is an issuer of its own, with its settings, its signing key and its
// streams, reached under a host or a path of its own (SSF 1.0, section 7.2), while the stores,
// the outbox and what pushes may be shared.
//
// Transmitters are registered and unregistered while the application runs. One that leaves
// deletes its streams first, Streams().DeleteStreams, so that nothing of it stays in the
// shared stores.
type Transmitters struct {
	mu           sync.RWMutex
	transmitters map[string]*Transmitter
}

// NewTransmitters holds the given transmitters; it fails if two have one issuer.
func NewTransmitters(transmitters ...*Transmitter) (*Transmitters, error) {
	registry := &Transmitters{transmitters: map[string]*Transmitter{}}
	for _, transmitter := range transmitters {
		if err := registry.Register(transmitter); err != nil {
			return nil, err
		}
	}
	return registry, nil
}

// Register takes a transmitter into service; it fails if there is one with its issuer already.
func (t *Transmitters) Register(transmitter *Transmitter) error {
	if transmitter == nil {
		return errors.New("transmitter must not be nil")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, exists := t.transmitters[transmitter.Issuer()]; exists {
		return fmt.Errorf("there is a transmitter with the issuer %s already", transmitter.Issuer())
	}
	t.transmitters[transmitter.Issuer()] = transmitter
	return nil
}

// Unregister takes the transmitter with the issuer out of service and returns it, nil if there
// was none. It is not stopped.
func (t *Transmitters) Unregister(issuer string) *Transmitter {
	t.mu.Lock()
	defer t.mu.Unlock()
	transmitter := t.transmitters[issuer]
	delete(t.transmitters, issuer)
	return transmitter
}

// Resolve implements Resolver.
func (t *Transmitters) Resolve(_ context.Context, issuer string) (*Transmitter, error) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.transmitters[issuer], nil
}

// All are the transmitters, by their issuers.
func (t *Transmitters) All() []*Transmitter {
	t.mu.RLock()
	defer t.mu.RUnlock()
	all := make([]*Transmitter, 0, len(t.transmitters))
	for _, transmitter := range t.transmitters {
		all = append(all, transmitter)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Issuer() < all[j].Issuer() })
	return all
}
