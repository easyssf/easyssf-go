package transmitter

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/easyssf/easyssf-go/ssf"
)

// VerificationRequestedAt is the attribute of a stream that notes when its receiver asked for
// a verification last, in seconds since the epoch.
const VerificationRequestedAt = "easyssf.verification-requested-at"

const (
	// how long a change waits for another one that is under way, here or on another node
	streamLockWait = 10 * time.Second
	// after how long a node that died while it changed streams lets the others go on
	streamLockLease = 30 * time.Second
)

// StreamDispatch is what the stream service asks of whatever gets events to the streams: to
// send an event about a stream itself, and to hear what became of a stream (SsfStreamDispatch
// in Java). The dispatcher of a transmitter is this; the stream service knows it by this
// interface only, so that delivering depends on streams and not the other way round.
type StreamDispatch interface {
	// Dispatch sends an event to one stream, whatever its receiver registered: an event about
	// the stream itself, such as a verification event (SSF 1.0, section 8.1.4.1). A disabled
	// stream gets the event that says so; nothing else. delay is how long to wait before the
	// event is pushed, 0 for not at all: the verification event of a stream that was just
	// created. It returns the jti of the SET, "" if the stream is disabled and does not get
	// the event.
	Dispatch(ctx context.Context, stream *EventStream, eventType string, subjectID, payload ssf.Claims, delay time.Duration) (jti string, err error)
	// StreamChanged says that the status or the delivery of a stream changed; stream is the
	// stream as it is now.
	StreamChanged(ctx context.Context, stream *EventStream) error
	// StreamDeleted says that a stream was deleted; stream is the stream as it was.
	StreamDeleted(ctx context.Context, stream *EventStream) error
}

// StreamServiceOptions are what a StreamService works with; what is not set keeps streams and
// subjects in memory.
type StreamServiceOptions struct {
	// StreamStore is where the streams are kept.
	StreamStore StreamStore
	// SubjectStore is where the subject registrations of the streams are kept.
	SubjectStore StreamSubjectStore
	// PollEndpoint gives the poll endpoint of a stream, by its identifier; below the issuer at
	// /poll/{stream_id} by default.
	PollEndpoint func(streamID string) *url.URL
	// PushEndpointPolicy says where the transmitter pushes, StandardPushEndpointPolicy by
	// default.
	PushEndpointPolicy PushEndpointPolicy
	// ReceiverRegistrations is what the transmitter knows of its receivers, nothing by
	// default.
	ReceiverRegistrations ReceiverRegistrationStore
	// InactivityTimeoutSeen is told of the inactivity timeout of a receiver that has one of
	// its own, when a stream of it is used: for what looks for inactive streams by the clock,
	// which a transmitter without a timeout for all receivers does not do until then.
	InactivityTimeoutSeen func(timeout time.Duration)
	// SecretStore keeps the Authorization header of a push, PlainSecrets by default.
	SecretStore SecretStore
	// Lock is the lock the streams are changed under, LocalLock by default.
	Lock Lock
	// VerificationListener is told of a verification a receiver asked for, once its event is
	// queued: with the stream it is for. Not of one the transmitter sends by itself.
	VerificationListener func(ctx context.Context, stream *EventStream)
	// Metrics is told of a verification request that is refused; NoopMetrics if nil.
	Metrics Metrics
	// Authorizer is asked before the operations that name no receiver, the ones of whoever
	// operates the transmitter; everything is allowed if nil.
	Authorizer Authorizer
	// SubjectMapper takes a subject a receiver names when it adds or removes one back to the
	// one the application publishes, if it is a SubjectFromReceiverMapper; the subject is
	// taken as it is otherwise.
	SubjectMapper SubjectMapper
	// Clock tells the time.
	Clock Clock
	// Log is where the service logs; discarded if nil.
	Log *slog.Logger
}

// StreamService is the stream management of a transmitter (SSF 1.0, section 8.1) without HTTP
// (DefaultSsfStreamService in Java, with its three interfaces): what a receiver reads of its
// streams, what it changes, and what the application itself does with the streams of all
// receivers.
//
// A receiver creates, updates, replaces and deletes its stream, sets its status, registers
// subjects and asks for a verification event. Every such operation names the receiver that
// asks, and a receiver reaches its own streams only. A receiver has one stream, a second one
// is refused, or one per delivery method with Settings.StreamPerDeliveryMethod. Endpoints maps
// the requests of receivers onto it; an application uses it to manage streams on behalf of a
// receiver.
//
// The methods for the application (EventStreams, FindEventStream, SetStatus, Delete,
// ExpireInactiveStreams, SendVerification) ask for no receiver: they are for whoever operates
// the transmitter, an administration console or a job. A status the transmitter changes by
// itself is told to the receiver with a stream updated event (SSF 1.0, section 8.1.5).
//
// A request that is refused is an *Error with the reason; any other error is a failure of a
// store or of the delivery.
type StreamService struct {
	settings   Settings
	dispatcher StreamDispatch
	options    StreamServiceOptions
	log        *slog.Logger
}

// NewStreamService is the stream service of a transmitter with the given settings. dispatcher
// gets events to the streams, and is told when one changes.
func NewStreamService(settings Settings, dispatcher StreamDispatch, options StreamServiceOptions) *StreamService {
	settings = settings.normalized()
	if options.StreamStore == nil {
		options.StreamStore = NewInMemoryStreamStore()
	}
	if options.SubjectStore == nil {
		options.SubjectStore = NewInMemoryStreamSubjectStore()
	}
	if options.PollEndpoint == nil {
		// where a transmitter has it unless its metadata says otherwise
		options.PollEndpoint = func(streamID string) *url.URL {
			endpoint, _ := url.Parse(settings.Issuer + "/poll/" + url.PathEscape(streamID))
			return endpoint
		}
	}
	if options.PushEndpointPolicy == nil {
		options.PushEndpointPolicy = StandardPushEndpointPolicy()
	}
	if options.ReceiverRegistrations == nil {
		options.ReceiverRegistrations = NewInMemoryReceiverRegistrationStore()
	}
	if options.SecretStore == nil {
		options.SecretStore = PlainSecrets{}
	}
	if options.Lock == nil {
		options.Lock = LocalLock()
	}
	if options.Clock == nil {
		options.Clock = time.Now
	}
	return &StreamService{settings: settings, dispatcher: dispatcher, options: options, log: orDiscard(options.Log)}
}

func orDiscard(log *slog.Logger) *slog.Logger {
	if log != nil {
		return log
	}
	return slog.New(slog.DiscardHandler)
}

// newID is a random identifier: 128 bits as a UUID of version 4 is written.
func newID() string {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		panic(err)
	}
	random[6] = random[6]&0x0f | 0x40
	random[8] = random[8]&0x3f | 0x80
	text := hex.EncodeToString(random[:])
	return text[:8] + "-" + text[8:12] + "-" + text[12:16] + "-" + text[16:20] + "-" + text[20:]
}

// ---- what a receiver reads

// Streams are the streams of a receiver (SSF 1.0, section 8.1.1.2).
func (s *StreamService) Streams(ctx context.Context, receiver string) ([]*ssf.StreamConfiguration, error) {
	streams, err := s.options.StreamStore.FindByReceiver(ctx, s.settings.Issuer, receiver)
	if err != nil {
		return nil, err
	}
	configurations := make([]*ssf.StreamConfiguration, 0, len(streams))
	for _, stream := range streams {
		// reading all streams of a receiver names each of them
		if err := s.seen(ctx, stream); err != nil {
			return nil, err
		}
		configurations = append(configurations, stream.Configuration)
	}
	return configurations, nil
}

// Stream is the configuration of a stream of a receiver; a NotFound *Error if the receiver has
// no such stream.
func (s *StreamService) Stream(ctx context.Context, receiver, streamID string) (*ssf.StreamConfiguration, error) {
	stream, err := s.EventStream(ctx, receiver, streamID)
	if err != nil {
		return nil, err
	}
	return stream.Configuration, nil
}

// Status is the status of a stream (SSF 1.0, section 8.1.2.1).
func (s *StreamService) Status(ctx context.Context, receiver, streamID string) (*ssf.StreamStatus, error) {
	stream, err := s.EventStream(ctx, receiver, streamID)
	if err != nil {
		return nil, err
	}
	return &stream.Status, nil
}

// EventStream is the stream of a receiver as the transmitter keeps it, with what the receiver
// does not see of it; a NotFound *Error if the receiver has no such stream. The receiver
// counts as seen.
func (s *StreamService) EventStream(ctx context.Context, receiver, streamID string) (*EventStream, error) {
	stream, err := s.find(ctx, receiver, streamID)
	if err != nil {
		return nil, err
	}
	return stream, s.seen(ctx, stream)
}

// Refresh reads a stream again that was read with EventStream a moment ago, to see what became
// of it meanwhile: its status and its generation. Its receiver was seen with the first look
// and is not counted as seen again. A NotFound *Error if it is gone.
func (s *StreamService) Refresh(ctx context.Context, stream *EventStream) (*EventStream, error) {
	return s.find(ctx, stream.Receiver, stream.StreamID())
}

func (s *StreamService) find(ctx context.Context, receiver, streamID string) (*EventStream, error) {
	if strings.TrimSpace(streamID) == "" {
		return nil, refused(InvalidRequest, "stream_id is required")
	}
	stream, err := s.options.StreamStore.Find(ctx, s.settings.Issuer, streamID)
	if err != nil {
		return nil, err
	}
	if stream == nil || stream.Receiver != receiver {
		return nil, refused(NotFound, "There is no such stream")
	}
	return stream, nil
}

// seen notes that the receiver of a stream was seen: it polled, or it called the stream
// management API for the stream, both of which come by here. That is what an inactivity
// timeout counts from (SSF 1.0, section 8.1.1). It is written a tenth of the timeout after it
// was written last at the earliest, so that a receiver that polls every second does not make
// the store write every second; and not at all without a timeout.
func (s *StreamService) seen(ctx context.Context, stream *EventStream) error {
	timeout, err := s.inactivityTimeout(ctx, stream.Receiver)
	if err != nil {
		return err
	}
	if timeout <= 0 {
		return nil
	}
	now := s.options.Clock()
	if now.Sub(stream.Metadata.LastActivityAt) >= timeout/10 {
		return s.options.StreamStore.Touch(ctx, s.settings.Issuer, stream.StreamID(), now)
	}
	return nil
}

// ---- what a receiver changes

// lockStreams takes the lock under which the streams of this transmitter are changed. A change
// that waits too long for another is refused, to be tried again. It returns who holds the
// lock, to give it back with.
func (s *StreamService) lockStreams(ctx context.Context) (string, error) {
	name, holder := StreamsLockName(s.settings.Issuer), newID()
	deadline := time.Now().Add(streamLockWait)
	for {
		acquired, err := s.options.Lock.TryAcquire(ctx, name, holder, streamLockLease)
		if err != nil {
			return "", err
		}
		if acquired {
			return holder, nil
		}
		if !time.Now().Before(deadline) {
			return "", refused(Conflict, "The streams of the transmitter are being changed, try again")
		}
		select {
		case <-ctx.Done():
			return "", refused(Conflict, "The streams of the transmitter are being changed, try again")
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func (s *StreamService) unlockStreams(ctx context.Context, holder string) {
	// given back also when the request that held it was cancelled
	if err := s.options.Lock.Release(context.WithoutCancel(ctx), StreamsLockName(s.settings.Issuer), holder); err != nil {
		s.log.Warn("Could not release the lock of the streams", "transmitter", s.settings.Issuer, "error", reasonOf(err))
	}
}

func authorizationHeaderOf(request *ssf.StreamRequest) string {
	if delivery := request.Delivery(); delivery != nil {
		return delivery.AuthorizationHeader()
	}
	return ""
}

func withAuthorizationHeader(request *ssf.StreamRequest, header string) *ssf.StreamRequest {
	return request.Merge(ssf.NewStreamRequestBuilder().Delivery(request.Delivery().WithAuthorizationHeader(header)).MustBuild())
}

func (s *StreamService) secretOf(receiver, streamID string) SecretContext {
	return SecretContext{Issuer: s.settings.Issuer, Receiver: receiver, StreamID: streamID}
}

// forget has a secret removed that no stream needs any more. That it could not be removed
// changes nothing for the stream.
func (s *StreamService) forget(ctx context.Context, of SecretContext, reference string) {
	if reference == "" {
		return
	}
	if err := s.options.SecretStore.Delete(context.WithoutCancel(ctx), of, reference); err != nil {
		// by its type: what a secret store says may name where it keeps the secrets
		s.log.Warn("Could not remove the secret of a stream", "stream", of.StreamID, "receiver", of.Receiver, "error", typeOf(err))
	}
}

// CreateStream creates the stream of a receiver (SSF 1.0, section 8.1.1.1). Without a delivery
// the stream is polled. It is refused if this transmitter does not offer the delivery or the
// receiver has a stream already.
func (s *StreamService) CreateStream(ctx context.Context, receiver string, request *ssf.StreamRequest) (*ssf.StreamConfiguration, error) {
	if strings.TrimSpace(receiver) == "" {
		return nil, fmt.Errorf("receiver must not be empty")
	}
	if request == nil {
		request = ssf.NewStreamRequestBuilder().MustBuild()
	}
	if err := s.checkDelivery(ctx, receiver, request); err != nil {
		return nil, err
	}
	holder, err := s.lockStreams(ctx)
	if err != nil {
		return nil, err
	}
	stream, err := s.createLocked(ctx, receiver, request)
	s.unlockStreams(ctx, holder)
	if err != nil {
		return nil, err
	}
	verifies := s.settings.VerifyStreamAfterCreation
	if registration, err := s.registration(ctx, receiver); err != nil {
		// the stream is there whether this works or not
		s.log.Warn("Could not read the registration of a receiver", "receiver", receiver, "error", reasonOf(err))
	} else if registration != nil && registration.VerifyStreamAfterCreation != nil {
		verifies = *registration.VerifyStreamAfterCreation
	}
	if verifies {
		s.verifyAfterCreation(ctx, stream)
	}
	return stream.Configuration, nil
}

// registration is what the transmitter knows of the receiver, nil for one that is not
// registered and gets what every receiver gets.
func (s *StreamService) registration(ctx context.Context, receiver string) (*ReceiverRegistration, error) {
	return s.options.ReceiverRegistrations.FindByName(ctx, s.settings.Issuer, receiver)
}

// ReceiverRegistration is what the transmitter knows of a receiver, nil for one that is not
// registered.
func (s *StreamService) ReceiverRegistration(ctx context.Context, receiver string) (*ReceiverRegistration, error) {
	return s.registration(ctx, receiver)
}

// inactivityTimeout is after how long without activity a stream of the receiver expires: what
// its registration says, 0 there for never, or what the transmitter says for all receivers; 0
// for none.
func (s *StreamService) inactivityTimeout(ctx context.Context, receiver string) (time.Duration, error) {
	registration, err := s.registration(ctx, receiver)
	if err != nil {
		return 0, err
	}
	if registration != nil && registration.InactivityTimeout != nil {
		if own := *registration.InactivityTimeout; own > 0 && s.options.InactivityTimeoutSeen != nil {
			s.options.InactivityTimeoutSeen(own)
		}
		return *registration.InactivityTimeout, nil
	}
	return s.settings.InactivityTimeout, nil
}

// minVerificationInterval is the interval of the receiver if its registration has one, else
// the one of the transmitter.
func (s *StreamService) minVerificationInterval(ctx context.Context, receiver string) (time.Duration, error) {
	registration, err := s.registration(ctx, receiver)
	if err != nil {
		return 0, err
	}
	if registration != nil && registration.MinVerificationInterval != nil {
		return *registration.MinVerificationInterval, nil
	}
	return s.settings.MinVerificationInterval, nil
}

// sendsVerification reports whether a verification event is sent to the stream as it is: to a
// disabled one only if the registration of its receiver says so
// (ReceiverRegistration.VerificationRegardlessOfStatus).
func (s *StreamService) sendsVerification(ctx context.Context, stream *EventStream) (bool, error) {
	if !stream.IsDisabled() {
		return true, nil
	}
	registration, err := s.registration(ctx, stream.Receiver)
	return registration != nil && registration.VerificationRegardlessOfStatus, err
}

func (s *StreamService) createLocked(ctx context.Context, receiver string, request *ssf.StreamRequest) (stream *EventStream, err error) {
	streamID := newID()
	of, reference := s.secretOf(receiver, streamID), ""
	defer func() {
		if err != nil {
			// no stream, no secret
			s.forget(ctx, of, reference)
		}
	}()
	if header := authorizationHeaderOf(request); header != "" {
		// the stream is kept with what stands for the header
		if reference, err = s.options.SecretStore.Store(ctx, of, header); err != nil {
			return nil, err
		}
		request = withAuthorizationHeader(request, reference)
	}
	configuration, err := s.configuration(ctx, streamID, receiver, request, nil)
	if err != nil {
		return nil, err
	}
	if err := s.checkOtherStreams(ctx, receiver, configuration, true); err != nil {
		return nil, err
	}
	// enabled, unless the registration of the receiver says how its streams start
	status := ssf.StateEnabled
	registration, err := s.registration(ctx, receiver)
	if err != nil {
		return nil, err
	}
	if registration != nil && registration.DefaultStreamStatus != "" {
		status = registration.DefaultStreamStatus
	}
	stream = &EventStream{Receiver: receiver, Configuration: configuration, Request: request,
		Status: statusOf(streamID, status, ""), Metadata: NewStreamMetadata(s.options.Clock())}
	if err := s.options.StreamStore.Save(ctx, stream); err != nil {
		return nil, err
	}
	s.log.Info("Created stream", "stream", streamID, "receiver", receiver, "delivery", configuration.DeliveryMethodURI(), "status", string(status))
	return stream, nil
}

// verifyAfterCreation sends a verification event to a stream that was just created, without a
// state as nobody asked for it (SSF 1.0, section 8.1.4.1). It is pushed a moment later, when
// the receiver has the answer that tells it the stream. The stream is there whether this works
// or not: a failure is logged and the receiver can ask for a verification itself.
func (s *StreamService) verifyAfterCreation(ctx context.Context, stream *EventStream) {
	verification := ssf.VerificationEvent("")
	jti, err := s.dispatcher.Dispatch(ctx, stream, verification.EventType(), ssf.Opaque(stream.StreamID()), verification.Payload(),
		s.settings.VerifyStreamAfterCreationDelay)
	if err != nil {
		s.log.Warn("SsfStreamVerification: not sent to the new stream", "stream", stream.StreamID(), "error", reasonOf(err))
		return
	}
	s.log.Debug("SsfStreamVerification: queued for the new stream", "stream", stream.StreamID(), "jti", jti)
}

// UpdateStream changes what the request names of a stream (SSF 1.0, section 8.1.1.3).
func (s *StreamService) UpdateStream(ctx context.Context, receiver, streamID string, changes *ssf.StreamRequest) (*ssf.StreamConfiguration, error) {
	return s.change(ctx, receiver, streamID, changes, true)
}

// ReplaceStream replaces what the receiver supplied for a stream (SSF 1.0, section 8.1.1.4):
// what the request does not name is removed.
func (s *StreamService) ReplaceStream(ctx context.Context, receiver, streamID string, replacement *ssf.StreamRequest) (*ssf.StreamConfiguration, error) {
	return s.change(ctx, receiver, streamID, replacement, false)
}

func (s *StreamService) change(ctx context.Context, receiver, streamID string, request *ssf.StreamRequest, merge bool) (*ssf.StreamConfiguration, error) {
	if request == nil {
		request = ssf.NewStreamRequestBuilder().MustBuild()
	}
	holder, err := s.lockStreams(ctx)
	if err != nil {
		return nil, err
	}
	changed, of, replaced, reference, err := s.changeLocked(ctx, receiver, streamID, request, merge)
	s.unlockStreams(ctx, holder)
	if err != nil {
		return nil, err
	}
	if replaced != "" && replaced != reference {
		s.forget(ctx, of, replaced)
	}
	if merge {
		s.log.Info("Updated stream", "stream", changed.StreamID())
	} else {
		s.log.Info("Replaced stream", "stream", changed.StreamID())
	}
	return changed.Configuration, nil
}

func (s *StreamService) changeLocked(ctx context.Context, receiver, streamID string, request *ssf.StreamRequest, merge bool) (changed *EventStream,
	of SecretContext, replaced, reference string, err error) {
	saved := false
	defer func() {
		// the stream stays as it was, with the secret it had
		if err != nil && !saved && reference != "" && reference != replaced {
			s.forget(ctx, of, reference)
		}
	}()
	stream, err := s.EventStream(ctx, receiver, streamID)
	if err != nil {
		return nil, of, "", "", err
	}
	supplied := request
	if merge {
		supplied = stream.Request.Merge(request)
	}
	if err = s.checkDelivery(ctx, receiver, supplied); err != nil {
		return nil, of, "", "", err
	}
	of = s.secretOf(receiver, stream.StreamID())
	// a delivery the request names brings its header, or none; one that is kept is kept with
	// what stands for its header
	if !merge || request.Delivery() != nil {
		replaced = stream.PushAuthorizationReference()
		if header := authorizationHeaderOf(supplied); header != "" {
			if reference, err = s.options.SecretStore.Store(ctx, of, header); err != nil {
				return nil, of, replaced, "", err
			}
			supplied = withAuthorizationHeader(supplied, reference)
		}
	}
	configuration, err := s.configuration(ctx, stream.StreamID(), receiver, supplied, nil)
	if err != nil {
		return nil, of, replaced, reference, err
	}
	if err = s.checkOtherStreams(ctx, receiver, configuration, false); err != nil {
		return nil, of, replaced, reference, err
	}
	// the event types it asks for now and did not ask for before are the ones it may take from
	// the other stream of its receiver
	asked := map[string]bool{}
	now, _ := supplied.EventsRequested()
	for _, eventType := range now {
		asked[eventType] = true
	}
	before, _ := stream.Request.EventsRequested()
	for _, eventType := range before {
		delete(asked, eventType)
	}
	if configuration, err = s.shareEventTypes(ctx, receiver, configuration, supplied, asked); err != nil {
		return nil, of, replaced, reference, err
	}
	changed = copyOfStream(stream)
	changed.Configuration, changed.Request = configuration, supplied
	changed.Metadata = stream.Metadata.WithUpdatedAt(s.options.Clock())
	if err = s.options.StreamStore.Save(ctx, changed); err != nil {
		return nil, of, replaced, reference, err
	}
	saved = true
	// while the streams are locked, see setStatus
	if err = s.dispatcher.StreamChanged(ctx, changed); err != nil {
		return nil, of, replaced, reference, err
	}
	return changed, of, replaced, reference, nil
}

// DeleteStream deletes a stream of a receiver (SSF 1.0, section 8.1.1.5) and what waits for
// it; a NotFound *Error if the receiver has no such stream.
func (s *StreamService) DeleteStream(ctx context.Context, receiver, streamID string) error {
	holder, err := s.lockStreams(ctx)
	if err != nil {
		return err
	}
	defer s.unlockStreams(ctx, holder)
	stream, err := s.EventStream(ctx, receiver, streamID)
	if err != nil {
		return err
	}
	if _, err := s.options.StreamStore.Delete(ctx, s.settings.Issuer, stream.StreamID()); err != nil {
		return err
	}
	if err := s.dispatcher.StreamDeleted(ctx, stream); err != nil {
		return err
	}
	// the other stream of the receiver gets the event types it asked for and left to this one
	others, err := s.options.StreamStore.FindByReceiver(ctx, s.settings.Issuer, receiver)
	if err != nil {
		return err
	}
	for _, other := range others {
		alone, err := s.configuration(ctx, other.StreamID(), receiver, other.Request, nil)
		if err != nil {
			return err
		}
		if !sameList(alone.EventsDelivered(), other.Configuration.EventsDelivered()) {
			other.Configuration, other.Metadata = alone, other.Metadata.WithUpdatedAt(s.options.Clock())
			if err := s.options.StreamStore.Save(ctx, other); err != nil {
				return err
			}
		}
	}
	if err := s.options.SubjectStore.Clear(ctx, s.settings.Issuer, stream.StreamID()); err != nil {
		return err
	}
	s.forget(ctx, s.secretOf(stream.Receiver, stream.StreamID()), stream.PushAuthorizationReference())
	s.log.Info("Deleted stream", "stream", stream.StreamID(), "receiver", receiver)
	return nil
}

// DeleteStreams deletes every stream of the transmitter, whoever its receiver is, and what
// waits for them: the tenant the transmitter is for leaves, and nothing of it is to stay in
// stores it shares with others. It returns how many streams there were.
func (s *StreamService) DeleteStreams(ctx context.Context) (int, error) {
	streams, err := s.options.StreamStore.FindAll(ctx, s.settings.Issuer)
	if err != nil {
		return 0, err
	}
	for _, stream := range streams {
		if err := s.DeleteStream(ctx, stream.Receiver, stream.StreamID()); err != nil && RefusalOf(err) == nil {
			return 0, err
		}
	}
	return len(streams), nil
}

// UpdateStatus sets the status of a stream as its receiver asks (SSF 1.0, section 8.1.2.2):
// enabled, paused or disabled, and why, which may be "". A paused stream keeps its events
// until it is enabled again, a disabled one drops what waits and what comes (section 8.1.2).
// The receiver knows of it: no stream updated event is sent.
func (s *StreamService) UpdateStatus(ctx context.Context, receiver, streamID, status, reason string) (*ssf.StreamStatus, error) {
	changed, err := s.setStatus(ctx, func() (*EventStream, error) { return s.EventStream(ctx, receiver, streamID) }, status, reason, false)
	if err != nil {
		return nil, err
	}
	return &changed.Status, nil
}

// setStatus sets the status of a stream. Either side may: the receiver through the stream
// management API (SSF 1.0, section 8.1.2.2), also for a status the transmitter set, which the
// specification does not forbid, and the transmitter by itself, which the receiver is told
// with a stream updated event (SSF 1.0, section 8.1.5).
func (s *StreamService) setStatus(ctx context.Context, find func() (*EventStream, error), status, reason string, byTransmitter bool) (*EventStream, error) {
	state := ssf.StreamStateFrom(status)
	if state == "" {
		return nil, refused(InvalidRequest, "status must be one of enabled, paused, disabled")
	}
	holder, err := s.lockStreams(ctx)
	if err != nil {
		return nil, err
	}
	changed, same, err := s.setStatusLocked(ctx, find, state, reason, byTransmitter)
	s.unlockStreams(ctx, holder)
	if err != nil || same {
		return changed, err
	}
	s.log.Info("Stream has another status", "stream", changed.StreamID(), "status", status)
	if byTransmitter {
		updated := ssf.StreamUpdatedEvent(status, reason)
		if _, err := s.dispatcher.Dispatch(ctx, changed, updated.EventType(), ssf.Opaque(changed.StreamID()), updated.Payload(), 0); err != nil {
			return nil, err
		}
		s.log.Debug("SsfStreamUpdated: sent to stream", "stream", changed.StreamID())
	}
	return changed, nil
}

func (s *StreamService) setStatusLocked(ctx context.Context, find func() (*EventStream, error), state ssf.StreamState, reason string,
	byTransmitter bool) (changed *EventStream, same bool, err error) {
	stream, err := find()
	if err != nil {
		return nil, false, err
	}
	if byTransmitter && stream.Status.State() == state {
		// nothing to store and no event to send, but the delivery is told again: the status
		// may have been stored when the delivery could not be told, its store away for a
		// moment, and whoever sets the status again expects what waits to wait as it says
		return stream, true, s.dispatcher.StreamChanged(ctx, stream)
	}
	metadata := stream.Metadata.WithUpdatedAt(s.options.Clock())
	if state == ssf.StateDisabled && !stream.IsDisabled() {
		// what is queued from here on for the stream as it was is told from what is queued
		// for the stream once it is enabled again, see StreamMetadata.Generation
		metadata.Generation++
	}
	changed = copyOfStream(stream)
	changed.Status, changed.Metadata = statusOf(stream.StreamID(), state, reason), metadata
	if stream.IsDisabled() && !changed.IsDisabled() {
		// a disabled stream keeps nothing for later (SSF 1.0, section 8.1.2): what a
		// publisher queued since, which had read the stream before it was disabled and has
		// not looked again yet, is dropped as the stream leaves that status, and not
		// delivered by it. Before the stream is stored as it is now: whoever reads it from
		// then on publishes to a stream that is not disabled, and what it queues is not to be
		// dropped
		if err := s.dispatcher.StreamChanged(ctx, stream); err != nil {
			return nil, false, err
		}
	}
	if err := s.options.StreamStore.Save(ctx, changed); err != nil {
		return nil, false, err
	}
	// first what waits is held or dropped, then the event about it is sent: it is the one
	// event a paused or disabled stream still gets. And while the streams are locked: a change
	// that is told to the delivery after a later one was made would undo it, and drop for a
	// stream that is enabled again what was published since
	if err := s.dispatcher.StreamChanged(ctx, changed); err != nil {
		return nil, false, err
	}
	return changed, false, nil
}

func checkSubject(subject ssf.Claims) error {
	parsed := ssf.SubjectFrom(subject)
	if parsed.Identifier() == nil && len(parsed.MemberNames()) == 0 {
		return refused(InvalidRequest, "subject must be a subject identifier")
	}
	return nil
}

// own is the subject the application publishes events about, for one a receiver names: the
// streams are asked with that one when an event comes. A subject the receiver has no business
// with is not found (SSF 1.0, section 8.1.3.2).
func (s *StreamService) own(ctx context.Context, stream *EventStream, named ssf.Claims) (ssf.Claims, error) {
	mapper, maps := s.options.SubjectMapper.(SubjectFromReceiverMapper)
	if !maps {
		return named, nil
	}
	of := NewMappingContext(stream, "", nil, func(ctx context.Context) (*ReceiverRegistration, error) {
		return s.registration(ctx, stream.Receiver)
	}, s.options.SubjectMapper)
	subject, err := mapper.FromReceiver(ctx, of, named)
	if err != nil {
		return nil, err
	}
	if len(subject) == 0 {
		return nil, refused(NotFound, "There is no such subject")
	}
	return subject, nil
}

// AddSubject adds a subject to a stream (SSF 1.0, section 8.1.3.2). Where streams get the
// events of the subjects they follow only (default_subjects NONE), the stream follows the
// subject from now on. Where they get the events of every subject (ALL), a subject the
// receiver had removed is no longer left out (section 7.1).
func (s *StreamService) AddSubject(ctx context.Context, receiver, streamID string, subject ssf.Claims) error {
	if err := checkSubject(subject); err != nil {
		return err
	}
	stream, err := s.EventStream(ctx, receiver, streamID)
	if err != nil {
		return err
	}
	if subject, err = s.own(ctx, stream, subject); err != nil {
		return err
	}
	if s.settings.DeliversRegisteredSubjectsOnly() {
		return s.options.SubjectStore.Register(ctx, s.settings.Issuer, stream.StreamID(), subject, Followed)
	}
	_, err = s.options.SubjectStore.Unregister(ctx, s.settings.Issuer, stream.StreamID(), subject)
	return err
}

// RemoveSubject removes a subject from a stream (SSF 1.0, section 8.1.3.3): the stream does
// not get its events any more. Where streams get the events of every subject (default_subjects
// ALL), that is noted as an exclusion (section 7.1); otherwise the stream stops following the
// subject, and one it did not follow is ignored.
func (s *StreamService) RemoveSubject(ctx context.Context, receiver, streamID string, subject ssf.Claims) error {
	if err := checkSubject(subject); err != nil {
		return err
	}
	stream, err := s.EventStream(ctx, receiver, streamID)
	if err != nil {
		return err
	}
	if subject, err = s.own(ctx, stream, subject); err != nil {
		return err
	}
	if s.settings.DeliversRegisteredSubjectsOnly() {
		_, err = s.options.SubjectStore.Unregister(ctx, s.settings.Issuer, stream.StreamID(), subject)
		return err
	}
	return s.options.SubjectStore.Register(ctx, s.settings.Issuer, stream.StreamID(), subject, Excluded)
}

// RequestVerification queues a verification event for a stream as its receiver asks (SSF 1.0,
// section 8.1.4.2). Its subject is the stream (section 8.1.4.1), and it echoes the state,
// which may be "". A paused stream gets it when it is enabled, and a disabled one gets none
// and the request does nothing (section 8.1.2). A request that comes sooner than
// Settings.MinVerificationInterval after the last is refused with TooManyRequests.
func (s *StreamService) RequestVerification(ctx context.Context, receiver, streamID, state string) error {
	stream, err := s.EventStream(ctx, receiver, streamID)
	if err != nil {
		return err
	}
	// a disabled stream gets no verification event, and the request is not counted for the
	// interval either: nothing was sent that the receiver could ask for too often
	sends, err := s.sendsVerification(ctx, stream)
	if err != nil {
		return err
	}
	if !sends {
		s.log.Debug("SsfStreamVerification: requested for a stream that is disabled and gets none", "stream", streamID)
		return nil
	}
	if stream, err = s.allowVerification(ctx, receiver, streamID); err != nil {
		return err
	}
	verification := ssf.VerificationEvent(state)
	jti, err := s.dispatcher.Dispatch(ctx, stream, verification.EventType(), ssf.Opaque(stream.StreamID()), verification.Payload(), 0)
	if err != nil {
		return err
	}
	if jti == "" {
		// disabled meanwhile
		s.log.Debug("SsfStreamVerification: requested, not sent", "stream", stream.StreamID())
		return nil
	}
	s.log.Debug("SsfStreamVerification: requested", "stream", stream.StreamID(), "jti", jti)
	if s.options.VerificationListener != nil {
		s.options.VerificationListener(ctx, stream)
	}
	return nil
}

// allowVerification notes that a receiver asks for a verification. It may once in
// Settings.MinVerificationInterval; a request that comes sooner is refused with 429 (SSF 1.0,
// sections 8.1.1 and 8.1.4.2). When it asked last is noted at the stream, where every instance
// of the application finds it. What the transmitter sends by itself does not count.
func (s *StreamService) allowVerification(ctx context.Context, receiver, streamID string) (*EventStream, error) {
	interval, err := s.minVerificationInterval(ctx, receiver)
	if err != nil {
		return nil, err
	}
	if interval <= 0 {
		return s.EventStream(ctx, receiver, streamID)
	}
	holder, err := s.lockStreams(ctx)
	if err != nil {
		return nil, err
	}
	defer s.unlockStreams(ctx, holder)
	stream, err := s.EventStream(ctx, receiver, streamID)
	if err != nil {
		return nil, err
	}
	now := s.options.Clock()
	if requestedAt, err := strconv.ParseInt(stream.Metadata.Attributes[VerificationRequestedAt], 10, 64); err == nil {
		if next := time.Unix(requestedAt, 0).Add(interval); now.Before(next) {
			orNoMetrics(s.options.Metrics).VerificationRefused(s.settings.Issuer, receiver)
			return nil, &Error{Reason: TooManyRequests, RetryAfter: next.Sub(now),
				Message: fmt.Sprintf("A verification can be requested once in %d seconds", int64(interval/time.Second))}
		}
	}
	// not a change of the stream: the time it was updated stays
	stream.Metadata = stream.Metadata.WithAttribute(VerificationRequestedAt, strconv.FormatInt(now.Unix(), 10))
	return stream, s.options.StreamStore.Save(ctx, stream)
}

// ---- what the application does with the streams

// These ask the Authorizer of the transmitter first, where it has one, and do nothing and
// return nothing for a caller that may not; what the application does itself runs with
// AsSystem.

// EventStreams are all streams of the transmitter, of every receiver, oldest first.
func (s *StreamService) EventStreams(ctx context.Context) ([]*EventStream, error) {
	if err := s.options.Authorizer.check(ctx, OperationStreamRead, OperationContext{Issuer: s.settings.Issuer}); err != nil {
		return nil, err
	}
	return s.options.StreamStore.FindAll(ctx, s.settings.Issuer)
}

// FindEventStream is the stream with the identifier, nil if the transmitter has none.
func (s *StreamService) FindEventStream(ctx context.Context, streamID string) (*EventStream, error) {
	// before the answer: whoever may not look does not learn whether it is there
	return s.allowed(ctx, OperationStreamRead, streamID)
}

// allowed is the stream with the identifier, nil if the transmitter has none, for a caller
// that may do the operation on it: the authorizer is asked with the receiver of the stream.
func (s *StreamService) allowed(ctx context.Context, operation Operation, streamID string) (*EventStream, error) {
	var stream *EventStream
	if streamID != "" {
		var err error
		if stream, err = s.options.StreamStore.Find(ctx, s.settings.Issuer, streamID); err != nil {
			return nil, err
		}
	}
	of := OperationContext{Issuer: s.settings.Issuer, StreamID: streamID}
	if stream != nil {
		of.Receiver = stream.Receiver
	}
	if err := s.options.Authorizer.check(ctx, operation, of); err != nil {
		return nil, err
	}
	return stream, nil
}

// existing is the stream with the identifier for a caller that may do the operation on it,
// refused if the transmitter has none.
func (s *StreamService) existing(ctx context.Context, operation Operation, streamID string) (*EventStream, error) {
	stream, err := s.allowed(ctx, operation, streamID)
	if err == nil && stream == nil {
		err = refused(NotFound, "The transmitter has no such stream")
	}
	return stream, err
}

// SetStatus changes the status of a stream as the transmitter decides and tells its receiver
// with a stream updated event (SSF 1.0, section 8.1.5), which reaches the receiver of a stream
// that was paused or disabled by it as well: it is the one event such a stream still gets. A
// stream that has the status already is left as it is and no event is sent.
//
// The status is the receiver's to change as well (section 8.1.2.2): a stream that is paused or
// disabled here can be enabled by its receiver.
func (s *StreamService) SetStatus(ctx context.Context, streamID, status, reason string) (*ssf.StreamStatus, error) {
	if _, err := s.existing(ctx, OperationStreamStatus, streamID); err != nil {
		return nil, err
	}
	// read again under the lock, which the caller was allowed already
	changed, err := s.setStatus(ctx, func() (*EventStream, error) { return s.existing(AsSystem(ctx), OperationStreamStatus, streamID) }, status, reason, true)
	if err != nil {
		return nil, err
	}
	return &changed.Status, nil
}

// Delete deletes a stream, with what waits for it and what its receiver registered. The
// receiver is not told: there is no event for it, its next request for the stream is answered
// with 404.
func (s *StreamService) Delete(ctx context.Context, streamID string) error {
	stream, err := s.existing(ctx, OperationStreamDelete, streamID)
	if err != nil {
		return err
	}
	return s.DeleteStream(ctx, stream.Receiver, stream.StreamID())
}

// ExpireInactiveStreams pauses, disables or deletes the streams whose receiver was not seen
// for the inactivity timeout of the transmitter, or the one of their receiver where its
// registration names one (SSF 1.0, section 8.1.1, inactivity_timeout), as its settings say. A stream that is paused or disabled for it is told so with a stream
// updated event, as the specification asks. A transmitter runs this by itself, every so often;
// it does nothing without a timeout. It returns the streams it acted on, as they were.
func (s *StreamService) ExpireInactiveStreams(ctx context.Context) ([]*EventStream, error) {
	if err := s.options.Authorizer.check(ctx, OperationStreamExpire, OperationContext{Issuer: s.settings.Issuer}); err != nil {
		return nil, err
	}
	// whoever may expire streams is not asked again for each of them
	ctx = AsSystem(ctx)
	streams, err := s.options.StreamStore.FindAll(ctx, s.settings.Issuer)
	if err != nil {
		return nil, err
	}
	now := s.options.Clock()
	var expired []*EventStream
	// the timeout of each receiver, read once
	timeouts := map[string]time.Duration{}
	for _, stream := range streams {
		timeout, known := timeouts[stream.Receiver]
		if !known {
			if timeout, err = s.inactivityTimeout(ctx, stream.Receiver); err != nil {
				return expired, err
			}
			timeouts[stream.Receiver] = timeout
		}
		if timeout <= 0 || now.Sub(stream.Metadata.LastActivityAt) < timeout {
			continue
		}
		reason := fmt.Sprintf("No activity of the receiver for %d seconds", int64(timeout/time.Second))
		var err error
		switch s.settings.InactivityAction {
		case InactivityPause:
			// a stream its receiver paused or that is disabled stays as it is
			if !stream.IsEnabled() {
				continue
			}
			_, err = s.SetStatus(ctx, stream.StreamID(), "paused", reason)
		case InactivityDisable:
			if stream.IsDisabled() {
				continue
			}
			_, err = s.SetStatus(ctx, stream.StreamID(), "disabled", reason)
		default:
			err = s.Delete(ctx, stream.StreamID())
		}
		if RefusalOf(err) != nil {
			// another instance was faster: the stream is gone or has the status
			s.log.Debug("Stream was not expired", "stream", stream.StreamID(), "error", reasonOf(err))
			continue
		}
		if err != nil {
			return expired, err
		}
		s.log.Info("Stream expired without activity of its receiver", "stream", stream.StreamID(), "receiver", stream.Receiver, "after", timeout)
		expired = append(expired, stream)
	}
	return expired, nil
}

// SendVerification sends a verification event to a stream that its receiver did not ask for,
// to see that the stream delivers (SSF 1.0, section 8.1.4.1: a transmitter may send one at any
// time). It has no state. A disabled stream gets none.
func (s *StreamService) SendVerification(ctx context.Context, streamID string) error {
	stream, err := s.existing(ctx, OperationStreamVerify, streamID)
	if err != nil {
		return err
	}
	verification := ssf.VerificationEvent("")
	jti, err := s.dispatcher.Dispatch(ctx, stream, verification.EventType(), ssf.Opaque(stream.StreamID()), verification.Payload(), 0)
	if err != nil {
		return err
	}
	if jti == "" {
		s.log.Info("SsfStreamVerification: not sent to a stream that is disabled", "stream", stream.StreamID())
	}
	return nil
}

// ---- the rules

// checkOtherStreams refuses a second stream of a receiver (SSF 1.0, section 8.1.1.1). With
// Settings.StreamPerDeliveryMethod it may have one that is pushed to and one it polls, which
// deliver different event types: each stream gets a SET of its own for an event, so an event
// type that two streams deliver would reach the receiver twice, under two jtis.
//
// A stream that is created must not ask for an event type the other stream delivers: a new
// stream does not take anything from one that exists. A stream that is changed may, see
// shareEventTypes.
func (s *StreamService) checkOtherStreams(ctx context.Context, receiver string, configuration *ssf.StreamConfiguration, created bool) error {
	others, err := s.options.StreamStore.FindByReceiver(ctx, s.settings.Issuer, receiver)
	if err != nil {
		return err
	}
	for _, other := range others {
		if other.StreamID() == configuration.StreamID() {
			continue
		}
		if !s.settings.StreamPerDeliveryMethod {
			return refused(Conflict, "The receiver has a stream already")
		}
		push := configuration.Delivery() != nil && configuration.Delivery().IsPush()
		if other.IsPush() == push {
			how := "polled"
			if push {
				how = "pushed to"
			}
			return refused(Conflict, "The receiver has a stream that is %s already", how)
		}
		var both []string
		for _, eventType := range configuration.EventsDelivered() {
			if other.Delivers(eventType) {
				both = append(both, eventType)
			}
		}
		if created && len(both) > 0 {
			return refused(Conflict, "The other stream of the receiver delivers these event types already: %v", both)
		}
	}
	return nil
}

// shareEventTypes sees that the two streams of a receiver deliver different event types after
// one of them was changed, without an event type falling between them. What a stream delivers
// is for the transmitter to say, as a part of what the receiver asked for (SSF 1.0, section
// 8.1.1, events_delivered); what it asked for stays as it wrote it.
//
// An event type the changed stream asks for now and the other stream delivers moves to the
// changed stream: that is how a receiver has an event pushed that it fetched so far, in one
// request and without missing an event. An event type the changed stream asked for all along
// and the other stream delivers stays with the other stream, so that changing something else
// about a stream does not take events back. An event type the other stream asks for and nobody
// delivers any more goes to the other stream. SETs that wait for a stream are delivered by
// that stream whatever becomes of the event type.
//
// configuration is the changed stream as its request alone would make it, asked the event
// types it asks for now and did not before. It returns the changed stream as it is going to
// be.
func (s *StreamService) shareEventTypes(ctx context.Context, receiver string, configuration *ssf.StreamConfiguration, request *ssf.StreamRequest,
	asked map[string]bool) (*ssf.StreamConfiguration, error) {
	others, err := s.options.StreamStore.FindByReceiver(ctx, s.settings.Issuer, receiver)
	if err != nil {
		return nil, err
	}
	changed := configuration
	for _, other := range others {
		if other.StreamID() == configuration.StreamID() {
			continue
		}
		// what the other stream keeps: all it delivers but what was just asked for
		kept := map[string]bool{}
		for _, eventType := range other.Configuration.EventsDelivered() {
			if !asked[eventType] {
				kept[eventType] = true
			}
		}
		delivered := []string{}
		deliveredNow := map[string]bool{}
		for _, eventType := range configuration.EventsDelivered() {
			if !kept[eventType] {
				delivered = append(delivered, eventType)
				deliveredNow[eventType] = true
			}
		}
		if changed, err = s.configuration(ctx, configuration.StreamID(), receiver, request, delivered); err != nil {
			return nil, err
		}
		// and what it gets: what it asks for and the changed stream does not deliver
		alone, err := s.configuration(ctx, other.StreamID(), receiver, other.Request, nil)
		if err != nil {
			return nil, err
		}
		othersNow := []string{}
		for _, eventType := range alone.EventsDelivered() {
			if !deliveredNow[eventType] {
				othersNow = append(othersNow, eventType)
			}
		}
		if !sameList(othersNow, other.Configuration.EventsDelivered()) {
			if other.Configuration, err = s.configuration(ctx, other.StreamID(), receiver, other.Request, othersNow); err != nil {
				return nil, err
			}
			other.Metadata = other.Metadata.WithUpdatedAt(s.options.Clock())
			if err := s.options.StreamStore.Save(ctx, other); err != nil {
				return nil, err
			}
			s.log.Info("Stream delivers other event types now, after the other stream of its receiver was changed", "stream", other.StreamID(),
				"receiver", receiver, "event_types", len(othersNow))
		}
	}
	return changed, nil
}

// checkDelivery is what is this transmitter's to decide about a request: whether it offers the
// delivery method, and where it is willing to push. It calls that URL, which the receiver
// chose: nothing but https is accepted (RFC 8935, section 5.1), unless the settings name http
// URLs it pushes to, for development.
func (s *StreamService) checkDelivery(ctx context.Context, receiver string, request *ssf.StreamRequest) error {
	delivery := request.Delivery()
	if delivery == nil {
		delivery = ssf.PollDelivery()
	}
	registration, err := s.registration(ctx, receiver)
	if err != nil {
		return err
	}
	// what the transmitter offers, and of that what this receiver may ask for
	methods := s.settings.DeliveryMethods
	if registration != nil {
		methods = registration.DeliveryMethodsOutOf(methods)
	}
	method, known := delivery.DeliveryMethod()
	allowed := false
	for _, offered := range methods {
		allowed = allowed || offered == method
	}
	// the names of the drafts are for receivers of the drafts, at a transmitter that speaks
	// their profile
	legacy := s.settings.Speaks(ssf.ProfileSSECAEP) && registration != nil && registration.Profile == ssf.ProfileSSECAEP
	if !known || !allowed || (delivery.HasLegacyMethod() && !legacy) {
		offered := make([]string, 0, len(methods))
		for _, method := range methods {
			offered = append(offered, method.URI())
		}
		return refused(InvalidRequest, "delivery.method must be one of %v", offered)
	}
	if !delivery.IsPush() {
		return nil
	}
	endpoint := delivery.EndpointURL()
	if endpoint == nil || endpoint.Host == "" || endpoint.Fragment != "" {
		return refused(InvalidRequest, "delivery.endpoint_url must be an https URL")
	}
	// where the transmitter is willing to push for this receiver
	of := PushEndpointContext{Settings: s.settings, Receiver: receiver, Registration: registration}
	if refusal := s.options.PushEndpointPolicy(ctx, endpoint, of); refusal != "" {
		return refused(InvalidRequest, "%s", refusal)
	}
	return nil
}

// configuration is the configuration of a stream as its receiver reads it. delivered are the
// event types the stream delivers, nil for all it asks for that the transmitter supports.
func (s *StreamService) configuration(ctx context.Context, streamID, receiver string, request *ssf.StreamRequest, delivered []string) (*ssf.StreamConfiguration, error) {
	registration, err := s.registration(ctx, receiver)
	if err != nil {
		return nil, err
	}
	audience, events := s.settings.Audience(receiver), s.settings.EventsSupported
	if registration != nil {
		if len(registration.Audience) > 0 {
			audience = registration.Audience
		}
		// of what the transmitter supports, what this receiver may get
		events = registration.EventsOutOf(events)
	}
	inactivityTimeout, err := s.inactivityTimeout(ctx, receiver)
	if err != nil {
		return nil, err
	}
	minVerificationInterval, err := s.minVerificationInterval(ctx, receiver)
	if err != nil {
		return nil, err
	}
	delivery := request.Delivery()
	if delivery == nil {
		delivery = ssf.PollDelivery()
	}
	if !delivery.IsPush() {
		// the poll endpoint is this transmitter's, one per stream
		delivery = delivery.WithEndpointURL(s.options.PollEndpoint(streamID))
	}
	builder := ssf.NewStreamConfigurationBuilder(request).StreamID(streamID).Issuer(s.settings.Issuer).
		Audience(audience...).EventsSupported(events...).Delivery(delivery)
	if delivered != nil {
		builder.EventsDelivered(delivered...)
	}
	if inactivityTimeout > 0 {
		builder.InactivityTimeout(inactivityTimeout)
	}
	if minVerificationInterval > 0 {
		builder.MinVerificationInterval(minVerificationInterval)
	}
	return builder.Build()
}

func sameList(first, second []string) bool {
	if len(first) != len(second) {
		return false
	}
	for index := range first {
		if first[index] != second[index] {
			return false
		}
	}
	return true
}
