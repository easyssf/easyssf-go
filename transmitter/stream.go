package transmitter

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/easyssf/easyssf-go/ssf"
)

// Clock tells the time; replaced in tests that let it pass.
type Clock func() time.Time

// EventStream is an event stream as a transmitter keeps it: its configuration, what the
// receiver asked for, its status, and the metadata only the transmitter and the application see
// (SsfEventStream in Java). The subjects of a stream, of which there may be thousands, are not
// part of it: they are in the StreamSubjectStore. A value: a change is a copy with other
// fields, and the configuration and the request it points to do not change.
type EventStream struct {
	// Receiver is the receiver the stream belongs to; its name is unique for the transmitter
	// only.
	Receiver string
	// Configuration is the configuration as the receiver reads it (SSF 1.0, section 8.1.1),
	// with its stream_id and iss.
	Configuration *ssf.StreamConfiguration
	// Request is what the receiver supplied for the stream, with the Authorization header it
	// asked for on pushes (SSF 1.0, section 6.1.1), which the configuration leaves out; or
	// rather with what the SecretStore of the transmitter returned for that header.
	Request *ssf.StreamRequest
	// Status is the status of the stream (SSF 1.0, section 8.1.2).
	Status ssf.StreamStatus
	// Metadata is what the transmitter and the application note at the stream for themselves;
	// not part of what the receiver reads.
	Metadata StreamMetadata
}

// Issuer is the issuer of the transmitter the stream belongs to.
func (s *EventStream) Issuer() string { return s.Configuration.Issuer() }

// StreamID is the identifier of the stream, unique for its issuer.
func (s *EventStream) StreamID() string { return s.Configuration.StreamID() }

// IsPush reports whether the stream is pushed to, by either name of the method:
// urn:ietf:rfc:8935 of SSF 1.0 or the one of the drafts before it.
func (s *EventStream) IsPush() bool {
	delivery := s.Configuration.Delivery()
	return delivery != nil && delivery.IsPush()
}

// IsEnabled reports whether the stream delivers events.
func (s *EventStream) IsEnabled() bool { return s.Status.IsEnabled() }

// IsPaused reports whether the stream holds its events back.
func (s *EventStream) IsPaused() bool { return s.Status.IsPaused() }

// IsDisabled reports whether the stream delivers no events and keeps none.
func (s *EventStream) IsDisabled() bool { return s.Status.IsDisabled() }

// Delivers reports whether the stream delivers events of the type, a URI.
func (s *EventStream) Delivers(eventType string) bool {
	for _, delivered := range s.Configuration.EventsDelivered() {
		if delivered == eventType {
			return true
		}
	}
	return false
}

// PushAuthorizationReference is what stands for the Authorization header to send with a push,
// "" for none: what the SecretStore returned for the header the receiver named.
func (s *EventStream) PushAuthorizationReference() string {
	if delivery := s.Request.Delivery(); delivery != nil {
		return delivery.AuthorizationHeader()
	}
	return ""
}

// String is the stream for a log, without the Authorization header of a push delivery, which
// is a secret.
func (s *EventStream) String() string {
	return fmt.Sprintf("EventStream[receiver=%s, configuration=%v, status=%s, metadata=%v]", s.Receiver, s.Configuration, s.Status.Status, s.Metadata)
}

// StreamMetadata is what a transmitter and its application note at a stream for themselves:
// when it was created and changed, and attributes of the application's own (SsfStreamMetadata
// in Java). None of it is defined by SSF and none of it is part of the configuration a
// receiver reads.
//
// The times are kept to the second, as a store keeps them as seconds since the epoch:
// databases differ in how many fractional digits a timestamp keeps and in how they round.
type StreamMetadata struct {
	// CreatedAt is when the stream was created.
	CreatedAt time.Time
	// UpdatedAt is when the configuration or the status of the stream was changed last; when
	// it was created if it never was.
	UpdatedAt time.Time
	// LastActivityAt is when the receiver of the stream was seen last: it polled, or it called
	// the stream management API for the stream. That is the activity an inactivity timeout
	// counts from (SSF 1.0, section 8.1.1, inactivity_timeout). A transmitter without such a
	// timeout does not note it; then, and for a stream whose receiver was not seen yet, this is
	// when the stream was created.
	LastActivityAt time.Time
	// Attributes are what the application notes at the stream for itself, by name: the client
	// the receiver authenticated as, who approved the stream, a reference into another system.
	// The transmitter keeps them and looks at the ones it wrote only.
	Attributes map[string]string
	// Generation is how often the stream was disabled. A disabled stream keeps nothing for
	// later (SSF 1.0, section 8.1.2): a SET is queued with the generation of the stream its
	// publisher read, and one of an earlier generation than the stream has is of before the
	// stream was last disabled and not delivered, whenever it turns up.
	Generation int64
}

// NewStreamMetadata is the metadata of a stream that is created now.
func NewStreamMetadata(createdAt time.Time) StreamMetadata {
	at := createdAt.Truncate(time.Second).UTC()
	return StreamMetadata{CreatedAt: at, UpdatedAt: at, LastActivityAt: at, Attributes: map[string]string{}}
}

// WithUpdatedAt is this metadata with that time of the last change, kept to the second.
func (m StreamMetadata) WithUpdatedAt(updatedAt time.Time) StreamMetadata {
	m.UpdatedAt = updatedAt.Truncate(time.Second).UTC()
	return m
}

// WithLastActivityAt is this metadata with that time of the last activity, kept to the second.
func (m StreamMetadata) WithLastActivityAt(lastActivityAt time.Time) StreamMetadata {
	m.LastActivityAt = lastActivityAt.Truncate(time.Second).UTC()
	return m
}

// WithAttribute is this metadata with that attribute; "" removes it.
func (m StreamMetadata) WithAttribute(name, value string) StreamMetadata {
	attributes := make(map[string]string, len(m.Attributes)+1)
	for key, existing := range m.Attributes {
		attributes[key] = existing
	}
	if value != "" {
		attributes[name] = value
	} else {
		delete(attributes, name)
	}
	m.Attributes = attributes
	return m
}

// String is the metadata for a log, with the names of the attributes only: their values are
// the application's.
func (m StreamMetadata) String() string {
	names := make([]string, 0, len(m.Attributes))
	for name := range m.Attributes {
		names = append(names, name)
	}
	sort.Strings(names)
	return fmt.Sprintf("StreamMetadata[createdAt=%s, updatedAt=%s, attributes=%v]", m.CreatedAt.Format(time.RFC3339), m.UpdatedAt.Format(time.RFC3339), names)
}

// StreamStore keeps the event streams of transmitters (SsfStreamStore in Java). Every
// operation names the issuer of the transmitter it is for: a store may be shared by several
// transmitters, one per tenant, and what belongs to one must not be seen by another. The
// identifier of a stream is unique for its issuer only.
type StreamStore interface {
	// Find looks up a stream of a transmitter; nil if that transmitter has no stream with the
	// identifier, also when another transmitter has one.
	Find(ctx context.Context, issuer, streamID string) (*EventStream, error)
	// FindByReceiver are the streams a receiver has at a transmitter, oldest first.
	FindByReceiver(ctx context.Context, issuer, receiver string) ([]*EventStream, error)
	// FindAll are all streams of a transmitter, whichever receiver they belong to, oldest
	// first: what an event is published to.
	FindAll(ctx context.Context, issuer string) ([]*EventStream, error)
	// Save adds a stream, or replaces the one with its identifier at its issuer.
	Save(ctx context.Context, stream *EventStream) error
	// Delete removes a stream of a transmitter and reports whether there was one.
	Delete(ctx context.Context, issuer, streamID string) (bool, error)
	// Touch notes that the receiver of a stream was seen, and nothing else about the stream: a
	// receiver that polls is seen often, and noting it must not undo a change that is made at
	// the same moment.
	Touch(ctx context.Context, issuer, streamID string, at time.Time) error
}

// SubjectKind is what a registration of a subject with a stream says.
type SubjectKind int

const (
	// Followed: the stream gets the events of the subject. Registered when a receiver adds a
	// subject to a stream that gets nothing by default (SSF 1.0, section 8.1.3.2).
	Followed SubjectKind = iota + 1
	// Excluded: the stream does not get the events of the subject. Registered when a receiver
	// removes a subject from a stream that gets everything by default (SSF 1.0, section 7.1,
	// default_subjects).
	Excluded
)

// StreamSubjectStore keeps what receivers said about subjects on their streams (SSF 1.0,
// section 8.1.3): the registrations they make by adding and removing subjects
// (SsfStreamSubjectStore in Java). Where a stream gets the events of the subjects it follows
// only (default_subjects NONE), a receiver registers the subjects to follow, of which there may
// be thousands. Where a stream gets the events of every subject (ALL), a receiver registers
// the ones to leave out.
//
// The store is asked from the subject, not from the stream: FindStreams answers which streams
// follow or leave out a subject, in one look-up however many streams and registrations there
// are.
//
// A subject is the JSON object the receiver sent: a subject identifier (RFC 9493) or a complex
// subject. Two subjects are the same when they have the same members with the same values, in
// whatever order; an implementation that stores text has to store a canonical form
// (CanonicalSubject). Every operation names the issuer of the transmitter.
type StreamSubjectStore interface {
	// Register registers a subject with a stream. A subject has one registration with a stream
	// at most: this one takes the place of another kind, and one that is there already is not
	// registered twice.
	Register(ctx context.Context, issuer, streamID string, subject ssf.Claims, kind SubjectKind) error
	// Unregister removes the registration of a subject with a stream, of whichever kind, and
	// reports whether there was one. Its registrations with other streams stay.
	Unregister(ctx context.Context, issuer, streamID string, subject ssf.Claims) (bool, error)
	// FindStreams are the identifiers of the streams of a transmitter at least one of the
	// subjects is registered with in that way. The transmitter asks with every subject that a
	// registration may be about for it to count for an event: the subject of the event itself
	// and the less specific ones it matches. Each is compared as a whole, so that the store
	// never has to match subjects itself.
	FindStreams(ctx context.Context, issuer string, subjects []ssf.Claims, kind SubjectKind) (map[string]bool, error)
	// Clear removes all registrations of subjects with a stream, when the stream is deleted.
	Clear(ctx context.Context, issuer, streamID string) error
}

// CanonicalSubject is a subject as text that is the same for the same members with the same
// values, in whatever order they were sent: JSON with the names of every object sorted.
func CanonicalSubject(subject ssf.Claims) string {
	// encoding/json writes the keys of a map sorted
	canonical, err := json.Marshal(subject)
	if err != nil {
		return fmt.Sprint(subject)
	}
	return string(canonical)
}

// InMemoryStreamStore is a StreamStore in memory: the streams are gone with the process.
type InMemoryStreamStore struct {
	mu      sync.Mutex
	streams map[[2]string]*EventStream
	order   [][2]string
}

// NewInMemoryStreamStore is an empty store.
func NewInMemoryStreamStore() *InMemoryStreamStore {
	return &InMemoryStreamStore{streams: map[[2]string]*EventStream{}}
}

func copyOfStream(stream *EventStream) *EventStream {
	copied := *stream
	return &copied
}

// Find implements StreamStore.
func (s *InMemoryStreamStore) Find(_ context.Context, issuer, streamID string) (*EventStream, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if stream := s.streams[[2]string{issuer, streamID}]; stream != nil {
		return copyOfStream(stream), nil
	}
	return nil, nil
}

func (s *InMemoryStreamStore) filter(issuer string, keep func(*EventStream) bool) []*EventStream {
	s.mu.Lock()
	defer s.mu.Unlock()
	var found []*EventStream
	for _, key := range s.order {
		if stream := s.streams[key]; key[0] == issuer && keep(stream) {
			found = append(found, copyOfStream(stream))
		}
	}
	return found
}

// FindByReceiver implements StreamStore.
func (s *InMemoryStreamStore) FindByReceiver(_ context.Context, issuer, receiver string) ([]*EventStream, error) {
	return s.filter(issuer, func(stream *EventStream) bool { return stream.Receiver == receiver }), nil
}

// FindAll implements StreamStore.
func (s *InMemoryStreamStore) FindAll(_ context.Context, issuer string) ([]*EventStream, error) {
	return s.filter(issuer, func(*EventStream) bool { return true }), nil
}

// Save implements StreamStore.
func (s *InMemoryStreamStore) Save(_ context.Context, stream *EventStream) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := [2]string{stream.Issuer(), stream.StreamID()}
	if _, exists := s.streams[key]; !exists {
		s.order = append(s.order, key)
	}
	s.streams[key] = copyOfStream(stream)
	return nil
}

// Delete implements StreamStore.
func (s *InMemoryStreamStore) Delete(_ context.Context, issuer, streamID string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := [2]string{issuer, streamID}
	if _, exists := s.streams[key]; !exists {
		return false, nil
	}
	delete(s.streams, key)
	for index, other := range s.order {
		if other == key {
			s.order = append(s.order[:index], s.order[index+1:]...)
			break
		}
	}
	return true, nil
}

// Touch implements StreamStore.
func (s *InMemoryStreamStore) Touch(_ context.Context, issuer, streamID string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if stream := s.streams[[2]string{issuer, streamID}]; stream != nil {
		stream.Metadata = stream.Metadata.WithLastActivityAt(at)
	}
	return nil
}

// InMemoryStreamSubjectStore is a StreamSubjectStore in memory.
type InMemoryStreamSubjectStore struct {
	mu sync.Mutex
	// by issuer and canonical subject: the streams it is registered with, and how
	registrations map[[2]string]map[string]SubjectKind
}

// NewInMemoryStreamSubjectStore is an empty store.
func NewInMemoryStreamSubjectStore() *InMemoryStreamSubjectStore {
	return &InMemoryStreamSubjectStore{registrations: map[[2]string]map[string]SubjectKind{}}
}

// Register implements StreamSubjectStore.
func (s *InMemoryStreamSubjectStore) Register(_ context.Context, issuer, streamID string, subject ssf.Claims, kind SubjectKind) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := [2]string{issuer, CanonicalSubject(subject)}
	if s.registrations[key] == nil {
		s.registrations[key] = map[string]SubjectKind{}
	}
	s.registrations[key][streamID] = kind
	return nil
}

// Unregister implements StreamSubjectStore.
func (s *InMemoryStreamSubjectStore) Unregister(_ context.Context, issuer, streamID string, subject ssf.Claims) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := [2]string{issuer, CanonicalSubject(subject)}
	_, registered := s.registrations[key][streamID]
	delete(s.registrations[key], streamID)
	if len(s.registrations[key]) == 0 {
		delete(s.registrations, key)
	}
	return registered, nil
}

// FindStreams implements StreamSubjectStore.
func (s *InMemoryStreamSubjectStore) FindStreams(_ context.Context, issuer string, subjects []ssf.Claims, kind SubjectKind) (map[string]bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	found := map[string]bool{}
	for _, subject := range subjects {
		for streamID, registered := range s.registrations[[2]string{issuer, CanonicalSubject(subject)}] {
			if registered == kind {
				found[streamID] = true
			}
		}
	}
	return found, nil
}

// Clear implements StreamSubjectStore.
func (s *InMemoryStreamSubjectStore) Clear(_ context.Context, issuer, streamID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for key, streams := range s.registrations {
		if key[0] != issuer {
			continue
		}
		delete(streams, streamID)
		if len(streams) == 0 {
			delete(s.registrations, key)
		}
	}
	return nil
}

// StreamEventFilter decides whether an event about a subject is one for a stream at all
// (SsfStreamEventFilter in Java). SSF 1.0 leaves to the transmitter which subjects are
// "appropriate for the stream" (section 7.1, default_subjects), and only the application
// knows: whether the receiver of the stream may learn about this user, whether the subject
// belongs to the customer the receiver serves, whether this kind of event is meant for it.
//
// The transmitter asks for every stream that would otherwise get the event: one that is not
// disabled, delivers the event type and, by what its receiver registered, follows the subject
// or did not leave it out. A stream the filter refuses does not get the event, whatever its
// receiver registered. Events about the stream itself are not asked for. eventType is a URI.
type StreamEventFilter func(stream *EventStream, eventType string, subject *ssf.Subject) bool

// SecretContext is what a secret belongs to: the issuer of the transmitter, the name of the
// receiver of the stream and the identifier of the stream.
type SecretContext struct {
	Issuer, Receiver, StreamID string
}

// SecretStore keeps the secrets a transmitter is handed away from where it keeps its streams
// (SsfSecretStore in Java). The one secret there is so far is the authorization_header a
// receiver wants on the pushes to its stream (RFC 8935, section 2): a credential the
// transmitter has to send again and again, so it cannot keep a hash of it.
//
// A stream is stored with what Store returns in the place of the secret, a reference: the path
// of the secret in a vault, for example. The secret itself is asked for with Resolve right
// before a push, and for nothing else: a receiver that reads its stream is not shown the
// header. PlainSecrets is the default and keeps the secret as its own reference, in clear text
// with the stream.
//
// An error of Store refuses the request of the receiver, one of Resolve has the push tried
// again later, and one of Delete is logged.
type SecretStore interface {
	// Store puts a secret away and returns what is kept with the stream in its place; the same
	// reference as before if the secret of a stream is written to the same place again.
	Store(ctx context.Context, of SecretContext, secret string) (reference string, err error)
	// Resolve is the secret that Store returned the reference for.
	Resolve(ctx context.Context, of SecretContext, reference string) (secret string, err error)
	// Delete says that the secret is not needed any more: its stream was deleted, or got
	// another one under another reference.
	Delete(ctx context.Context, of SecretContext, reference string) error
}

// PlainSecrets is a SecretStore that keeps nothing: a secret is its own reference and stays
// with the stream, in clear text.
type PlainSecrets struct{}

// Store implements SecretStore.
func (PlainSecrets) Store(_ context.Context, _ SecretContext, secret string) (string, error) {
	return secret, nil
}

// Resolve implements SecretStore.
func (PlainSecrets) Resolve(_ context.Context, _ SecretContext, reference string) (string, error) {
	return reference, nil
}

// Delete implements SecretStore.
func (PlainSecrets) Delete(context.Context, SecretContext, string) error { return nil }

// PushEndpointPolicy says whether a transmitter is willing to push to the endpoint_url a
// receiver names for its stream (RFC 8935, section 2); SsfPushEndpointPolicy in Java. The
// receiver chooses that URL and the transmitter calls it, from where the transmitter runs:
// without a rule a receiver can make it call whatever it can reach.
//
// It returns "" if the transmitter pushes there; otherwise why not, which the receiver is told
// with invalid_request, so it should give nothing away. endpoint is an absolute URL with a host
// and without a fragment, which is checked before.
//
// It is asked when a stream is created and when its delivery is changed, so it should answer
// quickly, and again right before every push: a host name may lead somewhere else than it did
// when the stream was created, and the rules may have changed. A SET for an endpoint that is
// refused then is given up, where whoever operates the transmitter finds it.
type PushEndpointPolicy func(ctx context.Context, endpoint *url.URL, of PushEndpointContext) (refusal string)

// PushEndpointContext is whose push endpoint a PushEndpointPolicy is asked about.
type PushEndpointContext struct {
	// Settings are the settings of the transmitter.
	Settings Settings
	// Receiver is the name of the receiver the stream is of.
	Receiver string
	// Registration is what the transmitter knows of the receiver, nil for one that is not
	// registered.
	Registration *ReceiverRegistration
}

// And is a policy that allows what both allow, and refuses with the reason of the first that
// refuses.
func (p PushEndpointPolicy) And(next PushEndpointPolicy) PushEndpointPolicy {
	return func(ctx context.Context, endpoint *url.URL, of PushEndpointContext) string {
		if refusal := p(ctx, endpoint, of); refusal != "" {
			return refusal
		}
		return next(ctx, endpoint, of)
	}
}

// StandardPushEndpointPolicy is the rule of the library: no user information, nothing but
// https (RFC 8935, section 5.1), unless the settings name http URLs the transmitter pushes to
// (Settings.AllowsPushEndpoint), and of those URLs the ones the registration of the receiver
// allows (ReceiverRegistration.AllowsPushEndpoint), which is every one if it names none.
func StandardPushEndpointPolicy() PushEndpointPolicy {
	return func(_ context.Context, endpoint *url.URL, of PushEndpointContext) string {
		if ssf.HasUserInfo(endpoint) {
			// nothing of SSF needs it, RFC 9110, section 4.2.4 deprecates it, and a password
			// in a URL ends up where URLs do: in the stream that is stored, and in a log
			return "delivery.endpoint_url must not have user information"
		}
		if !of.Settings.AllowsPushEndpoint(endpoint) {
			return "delivery.endpoint_url must be an https URL"
		}
		// of all the places it could push to, the ones this receiver may name
		if of.Registration != nil && !of.Registration.AllowsPushEndpoint(endpoint) {
			return "delivery.endpoint_url is not one this receiver may use"
		}
		return ""
	}
}

// PublicAddressesOnly is a rule that keeps the transmitter from calling into its own network:
// it refuses an endpoint whose host is, or leads to, an address that is not a public one. Not
// part of StandardPushEndpointPolicy, as a transmitter may well push to receivers next to it;
// an application adds it with StandardPushEndpointPolicy().And(PublicAddressesOnly(nil)).
//
// Refused are the loopback addresses, the private ones (RFC 1918, and the unique local
// addresses of IPv6, RFC 4193), the link-local ones (RFC 3927 and RFC 4291, where the metadata
// services of cloud providers are), the shared address space of RFC 6598, "this network" (RFC
// 1122, section 3.2.1.3), the unspecified address and multicast addresses. A host with several
// addresses is refused if one of them is.
//
// A host that cannot be looked up is not refused: there is nothing to call, and the push fails
// by itself. The transmitter asks again before every push, so a name that leads elsewhere
// later is refused then. What is left open is a name that changes between that look and the
// connection, which looks the name up once more.
//
// resolver gives the addresses of a host, none if it has none; nil for the resolver of the
// system.
func PublicAddressesOnly(resolver func(ctx context.Context, host string) []net.IP) PushEndpointPolicy {
	if resolver == nil {
		resolver = func(ctx context.Context, host string) []net.IP {
			addresses, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil
			}
			ips := make([]net.IP, 0, len(addresses))
			for _, address := range addresses {
				ips = append(ips, address.IP)
			}
			return ips
		}
	}
	return func(ctx context.Context, endpoint *url.URL, _ PushEndpointContext) string {
		host := endpoint.Hostname()
		addresses := []net.IP{net.ParseIP(host)}
		if addresses[0] == nil {
			addresses = resolver(ctx, host)
		}
		for _, address := range addresses {
			if !isPublicAddress(address) {
				return "delivery.endpoint_url must not lead into a private network"
			}
		}
		return ""
	}
}

func isPublicAddress(address net.IP) bool {
	if address.IsUnspecified() || address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() ||
		address.IsPrivate() || address.IsMulticast() {
		return false
	}
	if v4 := address.To4(); v4 != nil {
		// 0.0.0.0/8 is "this network", 100.64.0.0/10 the shared address space
		return v4[0] != 0 && (v4[0] != 100 || v4[1]&0xc0 != 64)
	}
	return true
}

// Lock is a lock that the instances of an application share, for what only one of them may do
// at a time (SsfTransmitterLock in Java): claiming entries of the outbox, so that two drainers
// of the same entries do not claim at the same instant, and changing the streams of a
// transmitter, so that the rules that hold across the streams of a receiver, how many it has
// and which event types each delivers, are checked against streams nobody else is changing.
//
// Where several nodes work on one database the lock has to be the database's or the cluster's:
// a row with a lease, an advisory lock, or the scheduler lock an application has already.
// LocalLock is for one process.
type Lock interface {
	// TryAcquire takes the lock if nobody has it and reports whether the caller has it now.
	// name is what is locked, holder who asks (the same holder may take a lock again that it
	// has), lease after how long the lock is free again whatever became of its holder.
	TryAcquire(ctx context.Context, name, holder string, lease time.Duration) (bool, error)
	// Release gives the lock back, if the holder still has it.
	Release(ctx context.Context, name, holder string) error
}

// StreamsLockName is the name of the lock the streams of the transmitter with the issuer are
// changed under.
func StreamsLockName(issuer string) string { return "easyssf-streams:" + issuer }

type localLock struct {
	mu      sync.Mutex
	holders map[string]string
}

var processLock = &localLock{holders: map[string]string{}}

// LocalLock is a lock within one process, which is all a transmitter that keeps its state in
// memory needs: one for all that ask, as they may share a store.
func LocalLock() Lock { return processLock }

func (l *localLock) TryAcquire(_ context.Context, name, holder string, _ time.Duration) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if current, held := l.holders[name]; held {
		return current == holder, nil
	}
	l.holders[name] = holder
	return true, nil
}

func (l *localLock) Release(_ context.Context, name, holder string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.holders[name] == holder {
		delete(l.holders, name)
	}
	return nil
}

// statusOf is the status of a stream as a value.
func statusOf(streamID string, state ssf.StreamState, reason string) ssf.StreamStatus {
	return ssf.StreamStatus{StreamID: streamID, Status: state.String(), Reason: strings.TrimSpace(reason)}
}
