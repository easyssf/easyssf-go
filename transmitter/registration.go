package transmitter

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/ssf/eventtypes"
)

// ReceiverRegistration is what a transmitter knows of one of its receivers apart from its
// streams: who it is and what it may have (SsfReceiverRegistration in Java). A receiver need
// not be registered; one that is not gets what the transmitter offers to everybody.
//
// A registration is the transmitter's, not the receiver's: the receiver cannot read or change
// it through the stream management API, where it shows only in what a stream configuration
// says the stream can deliver.
//
// Start from NewReceiverRegistration: the zero value of Access is no access at all.
type ReceiverRegistration struct {
	// Name is the name of the receiver at its transmitter: what the ReceiverAuthenticator
	// calls it, and what its streams are kept under.
	Name string
	// ClientID is the OAuth 2.0 client the receiver is, if it is known as one: the client its
	// access tokens are issued to. "" if it is known in another way.
	ClientID string
	// Description says what the receiver is, for whoever operates the transmitter.
	Description string
	// Audience are the audiences of the SETs for the receiver, the aud of its streams; empty
	// for the ones the transmitter gives every receiver.
	Audience []string
	// Events are the event types the receiver may get, as URIs or aliases, or the name of an
	// event family for all its event types (eventtypes.ResolveAll); nil if it may get
	// all the transmitter supports. An empty list that is not nil is no events at all.
	Events []string
	// DeliveryMethods are the delivery methods the receiver may ask for; nil if it may ask for
	// all the transmitter offers.
	DeliveryMethods []ssf.DeliveryMethod
	// Access is the most the receiver may do, whatever its credentials allow; AccessManage
	// with NewReceiverRegistration.
	Access ReceiverAccess
	// PushEndpointPatterns say where the transmitter may push the SETs of the receiver, in
	// the form of Settings.InsecurePushEndpointPatterns: a URL the push endpoint of a stream
	// has to be exactly, or such a URL followed by *, which it has to begin with. Empty if it
	// may push wherever the receiver says. Whether the transmitter pushes without TLS at all
	// is not the receiver's to say: an http pattern counts where the settings of the
	// transmitter allow such URLs.
	PushEndpointPatterns []string
	// Profile is the version of the protocol the receiver speaks, SSF 1.0 by default. A
	// receiver of ssf.ProfileSSECAEP, the drafts before SSF 1.0, may name its delivery method
	// as the drafts did and gets its SETs in their shape, at a transmitter that speaks that
	// profile as well (Settings.Profiles).
	Profile ssf.Profile
	// MinVerificationInterval is how long this receiver has to wait between two verification
	// requests for a stream (min_verification_interval, SSF 1.0, section 8.1.1), in place of
	// what the transmitter says for all receivers; 0 for no limit, nil if the interval of the
	// transmitter holds.
	MinVerificationInterval *time.Duration
	// InactivityTimeout is after how long without activity of this receiver its stream is
	// paused, disabled or deleted (inactivity_timeout, SSF 1.0, section 8.1.1), in place of
	// what the transmitter says for all receivers: a second at least, 0 for never, nil if the
	// timeout of the transmitter holds. What becomes of the stream then is the transmitter's
	// to say for all of them.
	InactivityTimeout *time.Duration
	// DefaultStreamStatus is the status a stream of this receiver has when it was created; ""
	// for enabled, so that it delivers from the start. Paused for a receiver whose stream is
	// looked at before it is delivered to, which keeps what is published meanwhile, or
	// disabled, which does not (SSF 1.0, section 8.1.2). The application enables such a
	// stream (StreamService.SetStatus); the receiver reads the status at the status endpoint
	// and may change it as well.
	DefaultStreamStatus ssf.StreamState
	// VerifyStreamAfterCreation says whether a stream of this receiver gets a verification
	// event when it was created, without the receiver asking for one (SSF 1.0, section
	// 8.1.4), in place of what the transmitter says for all receivers; nil if the setting of
	// the transmitter holds.
	VerifyStreamAfterCreation *bool
	// VerificationRegardlessOfStatus says whether a stream of this receiver gets a
	// verification event whatever its status, paused or disabled included. It does not unless
	// this says so: SSF 1.0, section 8.1.2 has a paused or disabled stream transmit nothing
	// and exempts no event, which is how the conformance suite of the OpenID Foundation reads
	// it. A paused stream keeps the verification event for when it is enabled, and a disabled
	// one gets none. With true a receiver that asks whether its stream delivers gets an
	// answer for a paused and a disabled stream too, going by section 8.1.4, which lets a
	// transmitter send a verification event at any time; Keycloak does so. It is something a
	// transmitter and a receiver agree on before the receiver creates its stream, which is
	// why it is said here and not for all receivers of a transmitter.
	VerificationRegardlessOfStatus bool
	// TracePropagation says whether the pushes to this receiver carry the trace context of
	// the transmitter (traceparent), so that the receiver continues the trace of the event. It
	// tells the receiver the trace identifiers of the transmitter, which is why the two sides
	// agree on it; nothing is sent by a transmitter that is not traced (Options.Observations).
	TracePropagation bool
	// Attributes are what the application keeps with the receiver: a tenant, a contact, a
	// plan. The transmitter does not look at it.
	Attributes map[string]any
}

// NewReceiverRegistration is the registration of a receiver that may do everything and get
// everything the transmitter has, to be limited by its fields.
func NewReceiverRegistration(name string) *ReceiverRegistration {
	return &ReceiverRegistration{Name: name, Access: AccessManage}
}

// Validate reports what is wrong with the registration.
func (r *ReceiverRegistration) Validate() error {
	if strings.TrimSpace(r.Name) == "" {
		return errors.New("name must not be empty")
	}
	if r.Access < AccessNone || r.Access > AccessManage {
		return errors.New("access must be none, read or manage")
	}
	if err := ValidatePushEndpointPatterns(r.PushEndpointPatterns); err != nil {
		return err
	}
	if _, err := eventtypes.ResolveAll(r.Events); err != nil {
		return fmt.Errorf("the events a receiver may get: %w", err)
	}
	if r.MinVerificationInterval != nil && *r.MinVerificationInterval < 0 {
		return errors.New("MinVerificationInterval must not be negative")
	}
	if timeout := r.InactivityTimeout; timeout != nil && (*timeout < 0 || (*timeout > 0 && *timeout < time.Second)) {
		return errors.New("InactivityTimeout must be a second at least, or zero for never")
	}
	if r.DefaultStreamStatus != "" && ssf.StreamStateFrom(string(r.DefaultStreamStatus)) == "" {
		return fmt.Errorf("DefaultStreamStatus must be enabled, paused or disabled")
	}
	for _, method := range r.DeliveryMethods {
		if method != ssf.Push && method != ssf.Poll {
			return errors.New("DeliveryMethods must be push or poll")
		}
	}
	return nil
}

// Normalized is a copy of the registration as a store keeps it: the event types as URIs, each
// once, and nothing shared with what it was made from. It fails for a registration that is
// not valid.
func (r *ReceiverRegistration) Normalized() (*ReceiverRegistration, error) {
	if r == nil {
		return nil, errors.New("registration must not be nil")
	}
	if err := r.Validate(); err != nil {
		return nil, err
	}
	copied := *r
	copied.ClientID = strings.TrimSpace(r.ClientID)
	copied.Audience = append([]string(nil), r.Audience...)
	copied.PushEndpointPatterns = append([]string(nil), r.PushEndpointPatterns...)
	if r.Events != nil {
		// an alias, a URI, or the name of an event family for all its event types
		copied.Events = listedEventTypes(r.Events)
	}
	if r.DeliveryMethods != nil {
		copied.DeliveryMethods = make([]ssf.DeliveryMethod, 0, len(r.DeliveryMethods))
		for _, method := range []ssf.DeliveryMethod{ssf.Push, ssf.Poll} {
			for _, allowed := range r.DeliveryMethods {
				if allowed == method {
					copied.DeliveryMethods = append(copied.DeliveryMethods, method)
					break
				}
			}
		}
	}
	if r.MinVerificationInterval != nil {
		copied.MinVerificationInterval = new(*r.MinVerificationInterval)
	}
	if r.InactivityTimeout != nil {
		copied.InactivityTimeout = new(*r.InactivityTimeout)
	}
	if r.VerifyStreamAfterCreation != nil {
		copied.VerifyStreamAfterCreation = new(*r.VerifyStreamAfterCreation)
	}
	if r.Attributes != nil {
		copied.Attributes = make(map[string]any, len(r.Attributes))
		for name, value := range r.Attributes {
			copied.Attributes[name] = value
		}
	}
	return &copied, nil
}

// AllowsPushEndpoint reports whether the transmitter may push the SETs of this receiver to
// the URL: the endpoint_url of a stream is chosen by the receiver (RFC 8935, section 2), and
// a receiver whose credentials are in the wrong hands would have the events of its stream
// sent anywhere, or the transmitter call whatever it can reach. It fits one of the patterns,
// or there are none.
func (r *ReceiverRegistration) AllowsPushEndpoint(endpoint *url.URL) bool {
	if len(r.PushEndpointPatterns) == 0 {
		return true
	}
	return MatchesPushEndpointPattern(r.PushEndpointPatterns, endpoint)
}

// EventsOutOf are the event types the streams of this receiver can deliver, of the ones the
// transmitter supports and in their order: the events_supported of its stream configurations
// (SSF 1.0, section 8.1.1).
func (r *ReceiverRegistration) EventsOutOf(supported []string) []string {
	if r.Events == nil {
		return supported
	}
	allowed := listedEventTypes(r.Events)
	events := make([]string, 0, len(supported))
	for _, event := range supported {
		if oneOf(allowed, event) {
			events = append(events, event)
		}
	}
	return events
}

// DeliveryMethodsOutOf are the delivery methods this receiver may ask for, of the ones the
// transmitter offers.
func (r *ReceiverRegistration) DeliveryMethodsOutOf(offered []ssf.DeliveryMethod) []ssf.DeliveryMethod {
	if r.DeliveryMethods == nil {
		return offered
	}
	methods := make([]ssf.DeliveryMethod, 0, len(offered))
	for _, method := range offered {
		for _, allowed := range r.DeliveryMethods {
			if allowed == method {
				methods = append(methods, method)
				break
			}
		}
	}
	return methods
}

// ErrReceiverClientTaken says that another receiver of the transmitter is the client of a
// registration already; errors.Is finds it in what ReceiverRegistrationStore.Save returns.
var ErrReceiverClientTaken = errors.New("the client is another receiver already")

// ReceiverClientTaken is the error of a store for a client that is another receiver already.
func ReceiverClientTaken(clientID, receiver string) error {
	return fmt.Errorf("the client %s is the receiver %s already: %w", clientID, receiver, ErrReceiverClientTaken)
}

// ReceiverRegistrationStore is where the registrations of receivers are kept, for one
// transmitter or for several: every operation names the issuer of the transmitter, and the
// name of a receiver and the identifier of a client are unique for that transmitter only
// (SsfReceiverRegistrationStore in Java).
//
// It is asked from two sides. What authenticates a request asks with what the credentials say,
// the client an access token was issued to for example, and learns which receiver that is.
// The transmitter asks with the name of the receiver, and learns what its streams may have.
type ReceiverRegistrationStore interface {
	// FindByName is the registration of the receiver, nil if it has none.
	FindByName(ctx context.Context, issuer, name string) (*ReceiverRegistration, error)
	// FindByClientID is the registration of the receiver that is this OAuth 2.0 client, nil
	// if none is.
	FindByClientID(ctx context.Context, issuer, clientID string) (*ReceiverRegistration, error)
	// FindAll are the registrations of the receivers of a transmitter, by name.
	FindAll(ctx context.Context, issuer string) ([]*ReceiverRegistration, error)
	// Save adds a registration, or replaces the one of that name. It fails with
	// ErrReceiverClientTaken if another receiver of the transmitter is the client of this
	// registration already, and for a registration that is not valid.
	Save(ctx context.Context, issuer string, registration *ReceiverRegistration) error
	// Delete removes a registration and reports whether there was one. The streams of the
	// receiver stay: it is a receiver as every one that is not registered from then on.
	Delete(ctx context.Context, issuer, name string) (bool, error)
}

// InMemoryReceiverRegistrationStore is a ReceiverRegistrationStore that keeps the
// registrations in memory.
type InMemoryReceiverRegistrationStore struct {
	mu sync.Mutex
	// by issuer, then by the name of the receiver
	registrations map[string]map[string]*ReceiverRegistration
}

// NewInMemoryReceiverRegistrationStore is a store without registrations.
func NewInMemoryReceiverRegistrationStore() *InMemoryReceiverRegistrationStore {
	return &InMemoryReceiverRegistrationStore{registrations: map[string]map[string]*ReceiverRegistration{}}
}

func handedOut(registration *ReceiverRegistration) *ReceiverRegistration {
	if registration == nil {
		return nil
	}
	// what is kept is valid
	copied, _ := registration.Normalized()
	return copied
}

// FindByName implements ReceiverRegistrationStore.
func (s *InMemoryReceiverRegistrationStore) FindByName(_ context.Context, issuer, name string) (*ReceiverRegistration, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return handedOut(s.registrations[issuer][name]), nil
}

// FindByClientID implements ReceiverRegistrationStore.
func (s *InMemoryReceiverRegistrationStore) FindByClientID(_ context.Context, issuer, clientID string) (*ReceiverRegistration, error) {
	if clientID == "" {
		return nil, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, registration := range s.registrations[issuer] {
		if registration.ClientID == clientID {
			return handedOut(registration), nil
		}
	}
	return nil, nil
}

// FindAll implements ReceiverRegistrationStore.
func (s *InMemoryReceiverRegistrationStore) FindAll(_ context.Context, issuer string) ([]*ReceiverRegistration, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	all := make([]*ReceiverRegistration, 0, len(s.registrations[issuer]))
	for _, registration := range s.registrations[issuer] {
		all = append(all, handedOut(registration))
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Name < all[j].Name })
	return all, nil
}

// Save implements ReceiverRegistrationStore.
func (s *InMemoryReceiverRegistrationStore) Save(_ context.Context, issuer string, registration *ReceiverRegistration) error {
	if strings.TrimSpace(issuer) == "" {
		return errors.New("issuer must not be empty")
	}
	kept, err := registration.Normalized()
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ofIssuer := s.registrations[issuer]
	if ofIssuer == nil {
		ofIssuer = map[string]*ReceiverRegistration{}
		s.registrations[issuer] = ofIssuer
	}
	if kept.ClientID != "" {
		for _, other := range ofIssuer {
			if other.Name != kept.Name && other.ClientID == kept.ClientID {
				return ReceiverClientTaken(kept.ClientID, other.Name)
			}
		}
	}
	ofIssuer[kept.Name] = kept
	return nil
}

// Delete implements ReceiverRegistrationStore.
func (s *InMemoryReceiverRegistrationStore) Delete(_ context.Context, issuer, name string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, found := s.registrations[issuer][name]
	delete(s.registrations[issuer], name)
	return found, nil
}
