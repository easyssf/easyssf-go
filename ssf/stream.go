package ssf

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/easyssf/easyssf-go/ssf/eventtypes"
)

// StreamConfiguration is the configuration of an event stream (SSF 1.0, section 8.1.1) as a
// transmitter returns it: what the transmitter supplies (stream_id, iss, aud, events_supported,
// events_delivered, ...) together with what the receiver asked for, see Request.
//
// A receiver reads one with NewStreamConfiguration, leniently. A transmitter builds one from
// the StreamRequest of the receiver with NewStreamConfigurationBuilder.
type StreamConfiguration struct {
	claims Claims
}

// NewStreamConfiguration is a stream configuration with the given members, as a transmitter
// sent them. Nothing is checked: a member that is missing or of another type reads as absent.
func NewStreamConfiguration(claims Claims) *StreamConfiguration {
	if claims == nil {
		claims = Claims{}
	}
	return &StreamConfiguration{claims: claims}
}

// PushStream is what a receiver asks of a stream the transmitter pushes events to.
//
// Deprecated: use PushRequest: what a receiver asks for is a StreamRequest. Kept for code
// written for 0.9.0 and removed in a release after 0.10.0.
func PushStream(endpointURL *url.URL, authorizationHeader string, eventsRequested []string, description string) *StreamConfiguration {
	return &StreamConfiguration{claims: PushRequest(endpointURL, authorizationHeader, eventsRequested, description).Claims()}
}

// PollStream is what a receiver asks of a stream it polls events from.
//
// Deprecated: use PollRequest: what a receiver asks for is a StreamRequest. Kept for code
// written for 0.9.0 and removed in a release after 0.10.0.
func PollStream(eventsRequested []string, description string) *StreamConfiguration {
	return &StreamConfiguration{claims: PollRequest(eventsRequested, description).Claims()}
}

// Claims are the members of the stream configuration.
func (s *StreamConfiguration) Claims() Claims { return s.claims }

// StreamID is the stream_id, "" if the transmitter has not assigned one.
func (s *StreamConfiguration) StreamID() string { return StringMember(s.claims, "stream_id") }

// Issuer is the iss, the issuer of the SETs of this stream.
func (s *StreamConfiguration) Issuer() string { return StringMember(s.claims, "iss") }

// Audience is the audiences of the SETs of this stream, empty if unknown.
func (s *StreamConfiguration) Audience() []string { return Audiences(s.claims["aud"]) }

// EventsSupported are the events_supported of the transmitter.
func (s *StreamConfiguration) EventsSupported() []string {
	return Strings(s.claims["events_supported"])
}

// EventsRequested are the events_requested by the receiver.
func (s *StreamConfiguration) EventsRequested() []string {
	return Strings(s.claims["events_requested"])
}

// EventsDelivered are the events_delivered on this stream.
func (s *StreamConfiguration) EventsDelivered() []string {
	return Strings(s.claims["events_delivered"])
}

// Description is the description.
func (s *StreamConfiguration) Description() string { return StringMember(s.claims, "description") }

// Delivery is how the SETs are delivered, nil if the configuration does not say.
func (s *StreamConfiguration) Delivery() *StreamDelivery {
	return StreamDeliveryFrom(s.claims["delivery"])
}

// DeliveryMethodURI is the identifier of the delivery method, see DeliveryMethod.URI.
func (s *StreamConfiguration) DeliveryMethodURI() string {
	return StringMember(ObjectMember(s.claims, "delivery"), "method")
}

// DeliveryEndpointURL is the push endpoint of the receiver or the poll endpoint of the
// transmitter, nil if absent or malformed.
func (s *StreamConfiguration) DeliveryEndpointURL() *url.URL {
	return URLMember(ObjectMember(s.claims, "delivery"), "endpoint_url")
}

// MinVerificationInterval is how long a receiver has to wait between two verification requests
// (min_verification_interval, in seconds); ok is false if the transmitter does not say.
func (s *StreamConfiguration) MinVerificationInterval() (interval time.Duration, ok bool) {
	return s.seconds("min_verification_interval")
}

// InactivityTimeout is after how long without activity of the receiver the transmitter may
// pause, disable or delete the stream (inactivity_timeout, in seconds); ok is false if the
// transmitter does not say.
func (s *StreamConfiguration) InactivityTimeout() (timeout time.Duration, ok bool) {
	return s.seconds("inactivity_timeout")
}

func (s *StreamConfiguration) seconds(name string) (time.Duration, bool) {
	seconds, ok := Int64(s.claims[name])
	if !ok || seconds < 0 {
		return 0, false
	}
	return time.Duration(seconds) * time.Second, true
}

// Request is the part of this configuration a receiver supplied.
func (s *StreamConfiguration) Request() *StreamRequest { return StreamRequestFrom(s.claims) }

// Satisfies reports whether this stream is what the receiver asks for, so that there is nothing
// to update: the SETs go the same way (StreamDelivery.HasSameTargetAs), the same events are
// requested and the transmitter is known to send the Authorization header the receiver expects.
// A transmitter that does not return the header, as it is a secret, leaves that open, and the
// stream does not satisfy a request that names one: a header that was changed since the stream
// was created would otherwise never reach the transmitter. The same holds for the additional
// properties of the request and of its delivery: each has to be there with the value that is
// asked for, and a transmitter that does not return one leaves the stream unsatisfied. The
// description is not compared, and neither is what the request does not name.
func (s *StreamConfiguration) Satisfies(request *StreamRequest) bool {
	if request == nil {
		return true
	}
	if requested := request.Delivery(); requested != nil {
		delivery := s.Delivery()
		if !requested.HasSameTargetAs(delivery) {
			return false
		}
		// a secret: compared without saying how much of it is the same by the time it takes
		if header := requested.AuthorizationHeader(); header != "" &&
			subtle.ConstantTimeCompare([]byte(header), []byte(delivery.AuthorizationHeader())) != 1 {
			return false
		}
		if !holds(ObjectMember(s.claims, "delivery"), requested.AdditionalProperties()) {
			return false
		}
	}
	if !holds(s.claims, request.AdditionalProperties()) {
		return false
	}
	if events, named := request.EventsRequested(); named {
		return sameEventTypes(events, s.EventsRequested())
	}
	return true
}

// MismatchOfTransmitterSupplied compares the members a transmitter supplies that the given
// claims hold with the ones of this configuration: iss, aud, events_supported and
// events_delivered. A receiver may send them back with an update or replace, but they have to
// match (SSF 1.0, sections 8.1.1.3 and 8.1.1.4). It returns the name of the first member that
// does not match, "" if all do.
func (s *StreamConfiguration) MismatchOfTransmitterSupplied(claims Claims) string {
	other := NewStreamConfiguration(claims)
	has := func(name string) bool { _, ok := claims[name]; return ok }
	switch {
	case has("iss") && s.Issuer() != other.Issuer():
		return "iss"
	case has("aud") && !sameStrings(s.Audience(), other.Audience()):
		return "aud"
	case has("events_supported") && !sameStrings(s.EventsSupported(), other.EventsSupported()):
		return "events_supported"
	case has("events_delivered") && !sameStrings(s.EventsDelivered(), other.EventsDelivered()):
		return "events_delivered"
	}
	return ""
}

// String is the configuration for a log, without the Authorization header of the delivery,
// which is a secret.
func (s *StreamConfiguration) String() string {
	return fmt.Sprintf("StreamConfiguration[streamId=%s, issuer=%s, audience=%v, delivery=%v, eventsDelivered=%v]",
		s.StreamID(), s.Issuer(), s.Audience(), s.Delivery(), s.EventsDelivered())
}

// StreamConfigurationBuilder builds the configuration of a stream from the request of a
// receiver and what the transmitter supplies.
//
//	configuration, err := ssf.NewStreamConfigurationBuilder(request).
//		StreamID("f67e39a0a4d34d56b3aa1bc4cff0069f").
//		Issuer("https://idp.example").
//		Audience("https://app.example").
//		EventsSupported(eventtypes.Deliverable()...).
//		Build()
type StreamConfigurationBuilder struct {
	request                 *StreamRequest
	streamID                string
	issuer                  string
	audience                []string
	eventsSupported         []string
	eventsDelivered         []string
	eventsDeliveredSet      bool
	delivery                *StreamDelivery
	minVerificationInterval *time.Duration
	inactivityTimeout       *time.Duration
}

// NewStreamConfigurationBuilder starts the configuration of a stream a transmitter creates or
// changes for the request of a receiver, what the receiver supplied; nil is a request that
// names nothing.
func NewStreamConfigurationBuilder(request *StreamRequest) *StreamConfigurationBuilder {
	if request == nil {
		request = &StreamRequest{}
	}
	delivery := request.Delivery()
	if delivery == nil {
		delivery = PollDelivery()
	}
	return &StreamConfigurationBuilder{request: request, delivery: delivery}
}

// StreamID sets the stream_id.
func (b *StreamConfigurationBuilder) StreamID(streamID string) *StreamConfigurationBuilder {
	b.streamID = streamID
	return b
}

// Issuer sets iss, the issuer of the transmitter.
func (b *StreamConfigurationBuilder) Issuer(issuer string) *StreamConfigurationBuilder {
	b.issuer = issuer
	return b
}

// Audience sets aud, the audiences of the SETs of the stream.
func (b *StreamConfigurationBuilder) Audience(audience ...string) *StreamConfigurationBuilder {
	b.audience = append([]string(nil), audience...)
	return b
}

// EventsSupported sets events_supported, the event types the transmitter can send (alias or
// URI).
func (b *StreamConfigurationBuilder) EventsSupported(eventsSupported ...string) *StreamConfigurationBuilder {
	b.eventsSupported = resolveDistinct(eventsSupported)
	return b
}

// EventsDelivered sets events_delivered, the event types the stream delivers (alias or URI). By
// default those of the requested ones the transmitter supports, and all it supports for a
// request that names none.
func (b *StreamConfigurationBuilder) EventsDelivered(eventsDelivered ...string) *StreamConfigurationBuilder {
	b.eventsDelivered = resolveDistinct(eventsDelivered)
	b.eventsDeliveredSet = true
	return b
}

// Delivery sets the delivery of the stream, in place of the one the receiver asked for: with
// the poll endpoint of the transmitter. By default what the receiver asked for, polling if it
// did not say; nil is that default.
func (b *StreamConfigurationBuilder) Delivery(delivery *StreamDelivery) *StreamConfigurationBuilder {
	if delivery == nil {
		delivery = b.request.Delivery()
	}
	if delivery == nil {
		delivery = PollDelivery()
	}
	b.delivery = delivery
	return b
}

// MinVerificationInterval sets min_verification_interval, written in seconds.
func (b *StreamConfigurationBuilder) MinVerificationInterval(interval time.Duration) *StreamConfigurationBuilder {
	b.minVerificationInterval = &interval
	return b
}

// InactivityTimeout sets inactivity_timeout, written in seconds.
func (b *StreamConfigurationBuilder) InactivityTimeout(timeout time.Duration) *StreamConfigurationBuilder {
	b.inactivityTimeout = &timeout
	return b
}

// Build returns the configuration as the transmitter returns it; an error if the stream id or
// the issuer is empty. The Authorization header of a push delivery is a secret of the receiver
// and left out; the transmitter keeps it with the request.
func (b *StreamConfigurationBuilder) Build() (*StreamConfiguration, error) {
	if b.streamID == "" {
		return nil, errors.New("streamID must not be empty")
	}
	if b.issuer == "" {
		return nil, errors.New("issuer must not be empty")
	}
	requested, named := b.request.EventsRequested()
	delivered := b.eventsDelivered
	if !b.eventsDeliveredSet {
		delivered = b.eventsSupported
		if named {
			delivered = nil
			for _, eventType := range requested {
				if contains(b.eventsSupported, eventType) {
					delivered = append(delivered, eventType)
				}
			}
		}
	}
	claims := Claims{
		"stream_id":        b.streamID,
		"iss":              b.issuer,
		"aud":              anyStrings(b.audience),
		"delivery":         b.delivery.WithoutAuthorizationHeader().Claims(),
		"events_supported": anyStrings(b.eventsSupported),
		"events_delivered": anyStrings(delivered),
	}
	if named {
		claims["events_requested"] = anyStrings(requested)
	}
	if description, named := b.request.Description(); named {
		claims["description"] = description
	}
	if b.minVerificationInterval != nil {
		claims["min_verification_interval"] = int64(*b.minVerificationInterval / time.Second)
	}
	if b.inactivityTimeout != nil {
		claims["inactivity_timeout"] = int64(*b.inactivityTimeout / time.Second)
	}
	return &StreamConfiguration{claims: claims}, nil
}

// MustBuild returns the configuration; it panics where Build returns an error. For tests and
// programs whose streams are fixed.
func (b *StreamConfigurationBuilder) MustBuild() *StreamConfiguration {
	configuration, err := b.Build()
	if err != nil {
		panic(err)
	}
	return configuration
}

// StreamRequestError says that what a receiver supplied for a stream cannot be read: a member
// is missing or of the wrong type, or is none a request may name. A transmitter answers with
// 400 Bad Request (SSF 1.0, section 8.1.1.1).
type StreamRequestError struct {
	// Member is the member that is wrong, delivery.endpoint_url for instance.
	Member string
	// Message is what is wrong with it.
	Message string
}

// Error is the member and what is wrong with it.
func (e *StreamRequestError) Error() string { return e.Member + " " + e.Message }

// knownStreamProperties are the members of a stream configuration the specification defines
// (SSF 1.0, section 8.1.1), which are no additional properties.
var knownStreamProperties = []string{"stream_id", "iss", "aud", "events_supported", "events_requested",
	"events_delivered", "delivery", "min_verification_interval", "inactivity_timeout", "description"}

var knownDeliveryProperties = []string{"method", "endpoint_url", "authorization_header"}

// StreamRequest is what a receiver supplies for an event stream (SSF 1.0, section 8.1.1, the
// members marked Receiver-Supplied): how the SETs are delivered, which events it asks for and a
// description. It is the body of a request to create (section 8.1.1.1), update (section
// 8.1.1.3) or replace (section 8.1.1.4) a stream; the transmitter answers with a
// StreamConfiguration.
//
// Every member is optional, and one that is not named is not the same as an empty one: an update
// changes only what it names. Immutable; build one with PushRequest, PollRequest or
// NewStreamRequestBuilder.
type StreamRequest struct {
	delivery        *StreamDelivery
	eventsRequested []string
	eventsNamed     bool
	description     string
	descriptionSet  bool
	properties      Claims
}

// PushRequest asks for a stream the transmitter pushes events to. endpointURL is the push
// endpoint of the receiver as the transmitter reaches it, authorizationHeader the Authorization
// header the transmitter has to send ("" for none), eventsRequested the requested event types
// (alias or URI, or the name of an event family for all its event types, see
// eventtypes.ResolveAll), description describes the stream ("" for none). A family without
// event types that are known by name asks for none: NewStreamRequestBuilder says so with an
// error.
func PushRequest(endpointURL *url.URL, authorizationHeader string, eventsRequested []string, description string) *StreamRequest {
	return factoryRequest(PushDelivery(endpointURL).WithAuthorizationHeader(authorizationHeader), eventsRequested, description)
}

// PollRequest asks for a stream the receiver polls events from. eventsRequested are the
// requested event types (alias or URI, or the name of an event family, as for PushRequest),
// description describes the stream ("" for none).
func PollRequest(eventsRequested []string, description string) *StreamRequest {
	return factoryRequest(PollDelivery(), eventsRequested, description)
}

func factoryRequest(delivery *StreamDelivery, eventsRequested []string, description string) *StreamRequest {
	return &StreamRequest{
		delivery:        delivery,
		eventsRequested: resolveListed(eventsRequested),
		eventsNamed:     true,
		description:     description,
		descriptionSet:  description != "",
	}
}

// ParseStreamRequest reads what a receiver sent, strictly: for a transmitter, which has to
// refuse what it cannot read. Members a receiver does not supply (stream_id, iss, ...) are not
// looked at, and neither are members the specification does not define. The error is a
// *StreamRequestError that names the member of the wrong type, see ParseStreamDelivery for the
// delivery.
func ParseStreamRequest(claims Claims) (*StreamRequest, error) {
	request := &StreamRequest{}
	if value := claims["delivery"]; value != nil {
		delivery, err := ParseStreamDelivery(value)
		if err != nil {
			return nil, err
		}
		request.delivery = delivery
	}
	if value := claims["events_requested"]; value != nil {
		events, ok := stringsOnly(value)
		if !ok {
			return nil, &StreamRequestError{Member: "events_requested", Message: "must be an array of strings"}
		}
		request.eventsRequested, request.eventsNamed = resolveDistinct(events), true
	}
	if value := claims["description"]; value != nil {
		description, ok := value.(string)
		if !ok {
			return nil, &StreamRequestError{Member: "description", Message: "must be a string"}
		}
		request.description, request.descriptionSet = description, true
	}
	return request, nil
}

// StreamRequestFrom reads the members a receiver supplies out of what a peer sent, a stream
// configuration or a request. Lenient: a member that cannot be read counts as not named; never
// nil. So does the endpoint of a delivery that has user information, which no request is made
// with, see PushDelivery: a transmitter may have kept such a stream from before that was so,
// and reads its streams with this.
func StreamRequestFrom(claims Claims) *StreamRequest {
	delivery := StreamDeliveryFrom(claims["delivery"])
	if delivery != nil && HasUserInfo(delivery.endpointURL) {
		delivery = &StreamDelivery{method: delivery.method, authorizationHeader: delivery.authorizationHeader}
	}
	request := &StreamRequest{delivery: delivery}
	switch events := claims["events_requested"].(type) {
	case []any, []string:
		request.eventsRequested, request.eventsNamed = resolveDistinct(Strings(events)), true
	}
	if description, ok := claims["description"].(string); ok {
		request.description, request.descriptionSet = description, true
	}
	return request
}

// Delivery is how the SETs are delivered, nil if the request does not say. A transmitter
// creates a stream without delivery as one that is polled.
func (r *StreamRequest) Delivery() *StreamDelivery { return r.delivery }

// EventsRequested are the event types the receiver asks for, as URIs; named is false if the
// request does not say, which is not the same as asking for none.
func (r *StreamRequest) EventsRequested() (events []string, named bool) {
	if !r.eventsNamed {
		return nil, false
	}
	return append([]string{}, r.eventsRequested...), true
}

// Description describes the stream; named is false if the request does not say.
func (r *StreamRequest) Description() (description string, named bool) {
	return r.description, r.descriptionSet
}

// AdditionalProperties are the members of the request the specification does not define, which
// a transmitter defines for itself, by their names; empty if there are none. They are sent as
// they are. What a peer sent is read without them, see StreamRequestFrom and
// ParseStreamRequest.
func (r *StreamRequest) AdditionalProperties() Claims { return copyClaims(r.properties) }

// WithProperty is this request with a member the specification does not define. name is none
// of the names of a stream configuration (SSF 1.0, section 8.1.1), value as JSON has it: a
// string, a number, a boolean, a list or a map of these; nil takes the member out. The error is
// a *StreamRequestError for a name that is empty or one the specification defines.
func (r *StreamRequest) WithProperty(name string, value any) (*StreamRequest, error) {
	properties, err := withProperty(r.properties, knownStreamProperties, "a stream configuration", name, value)
	if err != nil {
		return nil, err
	}
	changed := *r
	changed.properties = properties
	return &changed, nil
}

// Merge is this request with what the given one names in place of what this one holds: the
// outcome of an update (SSF 1.0, section 8.1.1.3). The delivery is replaced as a whole, and so
// is each additional property the given request names.
func (r *StreamRequest) Merge(changes *StreamRequest) *StreamRequest {
	merged := *r
	if changes == nil {
		return &merged
	}
	if changes.delivery != nil {
		merged.delivery = changes.delivery
	}
	if changes.eventsNamed {
		merged.eventsRequested, merged.eventsNamed = changes.eventsRequested, true
	}
	if changes.descriptionSet {
		merged.description, merged.descriptionSet = changes.description, true
	}
	merged.properties = copyClaims(r.properties)
	for name, value := range changes.properties {
		merged.properties[name] = value
	}
	return &merged
}

// Claims are the members this request names, as they are sent.
func (r *StreamRequest) Claims() Claims {
	claims := Claims{}
	if r.delivery != nil {
		claims["delivery"] = r.delivery.Claims()
	}
	if r.eventsNamed {
		claims["events_requested"] = anyStrings(r.eventsRequested)
	}
	if r.descriptionSet {
		claims["description"] = r.description
	}
	for name, value := range r.properties {
		claims[name] = value
	}
	return claims
}

// Equal reports whether the two requests name the same members with the same values, as JSON
// has them.
func (r *StreamRequest) Equal(other *StreamRequest) bool {
	if r == nil || other == nil {
		return r == other
	}
	return sameJSON(r.Claims(), other.Claims())
}

// String is the request for a log: without the Authorization header of the delivery, which is
// a secret, and with the names of the additional properties only, which may be secrets too.
func (r *StreamRequest) String() string {
	events, description := "(not named)", "(not named)"
	if r.eventsNamed {
		events = fmt.Sprint(r.eventsRequested)
	}
	if r.descriptionSet {
		description = r.description
	}
	return fmt.Sprintf("StreamRequest[delivery=%v, eventsRequested=%s, description=%s, additionalProperties=%v]",
		r.delivery, events, description, sortedKeys(r.properties))
}

// StreamRequestBuilder builds a StreamRequest; what is not set is not named by the request.
//
//	request, err := ssf.NewStreamRequestBuilder().
//		Delivery(ssf.PushDelivery(endpoint).WithAuthorizationHeader("Bearer s3cr3t")).
//		EventsRequested("CaepSessionRevoked", "CaepCredentialChange").
//		Property("https://idp.example/priority", "high").
//		Build()
type StreamRequestBuilder struct {
	request StreamRequest
	err     error
}

// NewStreamRequestBuilder starts a request that names nothing.
func NewStreamRequestBuilder() *StreamRequestBuilder { return &StreamRequestBuilder{} }

// Delivery sets how the SETs are delivered; nil leaves it open. A delivery whose endpoint has
// user information is an error of Build, also one that was made with NewStreamDelivery: what a
// receiver asks a transmitter to push to has none, see PushDelivery.
func (b *StreamRequestBuilder) Delivery(delivery *StreamDelivery) *StreamRequestBuilder {
	if delivery != nil && HasUserInfo(delivery.endpointURL) {
		b.err = errors.Join(b.err, errors.New("the endpoint of the delivery must not have user information"))
		return b
	}
	b.request.delivery = delivery
	return b
}

// EventsRequested sets the requested event types: an alias, a URI, or the name of an event
// family for all its event types that are known by name (caep, or a family the application
// registered with its event types, see eventtypes.ResolveAll). Without arguments the request
// asks for no events, which is not the same as not saying: leave the method out for that. A
// family without event types is an error of Build.
func (b *StreamRequestBuilder) EventsRequested(eventsRequested ...string) *StreamRequestBuilder {
	resolved, err := eventtypes.ResolveAll(eventsRequested)
	if err != nil {
		b.err = errors.Join(b.err, err)
		return b
	}
	b.request.eventsRequested, b.request.eventsNamed = resolved, true
	return b
}

// Description describes the stream.
func (b *StreamRequestBuilder) Description(description string) *StreamRequestBuilder {
	b.request.description, b.request.descriptionSet = description, true
	return b
}

// Property adds a member the specification does not define, an extension a transmitter offers
// for itself. It is sent as it is, with a create, an update and a replace alike. name is none of
// the names of a stream configuration (SSF 1.0, section 8.1.1); a URI the transmitter owns is a
// name nobody else uses. value is as JSON has it: a string, a number, a boolean, a list or a map
// of these; nil takes the member out. A name that is empty or one the specification defines is
// an error of Build.
func (b *StreamRequestBuilder) Property(name string, value any) *StreamRequestBuilder {
	properties, err := withProperty(b.request.properties, knownStreamProperties, "a stream configuration", name, value)
	if err != nil {
		b.err = errors.Join(b.err, err)
		return b
	}
	b.request.properties = properties
	return b
}

// Build returns the request; an error if Property was given a name it refuses, a
// *StreamRequestError, or EventsRequested a family without event types.
func (b *StreamRequestBuilder) Build() (*StreamRequest, error) {
	if b.err != nil {
		return nil, b.err
	}
	request := b.request
	request.properties = copyClaims(b.request.properties)
	return &request, nil
}

// MustBuild returns the request; it panics where Build returns an error. For tests and programs
// whose requests are fixed.
func (b *StreamRequestBuilder) MustBuild() *StreamRequest {
	request, err := b.Build()
	if err != nil {
		panic(err)
	}
	return request
}

// StreamDelivery is how the SETs of a stream are delivered: the delivery member of a stream
// configuration (SSF 1.0, sections 6.1 and 8.1.1). Immutable; the With methods return another
// one.
type StreamDelivery struct {
	method              string
	endpointURL         *url.URL
	authorizationHeader string
	properties          Claims
}

// NewStreamDelivery is a delivery with the members the specification defines: the identifier
// of the delivery method, see DeliveryMethod.URI (a transmitter may offer one this library does
// not know), the endpoint (nil if not known) and the Authorization header ("" for none). nil if
// the method is empty.
func NewStreamDelivery(method string, endpointURL *url.URL, authorizationHeader string) *StreamDelivery {
	if strings.TrimSpace(method) == "" {
		return nil
	}
	return &StreamDelivery{method: method, endpointURL: endpointURL, authorizationHeader: authorizationHeader}
}

// PollDelivery is the delivery of a stream the receiver polls (RFC 8936); the transmitter
// supplies the endpoint.
func PollDelivery() *StreamDelivery { return &StreamDelivery{method: PollURI} }

// PushDelivery is the delivery of a stream the transmitter pushes (RFC 8935) to an endpoint of
// the receiver, as the transmitter reaches it. Without an endpoint, nil, the delivery is one a
// transmitter refuses.
//
// An endpoint with user information is left out, and the delivery is one without an endpoint: a
// push is authorized with the authorization_header of the stream (SSF 1.0, section 6.1.1), not
// with a password in the URL, which RFC 9110, section 4.2.4 deprecates and which ends up
// wherever the URL of a stream does. Java refuses it with an exception; NewStreamRequestBuilder
// says so with an error, and so does the configuration of a receiver.
func PushDelivery(endpointURL *url.URL) *StreamDelivery {
	if HasUserInfo(endpointURL) {
		endpointURL = nil
	}
	return &StreamDelivery{method: PushURI, endpointURL: endpointURL}
}

// StreamDeliveryFrom reads a delivery member a peer sent. Lenient: nil if the value is not an
// object with a method; an endpoint_url that is not a URL is left out, and so are members the
// specification does not define.
func StreamDeliveryFrom(delivery any) *StreamDelivery {
	claims := Object(delivery)
	method := StringMember(claims, "method")
	if method == "" {
		return nil
	}
	header, _ := claims["authorization_header"].(string)
	return &StreamDelivery{method: method, endpointURL: URLMember(claims, "endpoint_url"), authorizationHeader: header}
}

// ParseStreamDelivery reads the delivery member of a request of a receiver, strictly. The error
// is a *StreamRequestError if it is not an object, has no method, an endpoint_url that is not an
// absolute URL or has user information, none although the transmitter is to push, or an
// authorization_header that is not a string.
func ParseStreamDelivery(delivery any) (*StreamDelivery, error) {
	claims := Object(delivery)
	if claims == nil {
		return nil, &StreamRequestError{Member: "delivery", Message: "must be an object"}
	}
	method := StringMember(claims, "method")
	if method == "" {
		return nil, &StreamRequestError{Member: "delivery.method", Message: "is required"}
	}
	var endpointURL *url.URL
	if value := claims["endpoint_url"]; value != nil {
		text, _ := value.(string)
		parsed, err := url.Parse(text)
		if err != nil || !parsed.IsAbs() || parsed.Host == "" {
			return nil, &StreamRequestError{Member: "delivery.endpoint_url", Message: "must be an absolute URL"}
		}
		if HasUserInfo(parsed) {
			// the authorization_header is what a push is authorized with
			return nil, &StreamRequestError{Member: "delivery.endpoint_url", Message: "must not have user information"}
		}
		endpointURL = parsed
	} else if named, _ := DeliveryMethodFromURI(method); named == Push {
		// by either name of the method: the one of SSF 1.0 and the one the drafts had
		return nil, &StreamRequestError{Member: "delivery.endpoint_url", Message: "is required for push delivery"}
	}
	header := ""
	if value := claims["authorization_header"]; value != nil {
		text, ok := value.(string)
		if !ok {
			return nil, &StreamRequestError{Member: "delivery.authorization_header", Message: "must be a string"}
		}
		header = text
	}
	return &StreamDelivery{method: method, endpointURL: endpointURL, authorizationHeader: header}, nil
}

// Method is the identifier of the delivery method, see DeliveryMethod.URI; a transmitter may
// offer one this library does not know.
func (d *StreamDelivery) Method() string { return d.method }

// EndpointURL is the push endpoint of the receiver, set by the receiver, or the poll endpoint
// of the transmitter, set by the transmitter; nil if not known.
func (d *StreamDelivery) EndpointURL() *url.URL { return d.endpointURL }

// AuthorizationHeader is the Authorization header the transmitter sends with every push (SSF
// 1.0, section 6.1.1), a secret; "" if the receiver asks for none or the transmitter does not
// return it.
func (d *StreamDelivery) AuthorizationHeader() string { return d.authorizationHeader }

// AdditionalProperties are members of the delivery this library does not know, which a
// transmitter defines for itself, by their names; sent as they are, see WithProperty.
func (d *StreamDelivery) AdditionalProperties() Claims { return copyClaims(d.properties) }

// WithEndpointURL is this delivery with another endpoint, nil for none. An endpoint with user
// information is none, as with PushDelivery.
func (d *StreamDelivery) WithEndpointURL(endpointURL *url.URL) *StreamDelivery {
	if HasUserInfo(endpointURL) {
		endpointURL = nil
	}
	changed := *d
	changed.endpointURL = endpointURL
	return &changed
}

// WithAuthorizationHeader is this delivery with the Authorization header the transmitter has
// to send, "" for none.
func (d *StreamDelivery) WithAuthorizationHeader(authorizationHeader string) *StreamDelivery {
	changed := *d
	changed.authorizationHeader = authorizationHeader
	return &changed
}

// WithoutAuthorizationHeader is the delivery as a transmitter that keeps the header to itself
// returns it.
func (d *StreamDelivery) WithoutAuthorizationHeader() *StreamDelivery {
	return d.WithAuthorizationHeader("")
}

// WithProperty is this delivery with a member the specification does not define, an option of
// the delivery a transmitter offers for itself. It is sent as it is; what a peer sent is read
// without such members, see StreamDeliveryFrom. value is as JSON has it: a string, a number, a
// boolean, a list or a map of these; nil takes the member out. The error is a
// *StreamRequestError for a name that is empty or one the specification defines.
func (d *StreamDelivery) WithProperty(name string, value any) (*StreamDelivery, error) {
	properties, err := withProperty(d.properties, knownDeliveryProperties, "a delivery", name, value)
	if err != nil {
		return nil, err
	}
	changed := *d
	changed.properties = properties
	return &changed, nil
}

// DeliveryMethod is the delivery method, by its name of SSF 1.0 or of the drafts before it; ok
// is false if it is not one this library knows.
func (d *StreamDelivery) DeliveryMethod() (method DeliveryMethod, ok bool) {
	return DeliveryMethodFromURI(d.method)
}

// IsPush reports whether the transmitter pushes.
func (d *StreamDelivery) IsPush() bool {
	method, _ := d.DeliveryMethod()
	return method == Push
}

// IsPoll reports whether the receiver polls.
func (d *StreamDelivery) IsPoll() bool {
	method, _ := d.DeliveryMethod()
	return method == Poll
}

// HasLegacyMethod reports whether the method is named as the drafts before SSF 1.0 named it,
// see DeliveryMethod.LegacyURI.
func (d *StreamDelivery) HasLegacyMethod() bool {
	method, ok := d.DeliveryMethod()
	return ok && method.LegacyURI() == d.method
}

// HasSameTargetAs reports whether the SETs go the same way: by the same method and, pushed, to
// the same endpoint. The poll endpoint is the transmitter's to choose and not compared, nor is
// the Authorization header. false for nil.
func (d *StreamDelivery) HasSameTargetAs(other *StreamDelivery) bool {
	if other == nil || d.method != other.method {
		return false
	}
	if d.IsPoll() {
		return true
	}
	if d.endpointURL == nil || other.endpointURL == nil {
		return d.endpointURL == other.endpointURL
	}
	return d.endpointURL.String() == other.endpointURL.String()
}

// Claims are the delivery member as it is sent.
func (d *StreamDelivery) Claims() Claims {
	claims := Claims{"method": d.method}
	if d.endpointURL != nil {
		claims["endpoint_url"] = d.endpointURL.String()
	}
	if d.authorizationHeader != "" {
		claims["authorization_header"] = d.authorizationHeader
	}
	for name, value := range d.properties {
		claims[name] = value
	}
	return claims
}

// Equal reports whether the two deliveries have the same members with the same values, as JSON
// has them.
func (d *StreamDelivery) Equal(other *StreamDelivery) bool {
	if d == nil || other == nil {
		return d == other
	}
	return sameJSON(d.Claims(), other.Claims())
}

// String is the delivery for a log: without the Authorization header, which is a secret, and
// with the names of the additional members only, which may be secrets too.
func (d *StreamDelivery) String() string {
	if d == nil {
		return "(none)"
	}
	endpoint, header := "(none)", "(none)"
	if d.endpointURL != nil {
		endpoint = URLForMessage(d.endpointURL)
	}
	if d.authorizationHeader != "" {
		header = "(set)"
	}
	return fmt.Sprintf("StreamDelivery[method=%s, endpointUrl=%s, authorizationHeader=%s, additionalProperties=%v]",
		d.method, endpoint, header, sortedKeys(d.properties))
}

// Stream statuses (SSF 1.0, section 8.1.2).
const (
	// StreamEnabled: the stream delivers events.
	StreamEnabled = "enabled"
	// StreamPaused: the stream holds events back and delivers them when enabled again.
	StreamPaused = "paused"
	// StreamDisabled: the stream delivers no events and drops them.
	StreamDisabled = "disabled"
)

// StreamState is one of the values the status of an event stream has in SSF 1.0, section 8.1.2.
// The Status of a StreamStatus itself is text, as a receiver reads it from its transmitter and
// has to be able to tell what it read; this is that text as one of the values the specification
// defines. The zero value "" is none of them.
type StreamState string

const (
	// StateEnabled: the transmitter transmits events over the stream.
	StateEnabled StreamState = StreamEnabled
	// StatePaused: the transmitter transmits no events over the stream and holds them for when
	// it is enabled again.
	StatePaused StreamState = StreamPaused
	// StateDisabled: the transmitter transmits no events over the stream and holds none.
	StateDisabled StreamState = StreamDisabled
)

// StreamStates are the states, in the order of the specification.
var StreamStates = []StreamState{StateEnabled, StatePaused, StateDisabled}

// StreamStateFrom is the state the status of a stream names, "" if it is none of SSF 1.0. The
// names are case-sensitive, as the specification writes them.
func StreamStateFrom(status string) StreamState {
	switch state := StreamState(status); state {
	case StateEnabled, StatePaused, StateDisabled:
		return state
	}
	return ""
}

// String is the value as a stream status carries it: enabled, paused or disabled.
func (s StreamState) String() string { return string(s) }

// StreamStatus is the status of an event stream (SSF 1.0, section 8.1.2).
type StreamStatus struct {
	// StreamID is the identifier of the stream.
	StreamID string
	// Status is enabled, paused or disabled; text, so that a receiver can tell what its
	// transmitter said also when it is none of the three, see State.
	Status string
	// Reason is why the stream has that status, "" if the transmitter gave none.
	Reason string
}

// StreamStatusFrom is the status a response of the status endpoint says (SSF 1.0, section
// 8.1.2.1). Each member is read if it is a string and is "" otherwise; nothing is checked, a
// status that is none of the specification included, see State. nil for nil.
func StreamStatusFrom(claims Claims) *StreamStatus {
	if claims == nil {
		return nil
	}
	return &StreamStatus{
		StreamID: StringMember(claims, "stream_id"),
		Status:   StringMember(claims, "status"),
		Reason:   StringMember(claims, "reason"),
	}
}

// Claims are the status as the members of a response of the status endpoint, the mirror of
// StreamStatusFrom: stream_id and status, and reason if there is one.
func (s *StreamStatus) Claims() Claims {
	claims := Claims{"stream_id": s.StreamID, "status": s.Status}
	if s.Reason != "" {
		claims["reason"] = s.Reason
	}
	return claims
}

// State is the status as one of the values of SSF 1.0, "" if it is none of them.
func (s *StreamStatus) State() StreamState { return StreamStateFrom(s.Status) }

// IsEnabled reports whether the stream delivers events.
func (s *StreamStatus) IsEnabled() bool { return s.State() == StateEnabled }

// IsPaused reports whether the stream holds events back.
func (s *StreamStatus) IsPaused() bool { return s.State() == StatePaused }

// IsDisabled reports whether the stream delivers no events and holds none.
func (s *StreamStatus) IsDisabled() bool { return s.State() == StateDisabled }

// withProperty is a copy of the properties with the member set, or taken out for nil.
func withProperty(properties Claims, known []string, of, name string, value any) (Claims, error) {
	if strings.TrimSpace(name) == "" {
		return nil, &StreamRequestError{Member: name, Message: "is no name of an additional property"}
	}
	if contains(known, name) {
		return nil, &StreamRequestError{Member: name, Message: "is a property of " + of + ", no additional one"}
	}
	changed := copyClaims(properties)
	if value != nil {
		changed[name] = value
	} else {
		delete(changed, name)
	}
	return changed, nil
}

func copyClaims(claims Claims) Claims {
	copied := make(Claims, len(claims))
	for name, value := range claims {
		copied[name] = value
	}
	return copied
}

func contains(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}

// resolveListed are the event types an application listed, as URIs, each once: the name of an
// event family is its event types, and a family that has none known by name is none.
func resolveListed(eventTypes []string) []string {
	uris := make([]string, 0, len(eventTypes))
	for _, eventType := range eventTypes {
		listed, err := eventtypes.ResolveAll([]string{eventType})
		if err != nil {
			continue
		}
		for _, uri := range listed {
			if !contains(uris, uri) {
				uris = append(uris, uri)
			}
		}
	}
	return uris
}

// resolveDistinct are the event types a peer named, as URIs, each once, in the order given: an
// alias is the event type it stands for, and the name of an event family is no event type.
// Families are for what an application says.
func resolveDistinct(eventTypes []string) []string {
	uris := make([]string, 0, len(eventTypes))
	for _, eventType := range eventTypes {
		if uri := eventtypes.Resolve(eventType); !contains(uris, uri) {
			uris = append(uris, uri)
		}
	}
	return uris
}

// stringsOnly reads an array whose elements are all strings.
func stringsOnly(value any) ([]string, bool) {
	switch array := value.(type) {
	case []string:
		return array, true
	case []any:
		if list := Strings(array); len(list) == len(array) {
			return list, true
		}
	}
	return nil, false
}

func sameStrings(first, second []string) bool {
	if len(first) != len(second) {
		return false
	}
	for i := range first {
		if first[i] != second[i] {
			return false
		}
	}
	return true
}

// sameEventTypes compares event types as sets of URIs.
func sameEventTypes(first, second []string) bool {
	first, second = resolveDistinct(first), resolveDistinct(second)
	if len(first) != len(second) {
		return false
	}
	for _, eventType := range first {
		if !contains(second, eventType) {
			return false
		}
	}
	return true
}

// holds reports whether the members have every expected one with the same value.
func holds(members, expected Claims) bool {
	for name, value := range expected {
		actual, ok := members[name]
		if !ok || !sameJSON(value, actual) {
			return false
		}
	}
	return true
}

// sameJSON reports whether two values are the same in JSON: a number that was sent as 10 may
// have been read as a float64 or a json.Number, and a list that was built as a []string is read
// as a []any.
func sameJSON(first, second any) bool {
	first, firstOK := asJSON(first)
	second, secondOK := asJSON(second)
	return firstOK && secondOK && sameDecoded(first, second)
}

// asJSON is the value as encoding/json reads it back, with its numbers as they were written.
func asJSON(value any) (any, bool) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return nil, false
	}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.UseNumber()
	var decoded any
	if err := decoder.Decode(&decoded); err != nil {
		return nil, false
	}
	return decoded, true
}

func sameDecoded(first, second any) bool {
	switch a := first.(type) {
	case json.Number:
		b, ok := second.(json.Number)
		if !ok {
			return false
		}
		if a == b {
			return true
		}
		// integers exactly, anything else as the float64 a JSON reader makes of it: a peer
		// sent these numbers, so nothing here grows with what it wrote
		if x, err := a.Int64(); err == nil {
			if y, err := b.Int64(); err == nil {
				return x == y
			}
		}
		x, errX := a.Float64()
		y, errY := b.Float64()
		return errX == nil && errY == nil && x == y
	case map[string]any:
		b, ok := second.(map[string]any)
		if !ok || len(a) != len(b) {
			return false
		}
		for name, value := range a {
			other, ok := b[name]
			if !ok || !sameDecoded(value, other) {
				return false
			}
		}
		return true
	case []any:
		b, ok := second.([]any)
		if !ok || len(a) != len(b) {
			return false
		}
		for i := range a {
			if !sameDecoded(a[i], b[i]) {
				return false
			}
		}
		return true
	}
	return first == second
}
