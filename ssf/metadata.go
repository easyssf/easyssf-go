package ssf

import (
	"errors"
	"net/url"
)

// SpecVersion1_0 is the spec_version of the final SSF 1.0 specification.
//
// Deprecated: use Version1_0, where further versions stand. Kept for code written for 0.9.0 and
// removed in a release after 0.10.0.
const SpecVersion1_0 = "1_0"

// TransmitterMetadata is the transmitter configuration metadata published at
// .well-known/ssf-configuration (SSF 1.0, section 7.1).
type TransmitterMetadata struct {
	issuer  string
	jwksURI *url.URL
	claims  Claims
}

// NewTransmitterMetadata is the metadata of a transmitter: its issuer, the location of its JWK
// Set if any, and all members of the metadata document.
func NewTransmitterMetadata(issuer string, jwksURI *url.URL, claims Claims) *TransmitterMetadata {
	if claims == nil {
		claims = Claims{}
	}
	return &TransmitterMetadata{issuer: issuer, jwksURI: jwksURI, claims: claims}
}

// ParseTransmitterMetadata is the metadata a document says, for whoever reads what a
// transmitter published: the issuer and the location of the keys are taken from its members. An
// error if the document names no issuer, which it has to (SSF 1.0, section 7.1), or a jwks_uri
// that is no absolute URL. TransmitterMetadataFrom is the lenient counterpart.
func ParseTransmitterMetadata(claims Claims) (*TransmitterMetadata, error) {
	if claims == nil {
		return nil, errors.New("claims must not be nil")
	}
	issuer := StringMember(claims, "issuer")
	if issuer == "" {
		return nil, errors.New("issuer must be a string")
	}
	var jwksURI *url.URL
	if location := StringMember(claims, "jwks_uri"); location != "" {
		parsed, err := url.Parse(location)
		if err != nil || !parsed.IsAbs() {
			return nil, errors.New("jwks_uri must be an absolute URL")
		}
		jwksURI = parsed
	}
	return &TransmitterMetadata{issuer: issuer, jwksURI: jwksURI, claims: claims}, nil
}

// TransmitterMetadataFrom reads the metadata a document says. Lenient: nil for a document that
// is none, without an issuer or with a jwks_uri that is no absolute URL.
func TransmitterMetadataFrom(claims Claims) *TransmitterMetadata {
	metadata, err := ParseTransmitterMetadata(claims)
	if err != nil {
		return nil
	}
	return metadata
}

// Issuer is the transmitter issuer.
func (m *TransmitterMetadata) Issuer() string { return m.issuer }

// JWKSURI is the location of the transmitter's JWK Set, nil if the metadata has none.
func (m *TransmitterMetadata) JWKSURI() *url.URL { return m.jwksURI }

// Claims are all members of the metadata document.
func (m *TransmitterMetadata) Claims() Claims { return m.claims }

// SpecVersion is the version of the specification the transmitter implements (spec_version), ""
// if the transmitter does not say.
func (m *TransmitterMetadata) SpecVersion() string { return StringMember(m.claims, "spec_version") }

// Version is the version of the specification the transmitter implements, the final one or an
// implementer's draft: Version1_0ID1 if the transmitter does not say, which is what it is taken
// to implement then (SSF 1.0, section 7.1); "" for a version easyssf does not know, which
// SpecVersion still reads.
func (m *TransmitterMetadata) Version() Version { return VersionFrom(m.SpecVersion()) }

// DeliveryMethodsSupported are the delivery method URIs the transmitter supports
// (delivery_methods_supported), empty if the transmitter does not say.
func (m *TransmitterMetadata) DeliveryMethodsSupported() []string {
	return Strings(m.claims["delivery_methods_supported"])
}

// SupportsDeliveryMethod reports whether the transmitter supports the delivery method; true as
// well if it does not say which methods it supports.
func (m *TransmitterMetadata) SupportsDeliveryMethod(method DeliveryMethod) bool {
	supported := m.DeliveryMethodsSupported()
	if len(supported) == 0 {
		return true
	}
	for _, uri := range supported {
		if uri == method.URI() {
			return true
		}
	}
	return false
}

// CriticalSubjectMembers are the members of a complex subject the transmitter requires to be
// understood (critical_subject_members), empty if none.
func (m *TransmitterMetadata) CriticalSubjectMembers() []string {
	return Strings(m.claims["critical_subject_members"])
}

// AuthorizationSchemes are the authorization schemes of the management endpoints
// (authorization_schemes), each with a spec_urn, empty if the transmitter does not say.
func (m *TransmitterMetadata) AuthorizationSchemes() []Claims {
	array, _ := m.claims["authorization_schemes"].([]any)
	var schemes []Claims
	for _, element := range array {
		if scheme := Object(element); scheme != nil {
			schemes = append(schemes, scheme)
		}
	}
	return schemes
}

// DefaultSubjects is which subjects a stream receives events for by default (default_subjects):
// ALL or NONE, "" if the transmitter does not say.
func (m *TransmitterMetadata) DefaultSubjects() string {
	return StringMember(m.claims, "default_subjects")
}

// ConfigurationEndpoint is the endpoint to create, read, update and delete streams.
func (m *TransmitterMetadata) ConfigurationEndpoint() *url.URL {
	return URLMember(m.claims, "configuration_endpoint")
}

// StatusEndpoint is the endpoint to read and update the status of a stream.
func (m *TransmitterMetadata) StatusEndpoint() *url.URL {
	return URLMember(m.claims, "status_endpoint")
}

// AddSubjectEndpoint is the endpoint to add subjects to a stream.
func (m *TransmitterMetadata) AddSubjectEndpoint() *url.URL {
	return URLMember(m.claims, "add_subject_endpoint")
}

// RemoveSubjectEndpoint is the endpoint to remove subjects from a stream.
func (m *TransmitterMetadata) RemoveSubjectEndpoint() *url.URL {
	return URLMember(m.claims, "remove_subject_endpoint")
}

// VerificationEndpoint is the endpoint to request a verification event.
func (m *TransmitterMetadata) VerificationEndpoint() *url.URL {
	return URLMember(m.claims, "verification_endpoint")
}

// TransmitterMetadataBuilder writes the metadata of a transmitter, for whoever publishes it:
// every member of SSF 1.0, section 7.1, is named once, by a method, and Claim adds any other. A
// member that is not set is left out of the document.
//
//	metadata, err := ssf.NewTransmitterMetadataBuilder("https://idp.example").
//		SpecVersion(ssf.Version1_0).
//		JWKSURI(jwks).
//		DeliveryMethodsSupported(ssf.Push, ssf.Poll).
//		ConfigurationEndpoint(streams).
//		Build()
type TransmitterMetadataBuilder struct {
	issuer  string
	jwksURI *url.URL
	claims  Claims
}

// NewTransmitterMetadataBuilder starts the metadata of the transmitter with the given issuer
// (issuer, SSF 1.0, section 7.1).
func NewTransmitterMetadataBuilder(issuer string) *TransmitterMetadataBuilder {
	return &TransmitterMetadataBuilder{issuer: issuer, claims: Claims{}}
}

// SpecVersion sets the version of the specification the transmitter implements (spec_version);
// "" leaves it out.
func (b *TransmitterMetadataBuilder) SpecVersion(version Version) *TransmitterMetadataBuilder {
	return b.set("spec_version", string(version), version != "")
}

// JWKSURI sets where the keys the transmitter signs with are published (jwks_uri); nil leaves
// it out.
func (b *TransmitterMetadataBuilder) JWKSURI(jwksURI *url.URL) *TransmitterMetadataBuilder {
	b.jwksURI = jwksURI
	return b
}

// DeliveryMethodsSupported sets the delivery methods the transmitter supports
// (delivery_methods_supported), by their names of SSF 1.0; none leaves the member out.
func (b *TransmitterMetadataBuilder) DeliveryMethodsSupported(methods ...DeliveryMethod) *TransmitterMetadataBuilder {
	uris := make([]any, 0, len(methods))
	for _, method := range methods {
		uris = append(uris, method.URI())
	}
	return b.set("delivery_methods_supported", uris, len(uris) > 0)
}

// ConfigurationEndpoint sets where streams are created, read, changed and deleted
// (configuration_endpoint).
func (b *TransmitterMetadataBuilder) ConfigurationEndpoint(endpoint *url.URL) *TransmitterMetadataBuilder {
	return b.url("configuration_endpoint", endpoint)
}

// StatusEndpoint sets where the status of a stream is read and changed (status_endpoint).
func (b *TransmitterMetadataBuilder) StatusEndpoint(endpoint *url.URL) *TransmitterMetadataBuilder {
	return b.url("status_endpoint", endpoint)
}

// AddSubjectEndpoint sets where subjects are added to a stream (add_subject_endpoint).
func (b *TransmitterMetadataBuilder) AddSubjectEndpoint(endpoint *url.URL) *TransmitterMetadataBuilder {
	return b.url("add_subject_endpoint", endpoint)
}

// RemoveSubjectEndpoint sets where subjects are removed from a stream
// (remove_subject_endpoint).
func (b *TransmitterMetadataBuilder) RemoveSubjectEndpoint(endpoint *url.URL) *TransmitterMetadataBuilder {
	return b.url("remove_subject_endpoint", endpoint)
}

// VerificationEndpoint sets where a verification event is asked for (verification_endpoint).
func (b *TransmitterMetadataBuilder) VerificationEndpoint(endpoint *url.URL) *TransmitterMetadataBuilder {
	return b.url("verification_endpoint", endpoint)
}

// CriticalSubjectMembers sets the members of a complex subject a receiver has to understand
// (critical_subject_members); none leaves the member out.
func (b *TransmitterMetadataBuilder) CriticalSubjectMembers(members ...string) *TransmitterMetadataBuilder {
	return b.set("critical_subject_members", anyStrings(members), len(members) > 0)
}

// AuthorizationSchemes sets the authorization schemes of the management endpoints
// (authorization_schemes), each by its spec_urn, such as urn:ietf:rfc:6749; none leaves the
// member out.
func (b *TransmitterMetadataBuilder) AuthorizationSchemes(specURNs ...string) *TransmitterMetadataBuilder {
	schemes := make([]any, 0, len(specURNs))
	for _, urn := range specURNs {
		schemes = append(schemes, Claims{"spec_urn": urn})
	}
	return b.set("authorization_schemes", schemes, len(schemes) > 0)
}

// DefaultSubjects sets default_subjects, ALL or NONE; "" leaves it out.
func (b *TransmitterMetadataBuilder) DefaultSubjects(defaultSubjects string) *TransmitterMetadataBuilder {
	return b.set("default_subjects", defaultSubjects, defaultSubjects != "")
}

// Claim adds a member the builder has no method for; nil leaves it out. The issuer is the one
// the builder was started with and the jwks_uri the one of JWKSURI, whatever is set here.
func (b *TransmitterMetadataBuilder) Claim(name string, value any) *TransmitterMetadataBuilder {
	return b.set(name, value, value != nil)
}

func (b *TransmitterMetadataBuilder) url(name string, value *url.URL) *TransmitterMetadataBuilder {
	if value == nil {
		return b.set(name, nil, false)
	}
	return b.set(name, value.String(), true)
}

func (b *TransmitterMetadataBuilder) set(name string, value any, present bool) *TransmitterMetadataBuilder {
	if present {
		b.claims[name] = value
	} else {
		delete(b.claims, name)
	}
	return b
}

// Build returns the metadata; an error if the issuer is empty.
func (b *TransmitterMetadataBuilder) Build() (*TransmitterMetadata, error) {
	if b.issuer == "" {
		return nil, errors.New("issuer must not be empty")
	}
	claims := make(Claims, len(b.claims)+2)
	for name, value := range b.claims {
		claims[name] = value
	}
	claims["issuer"] = b.issuer
	if b.jwksURI != nil {
		claims["jwks_uri"] = b.jwksURI.String()
	} else {
		delete(claims, "jwks_uri")
	}
	return &TransmitterMetadata{issuer: b.issuer, jwksURI: b.jwksURI, claims: claims}, nil
}

// MustBuild returns the metadata; it panics where Build returns an error. For tests and
// programs whose metadata is fixed.
func (b *TransmitterMetadataBuilder) MustBuild() *TransmitterMetadata {
	metadata, err := b.Build()
	if err != nil {
		panic(err)
	}
	return metadata
}

func anyStrings(values []string) []any {
	list := make([]any, 0, len(values))
	for _, value := range values {
		list = append(list, value)
	}
	return list
}
