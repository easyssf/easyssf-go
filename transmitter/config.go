package transmitter

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/ssf/eventtypes"
)

// Configuration of the transmitter, the keys of the Spring Boot starter of the Java library in
// kebab-case under easyssf.transmitter. The structs carry json, yaml and mapstructure tags so
// that encoding/json, yaml.v3, koanf and viper all bind them; durations are strings such as
// "30s" or "24h", sizes such as "256KB". A zero Config is not usable: start from DefaultConfig,
// bind over it, then Validate, or hand it to NewFromConfig, which does.
//
// What an application has once for its receiver and its transmitter, the families and aliases
// of its event types, is ssf.Settings at easyssf, applied before the Config is validated.

// ConfigurationSection is the key the settings are bound from.
const ConfigurationSection = "easyssf.transmitter"

// ErrDisabled is returned by NewFromConfig when the configuration switches the transmitter
// off.
var ErrDisabled = errors.New("the SSF transmitter is disabled (easyssf.transmitter.enabled)")

// Config is the configuration of one transmitter, bound from easyssf.transmitter: the one
// with the Issuer. An application with a transmitter for each of its tenants makes them with
// New and puts them into Transmitters instead.
type Config struct {
	// Enabled says whether the SSF transmitter is enabled.
	Enabled bool `json:"enabled" yaml:"enabled" mapstructure:"enabled"`
	// Issuer is the issuer of the transmitter, an https URL without query and fragment: the
	// iss of its SETs and the URL its endpoints are below, as the receivers reach them.
	Issuer string `json:"issuer" yaml:"issuer" mapstructure:"issuer"`
	// EventsSupported are the event types the transmitter can send, by alias or URI; empty for
	// every CAEP, RISC and SCIM event type easyssf has a constant for.
	EventsSupported []string `json:"events-supported" yaml:"events-supported" mapstructure:"events-supported"`
	// DeliveryMethods are the delivery methods receivers may ask for: push, poll, or both,
	// which is the default.
	DeliveryMethods []string `json:"delivery-methods" yaml:"delivery-methods" mapstructure:"delivery-methods"`
	// Profiles are the versions of the protocol the transmitter speaks: ssf-1-0, which is the
	// default, and sse-caep for receivers of the drafts before it, see Settings.Profiles.
	Profiles []string `json:"profiles" yaml:"profiles" mapstructure:"profiles"`
	// DefaultSubjects says which subjects a new stream gets the events of: all but the ones
	// its receiver removes, or none but the ones its receiver adds (SSF 1.0, section 7.1).
	DefaultSubjects string `json:"default-subjects" yaml:"default-subjects" mapstructure:"default-subjects"`
	// SubjectManagementEnabled says whether receivers add subjects to their streams and remove
	// them. Off, the transmitter has no Add Subject and no Remove Subject Endpoint and its
	// metadata names none. With default-subjects none a stream then gets the events of the
	// subjects the application registers for it itself only.
	SubjectManagementEnabled bool `json:"subject-management-enabled" yaml:"subject-management-enabled" mapstructure:"subject-management-enabled"`
	// MatchSubjectsByOrigin says whether a uri subject without a path that a receiver added
	// or removed, such as wimse://trust.example.com, stands for every uri subject under it;
	// see URIOriginMatcher.
	MatchSubjectsByOrigin bool `json:"match-subjects-by-origin" yaml:"match-subjects-by-origin" mapstructure:"match-subjects-by-origin"`
	// AuthorizationSchemes are the spec_urns of the authorization_schemes in the metadata
	// (SSF 1.0, section 7.1.1), urn:ietf:rfc:6750 by default.
	AuthorizationSchemes []string `json:"authorization-schemes" yaml:"authorization-schemes" mapstructure:"authorization-schemes"`
	// MaxPollEvents is the most SETs one poll response carries.
	MaxPollEvents int `json:"max-poll-events" yaml:"max-poll-events" mapstructure:"max-poll-events"`
	// MaxSETSize is how large a SET may be once it is signed; an event that makes a larger one
	// is refused when it is published.
	MaxSETSize ssf.ByteSize `json:"max-set-size" yaml:"max-set-size" mapstructure:"max-set-size"`
	// MinVerificationInterval is how long a receiver has to wait between two verification
	// requests for a stream; 0 for no limit.
	MinVerificationInterval ssf.Duration `json:"min-verification-interval" yaml:"min-verification-interval" mapstructure:"min-verification-interval"`
	// VerifyStreamAfterCreation says whether a stream gets a verification event, without a
	// state, when it was created. Some receivers wait for it and never ask for one, Apple
	// Business Manager among them.
	VerifyStreamAfterCreation bool `json:"verify-stream-after-creation" yaml:"verify-stream-after-creation" mapstructure:"verify-stream-after-creation"`
	// VerifyStreamAfterCreationDelay is how long that verification event waits before it is
	// pushed, so that the receiver has the answer to its request first.
	VerifyStreamAfterCreationDelay ssf.Duration `json:"verify-stream-after-creation-delay" yaml:"verify-stream-after-creation-delay" mapstructure:"verify-stream-after-creation-delay"`
	// StreamPerDeliveryMethod says whether a receiver may have a stream that is pushed to and
	// a stream it polls, with different event types, rather than one stream.
	StreamPerDeliveryMethod bool `json:"stream-per-delivery-method" yaml:"stream-per-delivery-method" mapstructure:"stream-per-delivery-method"`
	// InactivityTimeout is after how long without activity of its receiver, a poll or a call
	// of the stream management API, a stream is paused, disabled or deleted. Not set: never.
	InactivityTimeout ssf.Duration `json:"inactivity-timeout" yaml:"inactivity-timeout" mapstructure:"inactivity-timeout"`
	// InactivityAction is what becomes of a stream whose receiver was not seen for the
	// inactivity timeout: pause, disable or delete.
	InactivityAction string `json:"inactivity-action" yaml:"inactivity-action" mapstructure:"inactivity-action"`
	// InsecurePushEndpointURLs are patterns of the http URLs the transmitter pushes to without
	// TLS, http://localhost:9001/ssf/* for instance. For development only.
	InsecurePushEndpointURLs []string `json:"insecure-push-endpoint-urls" yaml:"insecure-push-endpoint-urls" mapstructure:"insecure-push-endpoint-urls"`
	// PublicPushEndpointsOnly says whether the transmitter pushes to public addresses only: a
	// push endpoint whose host is, or leads to, a loopback, private or link-local address is
	// refused, when a stream is created and before every push. Off by default, as a
	// transmitter may push to receivers next to it.
	PublicPushEndpointsOnly bool `json:"public-push-endpoints-only" yaml:"public-push-endpoints-only" mapstructure:"public-push-endpoints-only"`
	// Receivers are the receivers that may call the transmitter, by their name.
	Receivers map[string]ReceiverConfig `json:"receivers" yaml:"receivers" mapstructure:"receivers"`
	// Signing is the key the transmitter signs its SETs with.
	Signing SigningConfig `json:"signing" yaml:"signing" mapstructure:"signing"`
	// OAuth2 is what an access token has to be like that a receiver calls the transmitter
	// with, whichever authorization server issued it.
	OAuth2 OAuth2Config `json:"oauth2" yaml:"oauth2" mapstructure:"oauth2"`
	// Outbox says how SETs are delivered from the outbox.
	Outbox OutboxConfig `json:"outbox" yaml:"outbox" mapstructure:"outbox"`
	// Endpoints are the HTTP endpoints of the transmitter.
	Endpoints EndpointsConfig `json:"endpoints" yaml:"endpoints" mapstructure:"endpoints"`
}

// ReceiverConfig is a receiver that may call the transmitter: known by a fixed token, as a
// client of the authorization server at IssuerURI, or as a client an authenticator of the
// application knows.
type ReceiverConfig struct {
	// AccessToken is the bearer token the receiver authenticates with (RFC 6750). It is a
	// secret: keep it out of the sources. Without it the receiver is a client: of the
	// authorization server of IssuerURI, or one an authenticator of the application knows.
	AccessToken string `json:"access-token" yaml:"access-token" mapstructure:"access-token"`
	// ClientID is the OAuth 2.0 client that is this receiver, which calls with an access token
	// issued to it. Defaults to the name of the receiver, if it has no access token.
	ClientID string `json:"client-id" yaml:"client-id" mapstructure:"client-id"`
	// IssuerURI is, for a receiver that is a client of another authorization server, the
	// issuer of that authorization server, the iss of the access tokens the receiver calls
	// with. Its keys are read from its metadata unless JWKSetURI is set.
	IssuerURI string `json:"issuer-uri" yaml:"issuer-uri" mapstructure:"issuer-uri"`
	// JWKSetURI is where the keys of the authorization server of IssuerURI are, if they are
	// not to be read from its metadata.
	JWKSetURI string `json:"jwk-set-uri" yaml:"jwk-set-uri" mapstructure:"jwk-set-uri"`
	// Introspection says how the authorization server of the receiver is asked about its
	// access tokens (RFC 7662), in place of verifying them as JWTs.
	Introspection IntrospectionConfig `json:"introspection" yaml:"introspection" mapstructure:"introspection"`
	// Events are the event types the receiver may get, by alias or URI; empty for all the
	// transmitter supports.
	Events []string `json:"events" yaml:"events" mapstructure:"events"`
	// DeliveryMethods are the delivery methods the receiver may ask for, push or poll; empty
	// for all the transmitter offers.
	DeliveryMethods []string `json:"delivery-methods" yaml:"delivery-methods" mapstructure:"delivery-methods"`
	// PushEndpointURLs say where the transmitter may push the SETs of the receiver: a URL the
	// push endpoint of a stream has to be exactly, or such a URL followed by *, which it has
	// to begin with. Empty if it may push wherever the receiver says.
	PushEndpointURLs []string `json:"push-endpoint-urls" yaml:"push-endpoint-urls" mapstructure:"push-endpoint-urls"`
	// MinVerificationInterval is how long this receiver has to wait between two verification
	// requests for a stream, in place of min-verification-interval of the transmitter; 0 for
	// no limit.
	MinVerificationInterval *ssf.Duration `json:"min-verification-interval" yaml:"min-verification-interval" mapstructure:"min-verification-interval"`
	// InactivityTimeout is how long this receiver may stay away from its stream before the
	// stream is paused, disabled or deleted; 0 for as long as it likes. Defaults to the
	// timeout of the transmitter.
	InactivityTimeout *ssf.Duration `json:"inactivity-timeout" yaml:"inactivity-timeout" mapstructure:"inactivity-timeout"`
	// DefaultStreamStatus is the status a stream of this receiver has when it was created:
	// enabled, paused or disabled. Enabled by default.
	DefaultStreamStatus string `json:"default-stream-status" yaml:"default-stream-status" mapstructure:"default-stream-status"`
	// VerifyStreamAfterCreation says whether a stream of this receiver gets a verification
	// event when it was created. Defaults to what the transmitter does for all receivers.
	VerifyStreamAfterCreation *bool `json:"verify-stream-after-creation" yaml:"verify-stream-after-creation" mapstructure:"verify-stream-after-creation"`
	// VerificationRegardlessOfStatus says whether a stream of this receiver gets a
	// verification event also while it is paused or disabled, which the two sides agree on
	// beforehand. Not by default.
	VerificationRegardlessOfStatus bool `json:"verification-regardless-of-status" yaml:"verification-regardless-of-status" mapstructure:"verification-regardless-of-status"`
	// TracePropagation says whether the pushes to this receiver carry the trace context of
	// the transmitter (traceparent), so that the receiver continues the trace of the event.
	// It tells the receiver the trace identifiers of the transmitter. Not by default.
	TracePropagation bool `json:"trace-propagation" yaml:"trace-propagation" mapstructure:"trace-propagation"`
	// Profile is the version of the protocol the receiver speaks: ssf-1-0, which is the
	// default, or sse-caep for a receiver of the drafts before it, which the transmitter has
	// to speak as well (profiles).
	Profile string `json:"profile" yaml:"profile" mapstructure:"profile"`
	// Audience are the audiences of the SETs for the receiver; empty for the ones the
	// transmitter gives every receiver.
	Audience []string `json:"audience" yaml:"audience" mapstructure:"audience"`
	// Access is what the receiver may do: manage everything, which is the default, or read
	// the configuration and the status of its streams and poll them. For a client of an
	// authorization server this is the most its access tokens allow, whatever their scopes.
	Access string `json:"access" yaml:"access" mapstructure:"access"`
}

// IntrospectionConfig says how the authorization server of a receiver is asked about its
// access tokens (OAuth 2.0 Token Introspection, RFC 7662).
type IntrospectionConfig struct {
	// URI is the introspection endpoint of the authorization server. With it the access
	// tokens of that authorization server are not verified as JWTs but asked about.
	URI string `json:"uri" yaml:"uri" mapstructure:"uri"`
	// ClientID is the client the transmitter is at that authorization server, to call the
	// introspection endpoint.
	ClientID string `json:"client-id" yaml:"client-id" mapstructure:"client-id"`
	// ClientSecret is the secret of that client. It is a secret: keep it out of the sources.
	ClientSecret string `json:"client-secret" yaml:"client-secret" mapstructure:"client-secret"`
	// ClientAuthenticationMethod is how that client authenticates: client_secret_basic, which
	// is the default, client_secret_post or client_secret_jwt. Go only: the Spring Boot
	// starter takes it from a client registration.
	ClientAuthenticationMethod string `json:"client-authentication-method" yaml:"client-authentication-method" mapstructure:"client-authentication-method"`
	// ClientAssertionAudience is who the assertion of client_secret_jwt is for, its aud.
	// Defaults to the issuer of the authorization server; one that expects the URL of its
	// token endpoint or of its introspection endpoint there gets that URL here.
	ClientAssertionAudience string `json:"client-assertion-audience" yaml:"client-assertion-audience" mapstructure:"client-assertion-audience"`
}

func (i IntrospectionConfig) isSet() bool {
	return unlessBlank(i.URI) != "" || unlessBlank(i.ClientID) != "" || unlessBlank(i.ClientSecret) != "" ||
		unlessBlank(i.ClientAuthenticationMethod) != "" || unlessBlank(i.ClientAssertionAudience) != ""
}

// SigningConfig is the key the transmitter signs its SETs with.
type SigningConfig struct {
	// JWKLocation is the file with the private key as a JWK (RFC 7517) in JSON, RSA, EC or
	// Ed25519, with its kid and, to sign with another algorithm than RS256 or the one of its
	// curve, its alg. Without it, and without a signer of the application, a key is generated
	// when the application starts: the receivers read the new one from the JWK Set, and every
	// instance of the application has another.
	JWKLocation string `json:"jwk-location" yaml:"jwk-location" mapstructure:"jwk-location"`
	// JWKSetLocation is the file with the keys as a JWK Set (RFC 7517, section 5) in JSON, in
	// place of JWKLocation: the first private key signs, and all keys are published. To
	// change the key, put the new one first and leave the one before in the set until the
	// SETs signed with it are delivered; all instances get the same file.
	JWKSetLocation string `json:"jwk-set-location" yaml:"jwk-set-location" mapstructure:"jwk-set-location"`
}

// OAuth2Config is what an access token has to be like that a receiver calls the transmitter
// with, whichever authorization server issued it; see OAuth2Settings.
type OAuth2Config struct {
	// ManageScope is the scope of an access token that allows everything: also to create,
	// change and delete streams and to ask for verification (CAEP Interoperability Profile
	// 1.0, section 2.7).
	ManageScope string `json:"manage-scope" yaml:"manage-scope" mapstructure:"manage-scope"`
	// ReadScope is the scope of an access token that allows to read the configuration and the
	// status of streams, and to poll them.
	ReadScope string `json:"read-scope" yaml:"read-scope" mapstructure:"read-scope"`
	// ClientCredentialsOnly says whether only a token of the client itself is accepted,
	// issued with the client credentials grant, and not one a user got for the client.
	ClientCredentialsOnly bool `json:"client-credentials-only" yaml:"client-credentials-only" mapstructure:"client-credentials-only"`
	// Audiences are what the aud of a token has to name one of; empty for the issuer of the
	// transmitter.
	Audiences []string `json:"audiences" yaml:"audiences" mapstructure:"audiences"`
	// ClientIDClaims are the claims the client of a token is read from, the first that is
	// there: client_id and azp by default.
	ClientIDClaims []string `json:"client-id-claims" yaml:"client-id-claims" mapstructure:"client-id-claims"`
	// IntrospectionCacheDuration is how long the answer of an introspection endpoint for an
	// active token is kept, and at most until the token expires; 0 for asking with every
	// request. A token that was revoked is accepted for that long at most.
	IntrospectionCacheDuration ssf.Duration `json:"introspection-cache-duration" yaml:"introspection-cache-duration" mapstructure:"introspection-cache-duration"`
	// InsecureURLs are patterns of the http URLs of authorization servers the transmitter
	// calls without TLS, http://keycloak:8080/* for instance. For development only.
	InsecureURLs []string `json:"insecure-urls" yaml:"insecure-urls" mapstructure:"insecure-urls"`
	// ClientTokenClaims say how a token shows that the client got it for itself: the value a
	// claim has to have, by its name, with {client_id} for the client. By default its sub is
	// the client.
	ClientTokenClaims map[string]string `json:"client-token-claims" yaml:"client-token-claims" mapstructure:"client-token-claims"`
}

// OutboxConfig says how SETs that are pushed are delivered from the outbox, and how long the
// ones that are fetched are kept; see OutboxSettings.
type OutboxConfig struct {
	// Interval is how often the outbox is looked at for SETs whose push failed; a SET is
	// pushed at once when it is published, whatever this says.
	Interval ssf.Duration `json:"interval" yaml:"interval" mapstructure:"interval"`
	// BatchSize is how many SETs are taken from the outbox at a time.
	BatchSize int `json:"batch-size" yaml:"batch-size" mapstructure:"batch-size"`
	// MaxAttempts is how often a SET is pushed before it is given up.
	MaxAttempts int `json:"max-attempts" yaml:"max-attempts" mapstructure:"max-attempts"`
	// Backoff is how long to wait after the first failed push of a SET, after the second, and
	// so on; the last one repeats.
	Backoff []ssf.Duration `json:"backoff" yaml:"backoff" mapstructure:"backoff"`
	// ClaimLease is how long an instance may hold the SETs it took before another instance
	// takes them; longer than the slowest push.
	ClaimLease ssf.Duration `json:"claim-lease" yaml:"claim-lease" mapstructure:"claim-lease"`
	// PerStreamBatchSize is how many SETs of one stream are taken before those of the next,
	// so that one stream cannot fill a batch; 0 for the oldest SETs whatever their stream.
	PerStreamBatchSize int `json:"per-stream-batch-size" yaml:"per-stream-batch-size" mapstructure:"per-stream-batch-size"`
	// DeliveryConcurrency is to how many streams SETs are pushed at the same time.
	DeliveryConcurrency int `json:"delivery-concurrency" yaml:"delivery-concurrency" mapstructure:"delivery-concurrency"`
	// PendingMaxAge is how long a SET may wait before it is given up; longer than the backoff
	// takes.
	PendingMaxAge ssf.Duration `json:"pending-max-age" yaml:"pending-max-age" mapstructure:"pending-max-age"`
	// DeliveredRetention is how long a delivered SET is kept, so that it is not queued twice.
	DeliveredRetention ssf.Duration `json:"delivered-retention" yaml:"delivered-retention" mapstructure:"delivered-retention"`
	// DeadLetterRetention is how long a SET that was given up is kept.
	DeadLetterRetention ssf.Duration `json:"dead-letter-retention" yaml:"dead-letter-retention" mapstructure:"dead-letter-retention"`
	// Parallel says whether the instances of the application deliver at the same time, each
	// to streams of its own, rather than one after another under a lock. For an outbox in a
	// database and more SETs than one instance pushes.
	Parallel bool `json:"parallel" yaml:"parallel" mapstructure:"parallel"`
	// Poll is about the SETs that wait for their receiver to fetch them (poll delivery).
	Poll PollOutboxConfig `json:"poll" yaml:"poll" mapstructure:"poll"`
}

// PollOutboxConfig is about the SETs that wait for their receiver to fetch them.
type PollOutboxConfig struct {
	// PendingMaxAge is how long a SET may wait to be fetched before it is given up.
	PendingMaxAge ssf.Duration `json:"pending-max-age" yaml:"pending-max-age" mapstructure:"pending-max-age"`
	// DeliveredRetention is how long an acknowledged SET is kept, so that it is not queued
	// twice.
	DeliveredRetention ssf.Duration `json:"delivered-retention" yaml:"delivered-retention" mapstructure:"delivered-retention"`
	// DeadLetterRetention is how long a SET that was given up is kept.
	DeadLetterRetention ssf.Duration `json:"dead-letter-retention" yaml:"dead-letter-retention" mapstructure:"dead-letter-retention"`
	// CleanupInterval is how often the SETs that wait to be fetched are tidied.
	CleanupInterval ssf.Duration `json:"cleanup-interval" yaml:"cleanup-interval" mapstructure:"cleanup-interval"`
}

// EndpointsConfig are the HTTP endpoints of the transmitter: metadata, JWK Set, stream
// management and poll delivery.
type EndpointsConfig struct {
	// MaxRequestSize is the largest request body the endpoints take.
	MaxRequestSize ssf.ByteSize `json:"max-request-size" yaml:"max-request-size" mapstructure:"max-request-size"`
	// CORS is whether a page of another origin may read the metadata and the JWK Set.
	CORS CORSConfig `json:"cors" yaml:"cors" mapstructure:"cors"`
}

// CORSConfig is Cross-Origin Resource Sharing for the metadata and the JWK Set, see
// Endpoints.CORSDisabled.
type CORSConfig struct {
	// Enabled is whether the metadata and the JWK Set may be read from a page of another
	// origin: they are answered with Access-Control-Allow-Origin: *, and a preflight request
	// for them is answered. The endpoints a receiver authenticates for never permit it.
	Enabled bool `json:"enabled" yaml:"enabled" mapstructure:"enabled"`
}

// DefaultConfig is the configuration with the defaults of the Spring Boot starter, to bind
// over. It lacks an issuer.
func DefaultConfig() Config {
	settings := NewSettings("")
	push, poll := DefaultOutboxSettings(OutboxPush), DefaultOutboxSettings(OutboxPoll)
	backoff := make([]ssf.Duration, len(push.Backoff.Delays))
	for i, delay := range push.Backoff.Delays {
		backoff[i] = ssf.Duration(delay)
	}
	oauth2 := DefaultOAuth2Settings().withDefaults()
	return Config{
		Enabled:                        true,
		DeliveryMethods:                []string{"push", "poll"},
		Profiles:                       []string{"ssf-1-0"},
		DefaultSubjects:                "all",
		SubjectManagementEnabled:       true,
		AuthorizationSchemes:           settings.AuthorizationSchemes,
		MaxPollEvents:                  settings.MaxPollEvents,
		MaxSETSize:                     ssf.ByteSize(settings.MaxSETSize),
		MinVerificationInterval:        ssf.Duration(settings.MinVerificationInterval),
		VerifyStreamAfterCreationDelay: ssf.Duration(settings.VerifyStreamAfterCreationDelay),
		InactivityAction:               "pause",
		OAuth2: OAuth2Config{ManageScope: oauth2.ManageScope, ReadScope: oauth2.ReadScope, ClientCredentialsOnly: true,
			ClientIDClaims: oauth2.ClientIDClaims},
		Outbox: OutboxConfig{
			Interval: ssf.Duration(push.Interval), BatchSize: push.BatchSize, MaxAttempts: push.Backoff.MaxAttempts, Backoff: backoff,
			ClaimLease: ssf.Duration(push.ClaimLease), DeliveryConcurrency: push.DeliveryConcurrency,
			PendingMaxAge: ssf.Duration(push.PendingMaxAge), DeliveredRetention: ssf.Duration(push.DeliveredRetention),
			DeadLetterRetention: ssf.Duration(push.DeadLetterRetention),
			Poll: PollOutboxConfig{PendingMaxAge: ssf.Duration(7 * 24 * time.Hour), DeliveredRetention: ssf.Duration(poll.DeliveredRetention),
				DeadLetterRetention: ssf.Duration(14 * 24 * time.Hour), CleanupInterval: ssf.Duration(time.Minute)},
		},
		Endpoints: EndpointsConfig{MaxRequestSize: DefaultMaxRequestSize, CORS: CORSConfig{Enabled: true}},
	}
}

// ConfigError lists what is wrong with a Config, one failure per line, each prefixed with the
// key of the setting. Found with errors.As.
type ConfigError struct{ Failures []string }

func (e *ConfigError) Error() string {
	return "the SSF transmitter configuration is invalid:\n  " + strings.Join(e.Failures, "\n  ")
}

// failures collects what is wrong with a configuration, each with its key.
type failures struct{ found []string }

func (f *failures) add(key, format string, args ...any) {
	failure := ConfigurationSection + ": " + fmt.Sprintf(format, args...)
	if key != "" {
		failure = ConfigurationSection + "." + key + ": " + fmt.Sprintf(format, args...)
	}
	for _, known := range f.found {
		if known == failure {
			return
		}
	}
	f.found = append(f.found, failure)
}

func (f *failures) err() error {
	if len(f.found) == 0 {
		return nil
	}
	return &ConfigError{Failures: f.found}
}

// receiver says what the library refuses of a receiver with the key of its setting.
func (f *failures) receiver(err error) {
	if err == nil {
		return
	}
	var refused *ReceiverSettingsError
	if !errors.As(err, &refused) {
		f.add("receivers", "%v", err)
		return
	}
	key := "receivers"
	if refused.Receiver != "" {
		key += "." + refused.Receiver
		switch refused.Setting {
		case ReceiverSettingName, ReceiverSettingRegistration:
		case ReceiverSettingIssuer, ReceiverSettingMetadataURI:
			key += ".issuer-uri"
		default:
			key += "." + refused.Setting.String()
		}
	}
	if refused.Value != "" {
		// a URL without query, fragment and user information, which may hold a secret
		f.add(key, "%s (value: '%s')", refused.Message, ssf.TextForMessage(refused.Value))
		return
	}
	f.add(key, "%s", refused.Message)
}

func deliveryMethodsNamed(names []string) ([]ssf.DeliveryMethod, string) {
	methods := make([]ssf.DeliveryMethod, 0, len(names))
	for _, name := range names {
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "push":
			methods = append(methods, ssf.Push)
		case "poll":
			methods = append(methods, ssf.Poll)
		default:
			return nil, name
		}
	}
	return methods, ""
}

// profileNamed is the profile a configuration names: ssf-1-0 or sse-caep, written with - or
// with _, in any case.
func profileNamed(name string) (ssf.Profile, bool) {
	switch strings.ReplaceAll(strings.ToLower(strings.TrimSpace(name)), "_", "-") {
	case "ssf-1-0":
		return ssf.ProfileSSF1_0, true
	case "sse-caep":
		return ssf.ProfileSSECAEP, true
	}
	return ssf.ProfileSSF1_0, false
}

// eventTypesNamed are the URIs of the event types a setting names, each once, and what is wrong
// with the first name that names none. The name of an event family stands for all its event
// types that are known by name (eventtypes.ResolveAll).
func eventTypesNamed(names []string) (uris []string, wrong string) {
	uris = make([]string, 0, len(names))
	for _, name := range names {
		name = strings.TrimSpace(name)
		listed := []string{name}
		if eventtypes.FamilyNamed(name) == 0 {
			uri, ok := eventtypes.ResolveName(name)
			if !ok {
				return nil, fmt.Sprintf("'%s' is no event type: not the URI of one, no alias and no event family", name)
			}
			listed[0] = uri
		}
		listed, err := eventtypes.ResolveAll(listed)
		if err != nil {
			return nil, err.Error()
		}
		for _, uri := range listed {
			if !oneOf(uris, uri) {
				uris = append(uris, uri)
			}
		}
	}
	return uris, ""
}

// Settings are the settings of the transmitter the configuration describes. It fails with a
// *ConfigError that names each key that is wrong.
func (c Config) Settings() (Settings, error) {
	found := &failures{}
	settings := c.settings(found)
	return settings, found.err()
}

func (c Config) settings(found *failures) Settings {
	settings := NewSettings(c.Issuer)
	if err := settings.Validate(); err != nil {
		found.add("issuer", "%v (value: '%s')", err, ssf.TextForMessage(c.Issuer))
	}
	if len(c.EventsSupported) > 0 {
		uris, wrong := eventTypesNamed(c.EventsSupported)
		if wrong != "" {
			found.add("events-supported", "%s", wrong)
		} else {
			settings.EventsSupported = uris
		}
	}
	if methods, unknown := deliveryMethodsNamed(c.DeliveryMethods); unknown != "" {
		found.add("delivery-methods", "must be push or poll (value: '%s')", unknown)
	} else if len(methods) == 0 {
		found.add("delivery-methods", "The transmitter needs a delivery method")
	} else {
		settings.DeliveryMethods = methods
	}
	if len(c.Profiles) == 0 {
		found.add("profiles", "The transmitter needs a profile")
	}
	settings.Profiles = nil
	for _, name := range c.Profiles {
		profile, known := profileNamed(name)
		if !known {
			found.add("profiles", "must be ssf-1-0 or sse-caep (value: '%s')", name)
			continue
		}
		settings.Profiles = append(settings.Profiles, profile)
	}
	switch strings.ToLower(strings.TrimSpace(c.DefaultSubjects)) {
	case "", "all":
		settings.DefaultSubjects = DefaultSubjectsAll
	case "none":
		settings.DefaultSubjects = DefaultSubjectsNone
	default:
		found.add("default-subjects", "must be all or none (value: '%s')", c.DefaultSubjects)
	}
	settings.SubjectManagementEnabled = c.SubjectManagementEnabled
	if len(c.AuthorizationSchemes) == 0 {
		found.add("authorization-schemes", "The transmitter needs an authorization scheme")
	} else {
		settings.AuthorizationSchemes = append([]string(nil), c.AuthorizationSchemes...)
	}
	if c.MaxPollEvents <= 0 {
		found.add("max-poll-events", "must be positive (value: %d)", c.MaxPollEvents)
	} else {
		settings.MaxPollEvents = c.MaxPollEvents
	}
	if c.MaxSETSize <= 0 || c.MaxSETSize > math.MaxInt32 {
		found.add("max-set-size", "must be positive and below 2GB (value: %s)", c.MaxSETSize)
	} else {
		settings.MaxSETSize = int(c.MaxSETSize)
	}
	if c.MinVerificationInterval < 0 {
		found.add("min-verification-interval", "must not be negative (value: %s)", c.MinVerificationInterval)
	} else {
		settings.MinVerificationInterval = c.MinVerificationInterval.Std()
	}
	settings.VerifyStreamAfterCreation = c.VerifyStreamAfterCreation
	if c.VerifyStreamAfterCreationDelay < 0 {
		found.add("verify-stream-after-creation-delay", "must not be negative (value: %s)", c.VerifyStreamAfterCreationDelay)
	} else {
		settings.VerifyStreamAfterCreationDelay = c.VerifyStreamAfterCreationDelay.Std()
	}
	settings.StreamPerDeliveryMethod = c.StreamPerDeliveryMethod
	if timeout := c.InactivityTimeout.Std(); timeout < 0 || (timeout > 0 && timeout < time.Second) {
		found.add("inactivity-timeout", "must be a second at least (value: %s)", c.InactivityTimeout)
	} else {
		settings.InactivityTimeout = timeout
	}
	switch strings.ToLower(strings.TrimSpace(c.InactivityAction)) {
	case "", "pause":
		settings.InactivityAction = InactivityPause
	case "disable":
		settings.InactivityAction = InactivityDisable
	case "delete":
		settings.InactivityAction = InactivityDelete
	default:
		found.add("inactivity-action", "must be pause, disable or delete (value: '%s')", c.InactivityAction)
	}
	if err := insecurePatterns(c.InsecurePushEndpointURLs); err != nil {
		found.add("insecure-push-endpoint-urls", "%v", err)
	} else {
		settings.InsecurePushEndpointPatterns = append([]string(nil), c.InsecurePushEndpointURLs...)
	}
	if len(found.found) == 0 {
		// what the checks above did not think of
		if err := settings.Validate(); err != nil {
			found.add("", "%v", err)
		}
	}
	return settings
}

func insecurePatterns(patterns []string) error {
	if err := ValidatePushEndpointPatterns(patterns); err != nil {
		return err
	}
	for _, pattern := range patterns {
		if pushEndpointPatternScheme(pattern) != "http" {
			return fmt.Errorf("a pattern for URLs without TLS is one for http URLs: %s", pattern)
		}
	}
	return nil
}

// OAuth2Settings are what holds for the access tokens of all receivers, as the configuration
// says it. It fails with a *ConfigError that names each key that is wrong.
func (c Config) OAuth2Settings() (OAuth2Settings, error) {
	found := &failures{}
	settings := c.oauth2Settings(found)
	return settings, found.err()
}

func (c Config) oauth2Settings(found *failures) OAuth2Settings {
	settings := OAuth2Settings{ManageScope: strings.TrimSpace(c.OAuth2.ManageScope), ReadScope: strings.TrimSpace(c.OAuth2.ReadScope),
		ClientCredentialsOnly: c.OAuth2.ClientCredentialsOnly, Audiences: append([]string(nil), c.OAuth2.Audiences...),
		ClientIDClaims: append([]string(nil), c.OAuth2.ClientIDClaims...), IntrospectionCacheDuration: c.OAuth2.IntrospectionCacheDuration.Std()}
	if len(c.OAuth2.ClientTokenClaims) > 0 {
		settings.ClientTokenClaims = make(map[string]string, len(c.OAuth2.ClientTokenClaims))
		for claim, value := range c.OAuth2.ClientTokenClaims {
			settings.ClientTokenClaims[claim] = value
		}
	}
	if settings.IntrospectionCacheDuration < 0 {
		found.add("oauth2.introspection-cache-duration", "must not be negative (value: %s)", c.OAuth2.IntrospectionCacheDuration)
		settings.IntrospectionCacheDuration = 0
	}
	if err := insecurePatterns(c.OAuth2.InsecureURLs); err != nil {
		found.add("oauth2.insecure-urls", "%v", err)
	} else {
		settings.InsecureURLPatterns = append([]string(nil), c.OAuth2.InsecureURLs...)
	}
	return settings
}

// ReceiverNames are the names of the receivers of the configuration, sorted.
func (c Config) ReceiverNames() []string {
	names := make([]string, 0, len(c.Receivers))
	for name := range c.Receivers {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// ReceiverSettings are the receivers of the configuration as the library takes them, by name;
// what they have to be like is decided by ValidateReceivers, FixedTokenAuthenticators and
// OAuth2ReceiverAuthenticators. It fails with a *ConfigError for a value that cannot be read:
// an access, a delivery method or a status that is none, an event type nobody knows.
func (c Config) ReceiverSettings() ([]ReceiverSettings, error) {
	found := &failures{}
	receivers := c.receiverSettings(found)
	return receivers, found.err()
}

func (c Config) receiverSettings(found *failures) []ReceiverSettings {
	receivers := make([]ReceiverSettings, 0, len(c.Receivers))
	for _, name := range c.ReceiverNames() {
		receiver, key := c.Receivers[name], "receivers."+name
		registration := NewReceiverRegistration(name)
		registration.Audience = append([]string(nil), receiver.Audience...)
		switch strings.ToLower(strings.TrimSpace(receiver.Access)) {
		case "", "manage":
		case "read":
			registration.Access = AccessRead
		case "none":
			// which the library refuses
			registration.Access = AccessNone
		default:
			found.add(key+".access", "must be manage or read (value: '%s')", receiver.Access)
		}
		if len(receiver.Events) > 0 {
			uris, wrong := eventTypesNamed(receiver.Events)
			if wrong != "" {
				found.add(key+".events", "%s", wrong)
			}
			registration.Events = uris
		}
		if len(receiver.DeliveryMethods) > 0 {
			methods, unknown := deliveryMethodsNamed(receiver.DeliveryMethods)
			if unknown != "" {
				found.add(key+".delivery-methods", "must be push or poll (value: '%s')", unknown)
			}
			registration.DeliveryMethods = methods
		}
		if name := strings.TrimSpace(receiver.Profile); name != "" {
			profile, known := profileNamed(name)
			if !known {
				found.add(key+".profile", "must be ssf-1-0 or sse-caep (value: '%s')", receiver.Profile)
			}
			registration.Profile = profile
		}
		if receiver.MinVerificationInterval != nil {
			registration.MinVerificationInterval = new(receiver.MinVerificationInterval.Std())
		}
		if receiver.InactivityTimeout != nil {
			registration.InactivityTimeout = new(receiver.InactivityTimeout.Std())
		}
		if status := strings.ToLower(strings.TrimSpace(receiver.DefaultStreamStatus)); status != "" {
			if registration.DefaultStreamStatus = ssf.StreamStateFrom(status); registration.DefaultStreamStatus == "" {
				found.add(key+".default-stream-status", "must be enabled, paused or disabled (value: '%s')", receiver.DefaultStreamStatus)
			}
		}
		if receiver.VerifyStreamAfterCreation != nil {
			registration.VerifyStreamAfterCreation = new(*receiver.VerifyStreamAfterCreation)
		}
		registration.VerificationRegardlessOfStatus = receiver.VerificationRegardlessOfStatus
		registration.TracePropagation = receiver.TracePropagation
		if err := ValidatePushEndpointPatterns(receiver.PushEndpointURLs); err != nil {
			found.add(key+".push-endpoint-urls", "%v", err)
		} else {
			registration.PushEndpointPatterns = append([]string(nil), receiver.PushEndpointURLs...)
		}
		if timeout := registration.InactivityTimeout; timeout != nil && (*timeout < 0 || (*timeout > 0 && *timeout < time.Second)) {
			found.add(key+".inactivity-timeout", "must be a second at least, or 0 for never (value: %s)", *timeout)
			registration.InactivityTimeout = nil
		}
		if interval := registration.MinVerificationInterval; interval != nil && *interval < 0 {
			found.add(key+".min-verification-interval", "must not be negative (value: %s)", *interval)
			registration.MinVerificationInterval = nil
		}
		settings := ReceiverSettings{Registration: registration, AccessToken: receiver.AccessToken, ClientID: receiver.ClientID,
			AuthorizationServer: receiver.IssuerURI, JWKSetURI: receiver.JWKSetURI}
		if asked := receiver.Introspection; asked.isSet() {
			method := ClientAuthentication("")
			if named := strings.TrimSpace(asked.ClientAuthenticationMethod); named != "" {
				if method = ClientAuthenticationNamed(named); method == "" {
					found.add(key+".introspection.client-authentication-method",
						"must be client_secret_basic, client_secret_post or client_secret_jwt (value: '%s')", named)
				}
			}
			settings.Introspection = &ReceiverIntrospection{URI: strings.TrimSpace(asked.URI), ClientID: asked.ClientID,
				ClientSecret: asked.ClientSecret, Authentication: method, AssertionAudience: asked.ClientAssertionAudience}
		}
		receivers = append(receivers, settings)
	}
	return receivers
}

// PushSettings say how the SETs that are pushed are drained from the outbox, as the
// configuration says it. The issuer is set by the transmitter.
func (c Config) PushSettings() OutboxSettings {
	settings := DefaultOutboxSettings(OutboxPush)
	settings.Parallel = c.Outbox.Parallel
	settings.Interval = c.Outbox.Interval.Std()
	settings.BatchSize = c.Outbox.BatchSize
	delays := make([]time.Duration, len(c.Outbox.Backoff))
	for i, delay := range c.Outbox.Backoff {
		delays[i] = delay.Std()
	}
	settings.Backoff = OutboxBackoff{MaxAttempts: c.Outbox.MaxAttempts, Delays: delays}
	settings.ClaimLease = c.Outbox.ClaimLease.Std()
	settings.PerOwnerBatchSize = c.Outbox.PerStreamBatchSize
	settings.DeliveryConcurrency = c.Outbox.DeliveryConcurrency
	settings.PendingMaxAge = c.Outbox.PendingMaxAge.Std()
	settings.DeliveredRetention = c.Outbox.DeliveredRetention.Std()
	settings.DeadLetterRetention = c.Outbox.DeadLetterRetention.Std()
	return settings
}

// PollSettings say how the SETs that are fetched are kept tidy, as the configuration says it.
// The issuer is set by the transmitter.
func (c Config) PollSettings() OutboxSettings {
	settings := DefaultOutboxSettings(OutboxPoll)
	settings.Parallel = c.Outbox.Parallel
	settings.Interval = c.Outbox.Poll.CleanupInterval.Std()
	settings.BatchSize = c.Outbox.BatchSize
	settings.PendingMaxAge = c.Outbox.Poll.PendingMaxAge.Std()
	settings.DeliveredRetention = c.Outbox.Poll.DeliveredRetention.Std()
	settings.DeadLetterRetention = c.Outbox.Poll.DeadLetterRetention.Std()
	return settings
}

// Validate reports every failure of the configuration at once, each with its key, as a
// *ConfigError. It changes nothing and reads no file: the key of Signing is read by Signer.
// The names of event types are the ones that are registered when it is called, so the
// ssf.Settings of the application are applied first.
//
// A receiver without a token that is no client of another authorization server passes: it is
// a client an authenticator of the application knows, and NewFromConfig refuses it if there is
// none.
func (c Config) Validate() error {
	found := &failures{}
	c.validate(found, true)
	return found.err()
}

// validate is Validate, and returns what it made of the configuration on the way.
func (c Config) validate(found *failures, clientsAreKnown bool) (Settings, []ReceiverSettings, OAuth2Settings) {
	settings := c.settings(found)
	oauth2 := c.oauth2Settings(found)
	receivers := c.receiverSettings(found)
	if len(found.found) == 0 {
		// what the library refuses of the receivers, each of the three with the first it finds
		found.receiver(ValidateReceivers(settings, receivers))
		_, err := FixedTokenAuthenticators(receivers, clientsAreKnown)
		found.receiver(err)
		_, err = OAuth2ReceiverAuthenticators(receivers, OAuth2ReceiversOptions{Settings: oauth2})
		found.receiver(err)
	}
	if unlessBlank(c.Signing.JWKLocation) != "" && unlessBlank(c.Signing.JWKSetLocation) != "" {
		found.add("signing.jwk-set-location", "Set either jwk-location, for one key, or jwk-set-location, for several, not both")
	}
	if err := c.PushSettings().Validate(); err != nil {
		found.add("outbox", "%v", err)
	}
	if err := c.PollSettings().Validate(); err != nil {
		found.add("outbox.poll", "%v", err)
	}
	if size := c.Endpoints.MaxRequestSize; size <= 0 || size > math.MaxInt32 {
		found.add("endpoints.max-request-size", "must be positive and below 2GB (value: %s)", size)
	}
	return settings, receivers, oauth2
}

// Signer signs with the key or the keys the configuration names: the JWK of
// signing.jwk-location, or the JWK Set of signing.jwk-set-location, whose first private key
// signs. It returns nil without an error if the configuration names no key, and a
// *ConfigError for a file that cannot be read or holds no key to sign with.
func (c Config) Signer() (*KeySigner, error) {
	key, keys := unlessBlank(c.Signing.JWKLocation), unlessBlank(c.Signing.JWKSetLocation)
	found := &failures{}
	switch {
	case key != "" && keys != "":
		found.add("signing.jwk-set-location", "Set either jwk-location, for one key, or jwk-set-location, for several, not both")
	case keys != "":
		content, err := os.ReadFile(strings.TrimSpace(keys)) //nolint:gosec // G304: the file the configuration of the application names
		if err == nil {
			var signer *KeySigner
			if signer, err = NewKeySignerFromJWKSet(content); err == nil {
				return signer, nil
			}
		}
		found.add("signing.jwk-set-location", "The signing keys could not be read: %v (value: '%s')", err, keys)
	case key != "":
		content, err := os.ReadFile(strings.TrimSpace(key)) //nolint:gosec // G304: the file the configuration of the application names
		if err == nil {
			var signer *KeySigner
			if signer, err = NewKeySignerFromJWK(content); err == nil {
				return signer, nil
			}
		}
		found.add("signing.jwk-location", "The signing key could not be read: %v (value: '%s')", err, key)
	}
	return nil, found.err()
}

// ConfigOptions are what NewFromConfig takes besides the configuration: what an application
// has that a configuration cannot name. The zero value keeps everything in memory.
type ConfigOptions struct {
	// Options are the options of the transmitter: its stores, its pusher, its lock. The
	// outbox settings and the push endpoint policy of the configuration are put in where the
	// options name none; with public-push-endpoints-only the policy of the options, or the
	// standard one, is held to public addresses as well, and with match-subjects-by-origin
	// the URIOriginMatcher is asked next to the SubjectMatcher of the options.
	Options Options
	// Signer signs the SETs; the key of signing.jwk-location or signing.jwk-set-location if
	// nil, and a key generated for this run, with a warning, if the configuration names none.
	Signer SETSigner
	// Authenticators are authenticators of the application, asked after the ones of the
	// configuration. With one, a receiver without a token that is no client of another
	// authorization server is taken to be known by it.
	Authenticators []ReceiverAuthenticator
	// HTTPClient calls the authorization servers of the receivers: their metadata, their keys
	// and their introspection endpoints. A client of its own if nil.
	HTTPClient *http.Client
	// Verifiers makes what verifies the access tokens of an issuer that are JWTs, see
	// OAuth2ReceiversOptions.Verifiers; the JWTAccessTokenVerifier of the library if nil.
	Verifiers func(ctx context.Context, issuer, jwkSetURI string) (AccessTokenVerifier, error)
	// DPoP verifies DPoP proofs (RFC 9449); a JWTDPoPProofVerifier that remembers the proofs
	// in memory if nil, which is for one instance.
	DPoP DPoPProofVerifier
}

// Configured is the transmitter of a configuration with what goes with it.
type Configured struct {
	// Transmitter is the transmitter; Start it, and Stop it in the end.
	Transmitter *Transmitter
	// Endpoints are its HTTP endpoints, an http.Handler to mount at the path of the issuer.
	Endpoints *Endpoints
	// Authenticator knows the receivers: the ones of the configuration with a token, the
	// clients of other authorization servers, then the authenticators of the application.
	Authenticator ReceiverAuthenticator
	// Receivers are the receivers of the configuration, as they were registered.
	Receivers []ReceiverSettings
}

// NewFromConfig validates the configuration and puts together the transmitter it describes:
// the settings, the key, the receivers, which are registered in the store of the options,
// what authenticates them, and the endpoints. Nothing is started and nobody is called: Start
// the transmitter for that. What the Spring Boot starter of the Java library does with
// easyssf.transmitter.
//
// It fails with ErrDisabled for a transmitter that is switched off and with a *ConfigError
// that names the keys of what is wrong.
func NewFromConfig(ctx context.Context, config Config, options ConfigOptions) (*Configured, error) {
	if !config.Enabled {
		return nil, ErrDisabled
	}
	found := &failures{}
	settings, receivers, oauth2 := config.validate(found, len(options.Authenticators) > 0)
	if err := found.err(); err != nil {
		return nil, err
	}
	built := options.Options
	log := orDiscard(built.Log)
	signer := options.Signer
	if signer == nil {
		configured, err := config.Signer()
		if err != nil {
			return nil, err
		}
		if configured == nil {
			if configured, err = GenerateKeySigner(); err != nil {
				return nil, err
			}
			log.Warn("The SSF transmitter signs with a key generated for this run, as neither easyssf.transmitter.signing.jwk-location " +
				"nor jwk-set-location is set: fine for development, but every instance and every start has another key")
		} else {
			log.Info("The SSF transmitter signs with a key of its configuration", "kid", configured.KeyID(), "published", configured.PublishedKeyIDs())
		}
		signer = configured
	}
	if built.ReceiverRegistrations == nil {
		built.ReceiverRegistrations = NewInMemoryReceiverRegistrationStore()
	}
	if built.PushSettings == nil {
		built.PushSettings = new(config.PushSettings())
	}
	if built.PollSettings == nil {
		built.PollSettings = new(config.PollSettings())
	}
	if config.MatchSubjectsByOrigin {
		// the matchers of the application, and the one the configuration asks for
		built.SubjectMatcher = AnySubjectMatcher(built.SubjectMatcher, URIOriginMatcher())
	}
	if config.PublicPushEndpointsOnly {
		policy := built.PushEndpointPolicy
		if policy == nil {
			policy = StandardPushEndpointPolicy()
		}
		built.PushEndpointPolicy = policy.And(PublicAddressesOnly(nil))
	}
	if len(settings.InsecurePushEndpointPatterns) > 0 {
		log.Warn("The SSF transmitter pushes SETs without TLS (easyssf.transmitter.insecure-push-endpoint-urls), which is for development only",
			"urls", settings.InsecurePushEndpointPatterns)
	}
	if !settings.SubjectManagementEnabled && settings.DefaultSubjects != DefaultSubjectsAll {
		// not refused: the application may register the subjects of the streams itself
		log.Warn("easyssf.transmitter.subject-management-enabled=false with easyssf.transmitter.default-subjects=none: no receiver can add " +
			"a subject, so a stream gets events only of the subjects the application registers for it itself, and none until it does")
	}
	if err := RegisterReceivers(ctx, built.ReceiverRegistrations, settings, receivers); err != nil {
		found.receiver(err)
		return nil, found.err()
	}
	transmitter, err := New(settings, signer, built)
	if err != nil {
		return nil, err
	}
	authenticators, err := FixedTokenAuthenticators(receivers, len(options.Authenticators) > 0)
	if err != nil {
		found.receiver(err)
		return nil, found.err()
	}
	dpop := options.DPoP
	if dpop == nil {
		if dpop, err = NewJWTDPoPProofVerifier(nil, built.Clock, 0); err != nil {
			return nil, err
		}
	}
	clients, err := OAuth2ReceiverAuthenticators(receivers, OAuth2ReceiversOptions{Settings: oauth2, Registrations: built.ReceiverRegistrations,
		Verifiers: options.Verifiers, Client: options.HTTPClient, DPoP: dpop, Clock: built.Clock, Log: built.Log})
	if err != nil {
		found.receiver(err)
		return nil, found.err()
	}
	authenticators = append(append(authenticators, clients...), options.Authenticators...)
	if len(authenticators) == 0 {
		log.Warn("No SSF receiver is configured at easyssf.transmitter.receivers and the application has no authenticator: " +
			"nobody can call the transmitter")
	}
	// the receivers of the configuration are the ones of this transmitter and of no other
	authenticator := ForIssuer(transmitter.Issuer(), AnyOf(authenticators...))
	endpoints, err := NewEndpointsOf(transmitter, authenticator)
	if err != nil {
		return nil, err
	}
	endpoints.MaxRequestSize = int(config.Endpoints.MaxRequestSize)
	endpoints.CORSDisabled = !config.Endpoints.CORS.Enabled
	return &Configured{Transmitter: transmitter, Endpoints: endpoints, Authenticator: authenticator, Receivers: receivers}, nil
}
