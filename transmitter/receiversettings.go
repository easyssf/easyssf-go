package transmitter

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"github.com/easyssf/easyssf-go/ssf"
)

// ReceiverSettings are a receiver as the configuration of an application names it: what is
// registered of it, and how it is known when it calls (SsfReceiverSettings in Java). An
// application reads these from its configuration and has them registered
// (RegisterReceivers) and authenticated (FixedTokenAuthenticators,
// OAuth2ReceiverAuthenticators) here, so that the rules are the same wherever the
// configuration comes from.
//
// A receiver is known in one of three ways:
//   - by a fixed access token;
//   - as a client of the authorization server the application is, or of one the application
//     has an authenticator for: it has no token here, and its client identifier is its name
//     unless another is given;
//   - as a client of another authorization server: its client identifier is unique there
//     only, so its registration is not found by it.
//
// A text that is empty or blank is one that is not set.
type ReceiverSettings struct {
	// Registration is what is registered of the receiver, with its name and without its
	// client, which StoredRegistration adds.
	Registration *ReceiverRegistration
	// AccessToken is the fixed access token the receiver calls with; "" for a client of an
	// authorization server.
	AccessToken string
	// ClientID is the identifier of the client the receiver is; "" for its name.
	ClientID string
	// ClientOfAnotherAuthorizationServer says whether the receiver is a client of another
	// authorization server than the one the application may be. It is one as well when
	// AuthorizationServer names that authorization server.
	ClientOfAnotherAuthorizationServer bool
	// AuthorizationServer is the issuer of the other authorization server the receiver is a
	// client of, the iss of its access tokens; "" if it is none or the issuer is not known.
	AuthorizationServer string
	// JWKSetURI is where the keys of that authorization server are; "" to find them through
	// its metadata.
	JWKSetURI string
	// Introspection is how that authorization server is asked about the access tokens of the
	// receiver (RFC 7662); nil for access tokens that are JWTs and verified here.
	Introspection *ReceiverIntrospection
}

// ReceiverIntrospection is how the introspection endpoint of an authorization server is
// called (RFC 7662, section 2.1): by a client that authenticates.
type ReceiverIntrospection struct {
	// URI is the introspection endpoint.
	URI string
	// ClientID is the client the transmitter calls it as.
	ClientID string
	// ClientSecret is the secret of that client.
	ClientSecret string
	// Authentication is how the client authenticates, "" for ClientSecretBasic.
	Authentication ClientAuthentication
	// AssertionAudience is the audience of the assertion of ClientSecretJWT, "" for the
	// issuer of the authorization server.
	AssertionAudience string
}

// String is the introspection without the secret.
func (i ReceiverIntrospection) String() string {
	return fmt.Sprintf("ReceiverIntrospection[uri=%s, clientId=%s, authentication=%s]", ssf.TextForMessage(i.URI), i.ClientID, i.Authentication)
}

// GoString is the introspection without the secret, as String.
func (i ReceiverIntrospection) GoString() string { return i.String() }

// LogValue is the introspection without the secret, for log/slog.
func (i ReceiverIntrospection) LogValue() slog.Value { return slog.StringValue(i.String()) }

func unlessBlank(text string) string {
	if strings.TrimSpace(text) == "" {
		return ""
	}
	return text
}

// Name is the name of the receiver, "" without a registration.
func (r ReceiverSettings) Name() string {
	if r.Registration == nil {
		return ""
	}
	return r.Registration.Name
}

// IsClient reports whether the receiver is a client of an authorization server and not one
// with a fixed token.
func (r ReceiverSettings) IsClient() bool { return unlessBlank(r.AccessToken) == "" }

// IsClientOfAnotherAuthorizationServer reports whether the receiver is a client of another
// authorization server than the one the application may be.
func (r ReceiverSettings) IsClientOfAnotherAuthorizationServer() bool {
	return r.ClientOfAnotherAuthorizationServer || unlessBlank(r.AuthorizationServer) != ""
}

// StoredRegistration is the registration of the receiver as it is stored, a copy. A client of
// the authorization server the application is has its client in it, by which its registration
// is found when it calls: the identifier that was given, or its name. A client of another
// authorization server has none, as a client identifier is unique at its authorization server
// only, and neither has a receiver with a fixed token.
func (r ReceiverSettings) StoredRegistration() (*ReceiverRegistration, error) {
	if r.Registration == nil {
		return nil, errors.New("a receiver needs a registration")
	}
	stored, err := r.Registration.Normalized()
	if err != nil {
		return nil, err
	}
	if r.IsClient() && !r.IsClientOfAnotherAuthorizationServer() {
		stored.ClientID = r.Name()
		if clientID := unlessBlank(r.ClientID); clientID != "" {
			stored.ClientID = clientID
		}
	}
	return stored, nil
}

// String is the receiver without its access token, which is a secret.
func (r ReceiverSettings) String() string {
	token := "(none)"
	if !r.IsClient() {
		token = "(set)"
	}
	return fmt.Sprintf("ReceiverSettings[name=%s, accessToken=%s, clientId=%s, clientOfAnotherAuthorizationServer=%t]", r.Name(), token,
		unlessBlank(r.ClientID), r.IsClientOfAnotherAuthorizationServer())
}

// GoString is the receiver without its access token, as String.
func (r ReceiverSettings) GoString() string { return r.String() }

// LogValue is the receiver without its access token, for log/slog.
func (r ReceiverSettings) LogValue() slog.Value { return slog.StringValue(r.String()) }

// check is what a receiver has to be like whoever knows it, checked where it is registered
// and where it is authenticated: an application that authenticates its receivers itself
// registers them all the same.
func (r ReceiverSettings) check() error {
	if r.Registration == nil || strings.TrimSpace(r.Registration.Name) == "" {
		return &ReceiverSettingsError{Receiver: r.Name(), Setting: ReceiverSettingName, Message: "A receiver needs a name"}
	}
	if r.Registration.Access <= AccessNone || r.Registration.Access > AccessManage {
		return &ReceiverSettingsError{Receiver: r.Name(), Setting: ReceiverSettingAccess, Message: "The access of a receiver is 'read' or 'manage'"}
	}
	if !r.IsClient() && (unlessBlank(r.ClientID) != "" || r.IsClientOfAnotherAuthorizationServer()) {
		return &ReceiverSettingsError{Receiver: r.Name(), Setting: ReceiverSettingAccessToken,
			Message: "A receiver has an access token or is a client of an authorization server, not both"}
	}
	return nil
}

// ReceiverSetting is a setting of a receiver that can be wrong (SsfReceiverSettingsException.
// Setting in Java). An application maps each onto the name the setting has in its
// configuration.
type ReceiverSetting int

const (
	// ReceiverSettingName is the name of the receiver. Go only: in Java a registration
	// without a name cannot be built.
	ReceiverSettingName ReceiverSetting = iota + 1
	// ReceiverSettingAccess is what the receiver may do.
	ReceiverSettingAccess
	// ReceiverSettingAccessToken is its fixed access token.
	ReceiverSettingAccessToken
	// ReceiverSettingClientID is the client it is.
	ReceiverSettingClientID
	// ReceiverSettingProfile is the version of the protocol it speaks.
	ReceiverSettingProfile
	// ReceiverSettingIssuer is the issuer of the authorization server whose client it is: not
	// named, or no URL of an authorization server, which the message says.
	ReceiverSettingIssuer
	// ReceiverSettingMetadataURI is where the metadata of that authorization server is, which
	// follows from its issuer: named when the issuer is known and its metadata is at no URL
	// that may be called.
	ReceiverSettingMetadataURI
	// ReceiverSettingJWKSetURI is where the keys of that authorization server are.
	ReceiverSettingJWKSetURI
	// ReceiverSettingIntrospection is that its access tokens are introspected at all.
	ReceiverSettingIntrospection
	// ReceiverSettingIntrospectionURI is the introspection endpoint.
	ReceiverSettingIntrospectionURI
	// ReceiverSettingIntrospectionClientID is the client the introspection endpoint is called
	// as.
	ReceiverSettingIntrospectionClientID
	// ReceiverSettingIntrospectionClientSecret is the secret of that client.
	ReceiverSettingIntrospectionClientSecret
	// ReceiverSettingRegistration is what is registered of the receiver beyond the settings
	// that have a name of their own: a pattern for push endpoints, an interval, a timeout.
	// Go only: in Java such a registration cannot be built.
	ReceiverSettingRegistration
)

//nolint:gosec // G101: the names of settings, no credentials
var receiverSettingNames = map[ReceiverSetting]string{
	ReceiverSettingName: "name", ReceiverSettingAccess: "access", ReceiverSettingAccessToken: "access-token",
	ReceiverSettingClientID: "client-id", ReceiverSettingProfile: "profile", ReceiverSettingIssuer: "issuer",
	ReceiverSettingMetadataURI: "metadata-uri", ReceiverSettingJWKSetURI: "jwk-set-uri", ReceiverSettingIntrospection: "introspection",
	ReceiverSettingIntrospectionURI: "introspection.uri", ReceiverSettingIntrospectionClientID: "introspection.client-id",
	ReceiverSettingIntrospectionClientSecret: "introspection.client-secret", ReceiverSettingRegistration: "registration",
}

// String is the setting in kebab-case, "unknown" for one that is none.
func (s ReceiverSetting) String() string {
	if name, known := receiverSettingNames[s]; known {
		return name
	}
	return "unknown"
}

// ReceiverSettingsError says that a receiver is configured in a way that cannot be: it names
// the receiver and which of its settings is wrong, so that an application can say it with the
// name the setting has in its configuration (SsfReceiverSettingsException in Java). Found with
// errors.As.
type ReceiverSettingsError struct {
	// Receiver is the name of the receiver, "" for what is wrong with the receivers as a
	// whole.
	Receiver string
	// Setting is the setting that is wrong.
	Setting ReceiverSetting
	// Value is the value that is wrong, where the setting has one and it may be shown: an
	// application reads a setting from more than one place and cannot tell from its own
	// configuration alone whether a setting is missing or which value was refused. "" for a
	// setting that is missing and where the value is not said.
	Value string
	// Message says what is wrong.
	Message string
}

// Error implements error.
func (e *ReceiverSettingsError) Error() string {
	if e.Receiver == "" {
		return fmt.Sprintf("receivers: %s: %s", e.Setting, e.Message)
	}
	return fmt.Sprintf("receiver %s: %s: %s", e.Receiver, e.Setting, e.Message)
}

// ValidateReceivers checks the receivers of a configuration against the transmitter they are
// receivers of, without registering them: for an application that keeps its receivers in a
// store of its own, where RegisterReceivers is not called. It fails with a
// *ReceiverSettingsError if a receiver has no name or no access, has a token and is a client
// as well, has a registration that is not valid, or speaks a profile the transmitter does not
// (Settings.Profiles).
func ValidateReceivers(settings Settings, receivers []ReceiverSettings) error {
	for _, receiver := range receivers {
		if err := receiver.check(); err != nil {
			return err
		}
		if err := receiver.Registration.Validate(); err != nil {
			return &ReceiverSettingsError{Receiver: receiver.Name(), Setting: ReceiverSettingRegistration, Message: err.Error()}
		}
		if profile := receiver.Registration.Profile; !settings.Speaks(profile) {
			return &ReceiverSettingsError{Receiver: receiver.Name(), Setting: ReceiverSettingProfile, Value: profile.String(),
				Message: fmt.Sprintf("The transmitter does not speak the profile %s of the receiver, it speaks %v", profile, settings.normalized().Profiles)}
		}
	}
	return nil
}

// RegisterReceivers registers the receivers of a configuration for a transmitter, each with
// its StoredRegistration, after ValidateReceivers found nothing. It fails with a
// *ReceiverSettingsError for what ValidateReceivers refuses and for a receiver that is the
// client another receiver of the transmitter is already, and with the error of the store if
// that fails; the receivers before the one that failed are registered then.
func RegisterReceivers(ctx context.Context, store ReceiverRegistrationStore, settings Settings, receivers []ReceiverSettings) error {
	if store == nil {
		return errors.New("store must not be nil")
	}
	if err := ValidateReceivers(settings, receivers); err != nil {
		return err
	}
	issuer := settings.normalized().Issuer
	for _, receiver := range receivers {
		registration, err := receiver.StoredRegistration()
		if err != nil {
			return &ReceiverSettingsError{Receiver: receiver.Name(), Setting: ReceiverSettingRegistration, Message: err.Error()}
		}
		if err := store.Save(ctx, issuer, registration); err != nil {
			if errors.Is(err, ErrReceiverClientTaken) {
				return &ReceiverSettingsError{Receiver: receiver.Name(), Setting: ReceiverSettingClientID, Value: registration.ClientID,
					Message: err.Error()}
			}
			return fmt.Errorf("receiver %s: %w", receiver.Name(), err)
		}
	}
	return nil
}

// FixedTokenAuthenticators are what knows the receivers of a configuration that call with a
// fixed access token, one for each of them, to be put together with AnyOf. The other
// receivers are clients of an authorization server and known by what knows its access tokens.
//
// clientsAreKnown says whether something knows a receiver by its client that is no client of
// another authorization server: the authorization server the application is itself, or an
// authenticator the application adds. It fails with a *ReceiverSettingsError if a receiver
// has no access, has a token and is a client as well, or has no token and nothing that knows
// it by its client.
func FixedTokenAuthenticators(receivers []ReceiverSettings, clientsAreKnown bool) ([]ReceiverAuthenticator, error) {
	var authenticators []ReceiverAuthenticator
	for _, receiver := range receivers {
		if err := receiver.check(); err != nil {
			return nil, err
		}
		if receiver.IsClient() {
			if !clientsAreKnown && !receiver.IsClientOfAnotherAuthorizationServer() {
				return nil, &ReceiverSettingsError{Receiver: receiver.Name(), Setting: ReceiverSettingAccessToken,
					Message: "The receiver needs an access token, or something that knows it by its client: the authorization server " +
						"whose client it is, or an authenticator of the application"}
			}
			continue
		}
		authenticator, err := NewFixedTokenAuthenticator(receiver.Name(), receiver.AccessToken, receiver.Registration.Access)
		if err != nil {
			return nil, &ReceiverSettingsError{Receiver: receiver.Name(), Setting: ReceiverSettingAccessToken, Message: err.Error()}
		}
		authenticators = append(authenticators, authenticator)
	}
	return authenticators, nil
}

// OAuth2ReceiversOptions are what OAuth2ReceiverAuthenticators puts its authenticators
// together with. The zero value verifies JWTs with the keys of their issuers, read with a
// client of its own, and knows no registrations.
type OAuth2ReceiversOptions struct {
	// Settings are what holds for all receivers; the zero value is DefaultOAuth2Settings but
	// for ClientCredentialsOnly, so start from that.
	Settings OAuth2Settings
	// Registrations is where receivers are registered, see
	// AccessTokenAuthenticator.Registrations; nowhere if nil.
	Registrations ReceiverRegistrationStore
	// Verifiers makes what verifies the access tokens of an issuer that are JWTs, with the
	// JWK Set URI a receiver names for it, "" if none does. JWTAccessTokenVerifier with
	// Client if nil.
	Verifiers func(ctx context.Context, issuer, jwkSetURI string) (AccessTokenVerifier, error)
	// Client calls the authorization servers: their metadata, their keys and their
	// introspection endpoints. A client of its own if nil.
	Client *http.Client
	// DPoP verifies DPoP proofs (RFC 9449); nil to refuse tokens that are bound to a key.
	DPoP DPoPProofVerifier
	// Clock tells the time for what is kept and for client assertions, time.Now if nil.
	Clock Clock
	// Log is where the authenticators log; discarded if nil.
	Log *slog.Logger
}

// OAuth2ReceiverAuthenticators puts together what knows the receivers of a configuration that
// are clients of other authorization servers: an authenticator over IssuerTokens for the ones
// whose access tokens are JWTs and verified here, and one over IntrospectedTokens for the
// ones whose authorization server is asked (SsfOAuth2Receivers in Java). The receivers with a
// fixed token, and the clients of the authorization server the application may be itself, are
// not looked at. It returns no authenticator if no receiver is such a client.
//
// What a configuration may not say is refused here, with a *ReceiverSettingsError: the issuer
// of a receiver is not known or no URL of an authorization server, two receivers are the same
// client of an authorization server, a JWK Set URI is no URL that may be called or two
// receivers of an authorization server name different ones, the metadata of an issuer without
// one is at no URL that may be called, a receiver is introspected that is no client of another
// authorization server, an introspection endpoint is no URL that may be called, its client or
// secret is missing or too short, two receivers of an authorization server name different
// ones, or more than one authorization server is to be asked.
func OAuth2ReceiverAuthenticators(receivers []ReceiverSettings, options OAuth2ReceiversOptions) ([]ReceiverAuthenticator, error) {
	settings := options.Settings
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	type client struct {
		OAuth2Client
		receiver string
	}
	var clients []client
	taken := map[OAuth2Client]bool{}
	jwkSetURIs := map[string]string{}
	introspections := map[string]ReceiverIntrospection{}
	var introspected []string
	for _, receiver := range receivers {
		name := receiver.Name()
		if !receiver.IsClient() || !receiver.IsClientOfAnotherAuthorizationServer() {
			if receiver.Introspection != nil {
				return nil, &ReceiverSettingsError{Receiver: name, Setting: ReceiverSettingIntrospection,
					Message: "Only the access tokens of another authorization server are introspected: name the authorization server " +
						"the receiver is a client of"}
			}
			continue
		}
		issuer := unlessBlank(receiver.AuthorizationServer)
		if issuer == "" {
			return nil, &ReceiverSettingsError{Receiver: name, Setting: ReceiverSettingIssuer,
				Message: "The issuer of the access tokens of the receiver is not known"}
		}
		// a client of another authorization server is named by its identifier there
		known := OAuth2Client{Issuer: issuer, ClientID: name}
		if clientID := unlessBlank(receiver.ClientID); clientID != "" {
			known.ClientID = clientID
		}
		if taken[known] {
			return nil, &ReceiverSettingsError{Receiver: name, Setting: ReceiverSettingClientID, Value: known.ClientID,
				Message: "Another receiver is the client " + known.ClientID + " of " + ssf.TextForMessage(issuer) + " already"}
		}
		taken[known] = true
		clients = append(clients, client{OAuth2Client: known, receiver: name})
		if jwkSetURI := unlessBlank(receiver.JWKSetURI); jwkSetURI != "" {
			// checked now and not with the first token, as an introspection endpoint is
			if !mayBeCalled(settings, jwkSetURI) {
				return nil, &ReceiverSettingsError{Receiver: name, Setting: ReceiverSettingJWKSetURI, Value: jwkSetURI,
					Message: "The JWK Set URI has to be an https URL, or an http one of this machine or one that is allowed for development"}
			}
			// one authorization server has its keys in one place
			if other, named := jwkSetURIs[issuer]; named && other != jwkSetURI {
				return nil, &ReceiverSettingsError{Receiver: name, Setting: ReceiverSettingJWKSetURI, Value: jwkSetURI,
					Message: "Another receiver of " + ssf.TextForMessage(issuer) + " names another JWK Set URI for it: say it at one of them"}
			}
			jwkSetURIs[issuer] = jwkSetURI
		}
		if receiver.Introspection != nil {
			introspection, err := checkedIntrospection(receiver, issuer, settings)
			if err != nil {
				return nil, err
			}
			// one authorization server is asked in one way
			other, named := introspections[issuer]
			if named && other != introspection {
				return nil, &ReceiverSettingsError{Receiver: name, Setting: ReceiverSettingIntrospectionURI,
					Message: "Another receiver of " + ssf.TextForMessage(issuer) + " names another introspection endpoint or client for it: say it at one of them"}
			}
			if !named {
				introspections[issuer] = introspection
				introspected = append(introspected, issuer)
			}
		}
	}
	if len(introspected) > 1 {
		// an opaque token does not say whose it is: with two authorization servers to ask,
		// the token of the one would be shown to the other (RFC 7662, section 4)
		return nil, &ReceiverSettingsError{Setting: ReceiverSettingIntrospection,
			Message: "The access tokens of more than one authorization server are to be introspected: " + strings.Join(forMessages(introspected), ", ") +
				". An opaque token does not say which of them issued it and would be shown to all of them. Introspect at one, and " +
				"have the others issue JWTs, or add an authenticator that knows which token goes where"}
	}
	if len(clients) == 0 {
		return nil, nil
	}
	// what is wrong with an issuer itself, which no setting for development would put right: of
	// every client, also one whose keys are named or whose tokens are asked about, for which
	// the metadata of the issuer is not read
	for _, known := range clients {
		if _, err := CheckAuthorizationServerIssuer(known.Issuer); err != nil {
			return nil, &ReceiverSettingsError{Receiver: known.receiver, Setting: ReceiverSettingIssuer, Value: known.Issuer, Message: err.Error()}
		}
	}
	// the receivers of an issuer that is asked are all asked about
	verified := map[OAuth2Client]string{}
	for _, known := range clients {
		if _, asked := introspections[known.Issuer]; asked {
			continue
		}
		verified[known.OAuth2Client] = known.receiver
		// the metadata is read with the first token: where it may not be read at all is said
		// now, as it is of a JWK Set URI
		if _, named := jwkSetURIs[known.Issuer]; named {
			continue
		}
		if !AuthorizationServerMetadataMayBeRead(known.Issuer, settings) {
			return nil, &ReceiverSettingsError{Receiver: known.receiver, Setting: ReceiverSettingMetadataURI, Value: known.Issuer,
				Message: "The metadata of the issuer has to be at an https URL, or an http one of this machine or one that is allowed " +
					"for development"}
		}
	}
	log := orDiscard(options.Log)
	var authenticators []ReceiverAuthenticator
	if len(verified) > 0 {
		verifiers := options.Verifiers
		if verifiers == nil {
			library := JWTAccessTokenVerifiers(options.Client, settings, jwkSetURIs)
			verifiers = func(ctx context.Context, issuer, _ string) (AccessTokenVerifier, error) { return library(ctx, issuer) }
		}
		tokens, err := NewIssuerTokens(verified, func(ctx context.Context, issuer string) (AccessTokenVerifier, error) {
			return verifiers(ctx, issuer, jwkSetURIs[issuer])
		}, settings)
		if err != nil {
			return nil, err
		}
		tokens.Clock, tokens.Log = options.Clock, options.Log
		authenticator, err := options.authenticator(tokens)
		if err != nil {
			return nil, err
		}
		authenticators = append(authenticators, authenticator)
	}
	for _, issuer := range introspected {
		introspection := introspections[issuer]
		names := map[string]string{}
		for _, known := range clients {
			if known.Issuer == issuer {
				names[known.ClientID] = known.receiver
			}
		}
		introspector, err := NewHTTPTokenIntrospector(introspection.URI, introspection.ClientID, introspection.ClientSecret, settings,
			IntrospectorOptions{Authentication: introspection.Authentication, Audience: introspection.AssertionAudience, Client: options.Client,
				Clock: options.Clock})
		if err != nil {
			return nil, &ReceiverSettingsError{Setting: ReceiverSettingIntrospection, Message: err.Error()}
		}
		tokens, err := NewIntrospectedTokens(issuer, names, introspector, settings)
		if err != nil {
			return nil, err
		}
		tokens.Clock, tokens.Log = options.Clock, options.Log
		authenticator, err := options.authenticator(tokens)
		if err != nil {
			return nil, err
		}
		authenticators = append(authenticators, authenticator)
		log.Info("The access tokens of an authorization server are introspected", "issuer", ssf.TextForMessage(issuer), "endpoint", ssf.TextForMessage(introspection.URI))
	}
	names := make([]string, 0, len(clients))
	for _, known := range clients {
		names = append(names, known.receiver)
	}
	log.Info("SSF receivers that are clients of other authorization servers", "receivers", names)
	return authenticators, nil
}

func (o OAuth2ReceiversOptions) authenticator(source AccessTokenSource) (*AccessTokenAuthenticator, error) {
	authenticator, err := NewAccessTokenAuthenticator(source, o.Settings)
	if err != nil {
		return nil, err
	}
	authenticator.Registrations, authenticator.DPoP, authenticator.Log = o.Registrations, o.DPoP, o.Log
	return authenticator, nil
}

// mayBeCalled reports whether the text is a URL the transmitter calls an authorization server
// at.
func mayBeCalled(settings OAuth2Settings, text string) bool {
	target, err := url.Parse(text)
	return err == nil && settings.AllowsURL(target)
}

// checkedIntrospection is the introspection of a receiver with what it leaves to its
// defaults. RFC 7662, section 2.1: the endpoint is called by a client that authenticates, and
// with TLS, as the token and the secret go there.
func checkedIntrospection(receiver ReceiverSettings, issuer string, settings OAuth2Settings) (ReceiverIntrospection, error) {
	introspection := *receiver.Introspection
	refused := func(setting ReceiverSetting, value, message string) (ReceiverIntrospection, error) {
		return ReceiverIntrospection{}, &ReceiverSettingsError{Receiver: receiver.Name(), Setting: setting, Value: value, Message: message}
	}
	if !mayBeCalled(settings, introspection.URI) {
		return refused(ReceiverSettingIntrospectionURI, introspection.URI,
			"The introspection endpoint has to be an https URL, or an http one of this machine or one that is allowed for development")
	}
	if unlessBlank(introspection.ClientID) == "" {
		return refused(ReceiverSettingIntrospectionClientID, "", "The client the transmitter calls the introspection endpoint as is not set")
	}
	if unlessBlank(introspection.ClientSecret) == "" {
		return refused(ReceiverSettingIntrospectionClientSecret, "",
			"The secret of the client the transmitter calls the introspection endpoint as is not set")
	}
	switch introspection.Authentication {
	case "":
		introspection.Authentication = ClientSecretBasic
	case ClientSecretBasic, ClientSecretPost:
	case ClientSecretJWT:
		// RFC 7518, section 3.2: the secret is the key of HS256
		if len(introspection.ClientSecret) < minSecretLengthForJWT {
			return refused(ReceiverSettingIntrospectionClientSecret, "", fmt.Sprintf(
				"The secret of the client is too short to sign with: client_secret_jwt needs %d bytes or more", minSecretLengthForJWT))
		}
	default:
		return refused(ReceiverSettingIntrospection, string(introspection.Authentication),
			"The client authentication is client_secret_basic, client_secret_post or client_secret_jwt")
	}
	// RFC 7523, section 3 leaves open how the authorization server is named
	if unlessBlank(introspection.AssertionAudience) == "" {
		introspection.AssertionAudience = issuer
	}
	return introspection, nil
}

// forMessages are URLs as a message may have them, see ssf.TextForMessage.
func forMessages(urls []string) []string {
	shown := make([]string, 0, len(urls))
	for _, text := range urls {
		shown = append(shown, ssf.TextForMessage(text))
	}
	return shown
}
