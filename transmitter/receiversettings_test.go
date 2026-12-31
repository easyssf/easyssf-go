package transmitter_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/transmitter"
)

// SsfReceiverSettingsTests: the receivers a configuration names, which of them are refused,
// how the others are registered and which are known by a fixed token.

type receiverChange = func(receiver *transmitter.ReceiverSettings)

func receiverNamed(name string, changes ...receiverChange) transmitter.ReceiverSettings {
	receiver := transmitter.ReceiverSettings{Registration: transmitter.NewReceiverRegistration(name)}
	for _, change := range changes {
		change(&receiver)
	}
	return receiver
}

func withToken(token string) receiverChange {
	return func(receiver *transmitter.ReceiverSettings) { receiver.AccessToken = token }
}

func withClientID(clientID string) receiverChange {
	return func(receiver *transmitter.ReceiverSettings) { receiver.ClientID = clientID }
}

func withAccess(access transmitter.ReceiverAccess) receiverChange {
	return func(receiver *transmitter.ReceiverSettings) { receiver.Registration.Access = access }
}

func ofAnotherAuthorizationServer(receiver *transmitter.ReceiverSettings) {
	receiver.ClientOfAnotherAuthorizationServer = true
}

// assertSettingRefused checks that an error names the receiver and the setting.
func assertSettingRefused(t *testing.T, err error, receiver string, setting transmitter.ReceiverSetting) transmitter.ReceiverSettingsError {
	t.Helper()
	var refused *transmitter.ReceiverSettingsError
	if !errors.As(err, &refused) {
		t.Fatalf("not refused as a setting of a receiver: %v", err)
	}
	if refused.Receiver != receiver || refused.Setting != setting {
		t.Fatalf("refused %q of %q, expected %q of %q: %v", refused.Setting, refused.Receiver, setting, receiver, err)
	}
	// a copy, which is no error a caller would have to look at
	return *refused
}

func assertNoFixedToken(t *testing.T, setting transmitter.ReceiverSetting, clientsAreKnown bool, receiver transmitter.ReceiverSettings) {
	t.Helper()
	_, err := transmitter.FixedTokenAuthenticators([]transmitter.ReceiverSettings{receiver}, clientsAreKnown)
	assertSettingRefused(t, err, receiver.Name(), setting)
}

func TestReceiverWithoutAccessIsRefused(t *testing.T) {
	assertNoFixedToken(t, transmitter.ReceiverSettingAccess, false, receiverNamed("acme", withAccess(transmitter.AccessNone), withToken("token")))
	// the zero value of a registration is one without access
	assertNoFixedToken(t, transmitter.ReceiverSettingAccess, false,
		transmitter.ReceiverSettings{Registration: &transmitter.ReceiverRegistration{Name: "acme"}, AccessToken: "token"})
}

func TestReceiverWithoutANameIsRefused(t *testing.T) {
	assertNoFixedToken(t, transmitter.ReceiverSettingName, false, transmitter.ReceiverSettings{AccessToken: "token"})
	assertNoFixedToken(t, transmitter.ReceiverSettingName, false, receiverNamed(" ", withToken("token")))
}

func TestReceiverThatNothingKnowsIsRefused(t *testing.T) {
	// no token, and no authorization server whose client it could be
	assertNoFixedToken(t, transmitter.ReceiverSettingAccessToken, false, receiverNamed("acme"))
	assertNoFixedToken(t, transmitter.ReceiverSettingAccessToken, false, receiverNamed("acme", withToken(" "), withClientID("acme-client")))
}

func TestReceiverWithATokenThatIsAClientAsWellIsRefused(t *testing.T) {
	assertNoFixedToken(t, transmitter.ReceiverSettingAccessToken, true, receiverNamed("acme", withToken("token"), withClientID("acme-client")))
	assertNoFixedToken(t, transmitter.ReceiverSettingAccessToken, false, receiverNamed("acme", withToken("token"), ofAnotherAuthorizationServer))
}

// An application that authenticates its receivers itself never asks for the authenticators of
// the ones with a token: what a receiver has to be like is checked where it is registered as
// well.
func TestReceiverThatCannotBeIsNotRegisteredEither(t *testing.T) {
	store := transmitter.NewInMemoryReceiverRegistrationStore()
	settings := transmitter.NewSettings(issuer)
	register := func(receiver transmitter.ReceiverSettings) error {
		return transmitter.RegisterReceivers(ctx, store, settings, []transmitter.ReceiverSettings{receiver})
	}
	assertSettingRefused(t, register(receiverNamed("acme", withAccess(transmitter.AccessNone), withToken("token"))), "acme",
		transmitter.ReceiverSettingAccess)
	assertSettingRefused(t, register(receiverNamed("globex", withToken("token"), withClientID("globex-client"))), "globex",
		transmitter.ReceiverSettingAccessToken)
	// what a registration may not say is said of the receiver as well
	assertSettingRefused(t, register(receiverNamed("initech", withToken("token"), func(receiver *transmitter.ReceiverSettings) {
		receiver.Registration.PushEndpointPatterns = []string{"https://*.example/*/push"}
	})), "initech", transmitter.ReceiverSettingRegistration)
	for _, name := range []string{"acme", "globex", "initech"} {
		if found, _ := store.FindByName(ctx, issuer, name); found != nil {
			t.Fatalf("%s is registered", name)
		}
	}
}

func TestReceiverOfAProfileTheTransmitterDoesNotSpeakIsRefused(t *testing.T) {
	store := transmitter.NewInMemoryReceiverRegistrationStore()
	legacy := []transmitter.ReceiverSettings{receiverNamed("legacy", withToken("token"), func(receiver *transmitter.ReceiverSettings) {
		receiver.Registration.Profile = ssf.ProfileSSECAEP
	})}
	assertSettingRefused(t, transmitter.RegisterReceivers(ctx, store, transmitter.NewSettings(issuer), legacy), "legacy",
		transmitter.ReceiverSettingProfile)
	assertSettingRefused(t, transmitter.ValidateReceivers(transmitter.NewSettings(issuer), legacy), "legacy", transmitter.ReceiverSettingProfile)
	if found, _ := store.FindByName(ctx, issuer, "legacy"); found != nil {
		t.Fatal("legacy is registered")
	}
}

func TestTwoReceiversThatAreTheSameClientAreRefused(t *testing.T) {
	err := transmitter.RegisterReceivers(ctx, transmitter.NewInMemoryReceiverRegistrationStore(), transmitter.NewSettings(issuer),
		[]transmitter.ReceiverSettings{receiverNamed("acme", withClientID("shared")), receiverNamed("globex", withClientID("shared"))})
	assertSettingRefused(t, err, "globex", transmitter.ReceiverSettingClientID)
}

// refusingStore is a store that is away.
type refusingStore struct {
	transmitter.ReceiverRegistrationStore
}

func (refusingStore) Save(context.Context, string, *transmitter.ReceiverRegistration) error {
	return errors.New("the database is away")
}

func TestStoreThatFailsIsNoSettingOfAReceiver(t *testing.T) {
	err := transmitter.RegisterReceivers(ctx, refusingStore{}, transmitter.NewSettings(issuer),
		[]transmitter.ReceiverSettings{receiverNamed("acme", withToken("token"))})
	var refused *transmitter.ReceiverSettingsError
	if err == nil || errors.As(err, &refused) || !strings.Contains(err.Error(), "acme") {
		t.Fatalf("expected the error of the store, with the receiver: %v", err)
	}
}

func TestReceiversWithATokenAreKnownByItAndClientsAreLeftToTheirAuthorizationServer(t *testing.T) {
	receivers := []transmitter.ReceiverSettings{
		receiverNamed("fixed", withToken("fixed-token")),
		receiverNamed("reader", withToken("reader-token"), withAccess(transmitter.AccessRead)),
		receiverNamed("client"),
		receiverNamed("foreign", withClientID("ssf-client"), ofAnotherAuthorizationServer),
	}
	known, err := transmitter.FixedTokenAuthenticators(receivers, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(known) != 2 {
		t.Fatalf("%d authenticators", len(known))
	}
	authenticator := transmitter.AnyOf(known...)
	if fixed := authenticateBearer(t, authenticator, "fixed-token"); fixed.Receiver != "fixed" || fixed.Access != transmitter.AccessManage {
		t.Fatalf("%+v", fixed)
	}
	if reader := authenticateBearer(t, authenticator, "reader-token"); reader.Receiver != "reader" || reader.Access != transmitter.AccessRead {
		t.Fatalf("%+v", reader)
	}
	if authenticateBearer(t, authenticator, "another").IsAuthenticated() {
		t.Fatal("another token is known")
	}
	// the token is a secret, and so is the one of the client that asks
	introspection := transmitter.ReceiverIntrospection{URI: acmeAS + "/introspect", ClientID: "transmitter", ClientSecret: longSecret}
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		if text := fmt.Sprintf(format, receivers[0]); strings.Contains(text, "fixed-token") || !strings.Contains(text, "fixed") {
			t.Fatalf("%s of a receiver: %s", format, text)
		}
		if text := fmt.Sprintf(format, introspection); strings.Contains(text, longSecret) {
			t.Fatalf("%s shows the secret: %s", format, text)
		}
		if text := fmt.Sprintf(format, &introspection); strings.Contains(text, longSecret) {
			t.Fatalf("%s of a pointer shows the secret: %s", format, text)
		}
	}
}

func TestClientOfTheApplicationIsFoundByItsClientAndOneOfAnotherAuthorizationServerIsNot(t *testing.T) {
	store := transmitter.NewInMemoryReceiverRegistrationStore()
	named := receiverNamed("named")
	err := transmitter.RegisterReceivers(ctx, store, transmitter.NewSettings(issuer), []transmitter.ReceiverSettings{
		receiverNamed("fixed", withToken("token")), named, receiverNamed("other", withClientID("other-client")),
		receiverNamed("foreign", withClientID("ssf-client"), ofAnotherAuthorizationServer)})
	if err != nil {
		t.Fatal(err)
	}
	if fixed, _ := store.FindByName(ctx, issuer, "fixed"); fixed == nil || fixed.ClientID != "" {
		t.Fatalf("%+v", fixed)
	}
	// the name of a receiver is the identifier of its client, unless it names another
	if found, _ := store.FindByClientID(ctx, issuer, "named"); found == nil || found.Name != "named" {
		t.Fatalf("%+v", found)
	}
	// the registration of the configuration is not changed by that
	if named.Registration.ClientID != "" {
		t.Fatalf("the registration of the configuration has the client %s", named.Registration.ClientID)
	}
	if found, _ := store.FindByClientID(ctx, issuer, "other-client"); found == nil || found.Name != "other" {
		t.Fatalf("%+v", found)
	}
	// unique at its authorization server only
	if found, _ := store.FindByClientID(ctx, issuer, "ssf-client"); found != nil {
		t.Fatalf("%+v", found)
	}
	if foreign, _ := store.FindByName(ctx, issuer, "foreign"); foreign == nil {
		t.Fatal("foreign is not registered")
	}
}

// SsfOAuth2ReceiversTests: the receivers of a configuration that are clients of other
// authorization servers, what a configuration may not say, and which receiver is known by
// what.

// oauth2Receivers puts the authenticators of receivers together and notes who was asked. It is
// the transport of the client that calls the introspection endpoints.
type oauth2Receivers struct {
	t *testing.T
	// verifiersAskedFor are the issuers a verifier was asked for, with the JWK Set URI it was
	// given.
	verifiersAskedFor []string
	// introspected are the introspection endpoints that were called.
	introspected []string
	store        *transmitter.InMemoryReceiverRegistrationStore
}

func newOAuth2Receivers(t *testing.T) *oauth2Receivers {
	return &oauth2Receivers{t: t, store: transmitter.NewInMemoryReceiverRegistrationStore()}
}

func (o *oauth2Receivers) RoundTrip(request *http.Request) (*http.Response, error) {
	o.introspected = append(o.introspected, request.URL.String())
	body := `{"active":true,"iss":"` + globexAS + `","client_id":"ssf-client","sub":"ssf-client","scope":"ssf.read","aud":"` +
		oauthTransmitter + `"}`
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(body)), Request: request}, nil
}

func (o *oauth2Receivers) authenticators(settings transmitter.OAuth2Settings, receivers ...transmitter.ReceiverSettings) ([]transmitter.ReceiverAuthenticator, error) {
	return transmitter.OAuth2ReceiverAuthenticators(receivers, transmitter.OAuth2ReceiversOptions{
		Settings: settings, Registrations: o.store, Client: &http.Client{Transport: o},
		Verifiers: func(_ context.Context, issuer, jwkSetURI string) (transmitter.AccessTokenVerifier, error) {
			o.verifiersAskedFor = append(o.verifiersAskedFor, issuer+" "+jwkSetURI)
			return verifierFunc(func(context.Context, string) (ssf.Claims, error) {
				return ssf.Claims{"iss": issuer, "aud": oauthTransmitter, "client_id": "ssf-client", "sub": "ssf-client", "scope": "ssf.manage"}, nil
			}), nil
		}})
}

func (o *oauth2Receivers) assertRefused(receiver string, setting transmitter.ReceiverSetting, receivers ...transmitter.ReceiverSettings) transmitter.ReceiverSettingsError {
	o.t.Helper()
	_, err := o.authenticators(transmitter.DefaultOAuth2Settings(), receivers...)
	return assertSettingRefused(o.t, err, receiver, setting)
}

// clientOf is the receiver that is the client ssf-client of an authorization server.
func clientOf(name, authorizationServer string, changes ...receiverChange) transmitter.ReceiverSettings {
	return receiverNamed(name, append([]receiverChange{withClientID("ssf-client"), func(receiver *transmitter.ReceiverSettings) {
		receiver.AuthorizationServer = authorizationServer
	}}, changes...)...)
}

func withKeysAt(jwkSetURI string) receiverChange {
	return func(receiver *transmitter.ReceiverSettings) { receiver.JWKSetURI = jwkSetURI }
}

func askedAt(uri string) receiverChange {
	return asked(transmitter.ReceiverIntrospection{URI: uri, ClientID: "transmitter", ClientSecret: "secret"})
}

func asked(introspection transmitter.ReceiverIntrospection) receiverChange {
	return func(receiver *transmitter.ReceiverSettings) { receiver.Introspection = &introspection }
}

func TestClientOfAnAuthorizationServerNobodyNamesIsRefused(t *testing.T) {
	newOAuth2Receivers(t).assertRefused("acme", transmitter.ReceiverSettingIssuer, receiverNamed("acme", ofAnotherAuthorizationServer))
}

// The issuer is known, and where its metadata is may not be called: another setting than an
// issuer nobody names, so that an application can say what to do about it.
func TestClientOfAnAuthorizationServerWhoseMetadataMayNotBeCalledIsRefused(t *testing.T) {
	refused := newOAuth2Receivers(t).assertRefused("acme", transmitter.ReceiverSettingMetadataURI,
		clientOf("acme", "http://login.acme.example/realm"))
	if refused.Value != "http://login.acme.example/realm" {
		t.Fatalf("value %q", refused.Value)
	}
}

func TestSameClientOfAnAuthorizationServerTwiceIsRefused(t *testing.T) {
	newOAuth2Receivers(t).assertRefused("second", transmitter.ReceiverSettingClientID, clientOf("first", acmeAS), clientOf("second", acmeAS))
}

// Checked when the authenticators are put together and not with the first token, where it
// would be a warning in the log and a 401 for the receiver.
func TestJWKSetURIThatIsNotSecureOrNamedTwiceIsRefused(t *testing.T) {
	o := newOAuth2Receivers(t)
	o.assertRefused("acme", transmitter.ReceiverSettingJWKSetURI, clientOf("acme", acmeAS, withKeysAt("http://login.acme.example/keys")))
	o.assertRefused("acme", transmitter.ReceiverSettingJWKSetURI, clientOf("acme", acmeAS, withKeysAt("not a url")))
	// one authorization server has its keys in one place
	o.assertRefused("second", transmitter.ReceiverSettingJWKSetURI, clientOf("first", acmeAS, withKeysAt(acmeAS+"/keys")),
		clientOf("second", acmeAS, withClientID("other-client"), withKeysAt(acmeAS+"/other-keys")))
	authenticators, err := o.authenticators(transmitter.DefaultOAuth2Settings(), clientOf("first", acmeAS, withKeysAt(acmeAS+"/keys")),
		clientOf("second", acmeAS, withClientID("other-client"), withKeysAt(acmeAS+"/keys")),
		clientOf("third", acmeAS, withClientID("third-client")))
	if err != nil || len(authenticators) != 1 {
		t.Fatalf("%d authenticators, %v", len(authenticators), err)
	}
}

// In development an authorization server is often reached without TLS, at a host name of a
// container network. That is allowed where it is said, for the URLs that are named and no
// others.
func TestURLWithoutTLSIsCalledWhereThatIsAllowed(t *testing.T) {
	o := newOAuth2Receivers(t)
	development := transmitter.DefaultOAuth2Settings()
	development.InsecureURLPatterns = []string{"http://keycloak:8080/*"}
	keys := clientOf("acme", "http://keycloak:8080/realms/acme", withKeysAt("http://keycloak:8080/realms/acme/keys"))
	introspected := clientOf("globex", "http://keycloak:8080/realms/globex", askedAt("http://keycloak:8080/realms/globex/introspect"))
	o.assertRefused("acme", transmitter.ReceiverSettingJWKSetURI, keys)
	o.assertRefused("globex", transmitter.ReceiverSettingIntrospectionURI, introspected)
	if authenticators, err := o.authenticators(development, keys, introspected); err != nil || len(authenticators) != 2 {
		t.Fatalf("%d authenticators, %v", len(authenticators), err)
	}
	// another host is not allowed with it
	_, err := o.authenticators(development, clientOf("acme", acmeAS, withKeysAt("http://login.acme.example/keys")))
	assertSettingRefused(t, err, "acme", transmitter.ReceiverSettingJWKSetURI)
	// a pattern for https would allow nothing that is not allowed
	secure := transmitter.DefaultOAuth2Settings()
	secure.InsecureURLPatterns = []string{"https://keycloak/*"}
	if _, err := o.authenticators(secure, keys); err == nil {
		t.Fatal("a pattern for https is taken")
	}
}

func TestIntrospectionForAReceiverThatIsNoClientOfAnotherAuthorizationServerIsRefused(t *testing.T) {
	o := newOAuth2Receivers(t)
	o.assertRefused("fixed", transmitter.ReceiverSettingIntrospection, receiverNamed("fixed", withToken("token"), askedAt(acmeAS+"/introspect")))
	o.assertRefused("own", transmitter.ReceiverSettingIntrospection, receiverNamed("own", askedAt(acmeAS+"/introspect")))
}

func TestIntrospectionEndpointThatIsNotSecureOrHasNoClientIsRefused(t *testing.T) {
	o := newOAuth2Receivers(t)
	endpoint := acmeAS + "/introspect"
	// RFC 7662, section 4: the token and the secret of the client go there
	o.assertRefused("acme", transmitter.ReceiverSettingIntrospectionURI, clientOf("acme", acmeAS, askedAt("http://login.acme.example/introspect")))
	o.assertRefused("acme", transmitter.ReceiverSettingIntrospectionURI, clientOf("acme", acmeAS, askedAt("")))
	o.assertRefused("acme", transmitter.ReceiverSettingIntrospectionURI, clientOf("acme", acmeAS, askedAt("not a url")))
	o.assertRefused("acme", transmitter.ReceiverSettingIntrospectionClientID, clientOf("acme", acmeAS,
		asked(transmitter.ReceiverIntrospection{URI: endpoint, ClientID: " ", ClientSecret: "secret"})))
	o.assertRefused("acme", transmitter.ReceiverSettingIntrospectionClientSecret, clientOf("acme", acmeAS,
		asked(transmitter.ReceiverIntrospection{URI: endpoint, ClientID: "transmitter"})))
	// RFC 7518, section 3.2: the secret is the key of HS256
	short := o.assertRefused("acme", transmitter.ReceiverSettingIntrospectionClientSecret, clientOf("acme", acmeAS,
		asked(transmitter.ReceiverIntrospection{URI: endpoint, ClientID: "transmitter", ClientSecret: "short",
			Authentication: transmitter.ClientSecretJWT})))
	// the secret is not what an error shows
	if short.Value != "" || !strings.Contains(short.Error(), "too short to sign") {
		t.Fatalf("%v with the value %q", short, short.Value)
	}
	// a way to authenticate that is not known here
	o.assertRefused("acme", transmitter.ReceiverSettingIntrospection, clientOf("acme", acmeAS,
		asked(transmitter.ReceiverIntrospection{URI: endpoint, ClientID: "transmitter", ClientSecret: "secret", Authentication: "private_key_jwt"})))
}

func TestTwoWaysToAskOneAuthorizationServerAreRefused(t *testing.T) {
	newOAuth2Receivers(t).assertRefused("second", transmitter.ReceiverSettingIntrospectionURI,
		clientOf("first", acmeAS, askedAt(acmeAS+"/introspect")),
		clientOf("second", acmeAS, withClientID("other-client"), askedAt(acmeAS+"/other")))
}

func TestTwoAuthorizationServersToAskAreRefused(t *testing.T) {
	// an opaque token does not say whose it is, and would be shown to both
	newOAuth2Receivers(t).assertRefused("", transmitter.ReceiverSettingIntrospection,
		clientOf("acme", acmeAS, askedAt(acmeAS+"/introspect")), clientOf("globex", globexAS, askedAt(globexAS+"/introspect")))
}

func TestReceiversWithATokenAndClientsOfTheApplicationAreLeftToOthers(t *testing.T) {
	authenticators, err := newOAuth2Receivers(t).authenticators(transmitter.DefaultOAuth2Settings(),
		receiverNamed("fixed", withToken("token")), receiverNamed("own"))
	if err != nil || len(authenticators) != 0 {
		t.Fatalf("%d authenticators, %v", len(authenticators), err)
	}
}

func TestReceiverIsKnownByAVerifiedTokenOrByWhatItsAuthorizationServerSays(t *testing.T) {
	o := newOAuth2Receivers(t)
	authenticators, err := o.authenticators(transmitter.DefaultOAuth2Settings(), clientOf("acme", acmeAS, withKeysAt(acmeAS+"/keys")),
		clientOf("globex", globexAS, askedAt(globexAS+"/introspect"), withAccess(transmitter.AccessRead)))
	if err != nil || len(authenticators) != 2 {
		t.Fatalf("%d authenticators, %v", len(authenticators), err)
	}
	authenticator := transmitter.AnyOf(authenticators...)

	// a JWT of acme: verified here, with the keys that were named
	acme := authenticateBearer(t, authenticator, accessToken(t, acmeKey, acmeAS, nil))
	if acme.Receiver != "acme" || acme.Access != transmitter.AccessManage {
		t.Fatalf("%+v", acme)
	}
	if len(o.verifiersAskedFor) != 1 || o.verifiersAskedFor[0] != acmeAS+" "+acmeAS+"/keys" {
		t.Fatalf("verifiers asked for: %v", o.verifiersAskedFor)
	}
	if len(o.introspected) != 0 {
		t.Fatalf("introspected: %v", o.introspected)
	}

	// an opaque token: globex is asked, and nobody else. The answer allows reading.
	globex := authenticateBearer(t, authenticator, "opaque")
	if globex.Receiver != "globex" || globex.Access != transmitter.AccessRead {
		t.Fatalf("%+v", globex)
	}
	if len(o.introspected) != 1 || o.introspected[0] != globexAS+"/introspect" {
		t.Fatalf("introspected: %v", o.introspected)
	}
}

// The registration of a receiver limits what its token allows, also for a client of another
// authorization server, whose registration is found by its name.
func TestReceiverOfAConfigurationHasAtMostTheAccessOfItsRegistration(t *testing.T) {
	o := newOAuth2Receivers(t)
	reader := clientOf("acme", acmeAS, withAccess(transmitter.AccessRead))
	if err := transmitter.RegisterReceivers(ctx, o.store, transmitter.NewSettings(oauthTransmitter), []transmitter.ReceiverSettings{reader}); err != nil {
		t.Fatal(err)
	}
	authenticators, err := o.authenticators(transmitter.DefaultOAuth2Settings(), reader)
	if err != nil || len(authenticators) != 1 {
		t.Fatalf("%d authenticators, %v", len(authenticators), err)
	}
	// the token has ssf.manage
	acme := authenticateBearer(t, authenticators[0], accessToken(t, acmeKey, acmeAS, nil))
	if acme.Receiver != "acme" || acme.Access != transmitter.AccessRead {
		t.Fatalf("%+v", acme)
	}
}

func TestMetadataDiscoveryRequiresAnIssuerWithAHost(t *testing.T) {
	// said of the issuer, and not as metadata that may not be called: no setting for
	// development puts it right
	refused := newOAuth2Receivers(t).assertRefused("acme", transmitter.ReceiverSettingIssuer, clientOf("acme", "https:/login.acme.example/realm"))
	// the value that was refused: an application may have it from elsewhere
	if refused.Value != "https:/login.acme.example/realm" || !strings.Contains(refused.Error(), "needs a host") {
		t.Fatalf("%v with the value %q", refused, refused.Value)
	}
}

func TestMetadataDiscoveryRequiresAnIssuerWithoutQueryAndFragment(t *testing.T) {
	// RFC 8414, section 2
	o := newOAuth2Receivers(t)
	o.assertRefused("acme", transmitter.ReceiverSettingIssuer, clientOf("acme", "https://login.acme.example/realm?tenant=1"))
	o.assertRefused("acme", transmitter.ReceiverSettingIssuer, clientOf("acme", "https://login.acme.example/realm#top"))
}

// An issuer with user information is refused whatever is read of it: also where the keys are
// named or the tokens are asked about, and the metadata of the issuer is not read at all.
func TestIssuerWithUserInformationIsRefusedHoweverItsTokensAreChecked(t *testing.T) {
	o := newOAuth2Receivers(t)
	withPassword := "https://user:issuer-secret@login.acme.example"
	for _, receiver := range []transmitter.ReceiverSettings{clientOf("acme", withPassword), clientOf("acme", withPassword, withKeysAt(acmeAS+"/keys")),
		clientOf("acme", withPassword, askedAt(acmeAS+"/introspect"))} {
		refused := o.assertRefused("acme", transmitter.ReceiverSettingIssuer, receiver)
		if !strings.Contains(refused.Error(), "user information") || strings.Contains(refused.Error(), "issuer-secret") {
			t.Fatal(refused)
		}
	}
}

// A URL of an authorization server with user information, a password in a URL, is never
// called.
func TestURLOfAnAuthorizationServerWithUserInformationIsNeverCalled(t *testing.T) {
	development := transmitter.DefaultOAuth2Settings()
	development.InsecureURLPatterns = []string{"http://keycloak:8080/*"}
	for target, allowed := range map[string]bool{"https://login.acme.example/keys": true, "http://localhost:8080/keys": true,
		"http://keycloak:8080/keys": true, "ftp://keycloak:8080/keys": false, "https://user:pw0rd@login.acme.example/keys": false,
		"http://user:pw0rd@localhost:8080/keys": false, "http://user@keycloak:8080/keys": false} {
		if development.AllowsURL(mustURL(t, target)) != allowed {
			t.Fatalf("%s: allowed is not %v", target, allowed)
		}
	}
	if development.AllowsURL(nil) {
		t.Fatal("no URL is allowed")
	}
}
