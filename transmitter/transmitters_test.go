package transmitter_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"

	"github.com/easyssf/easyssf-go/receiver"
	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/ssf/eventtypes"
	"github.com/easyssf/easyssf-go/ssf/scim"
	"github.com/easyssf/easyssf-go/ssf/signing"
	"github.com/easyssf/easyssf-go/transmitter"
)

// SsfTransmittersTests: several transmitters, one per tenant, with what they keep shared

const (
	acme   = "https://idp.example/tenants/acme"
	globex = "https://idp.example/tenants/globex"
)

type tenants struct {
	transmitters *transmitter.Transmitters
	endpoints    *transmitter.Endpoints
	acme, globex *transmitter.Transmitter
}

func newTenants(t *testing.T) *tenants {
	t.Helper()
	shared := transmitter.Options{StreamStore: transmitter.NewInMemoryStreamStore(), SubjectStore: transmitter.NewInMemoryStreamSubjectStore(),
		OutboxStore: transmitter.NewInMemoryOutboxStore(nil), Pusher: &recordingPusher{}}
	build := func(issuer string) *transmitter.Transmitter {
		built, err := transmitter.New(transmitter.NewSettings(issuer), signer(t), shared)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { built.Stop(ctx) })
		return built
	}
	both := &tenants{acme: build(acme), globex: build(globex)}
	var err error
	if both.transmitters, err = transmitter.NewTransmitters(both.acme, both.globex); err != nil {
		t.Fatal(err)
	}
	ofAcme, _ := transmitter.NewFixedTokenAuthenticator(receiverName, "token-of-acme", transmitter.AccessManage)
	ofGlobex, _ := transmitter.NewFixedTokenAuthenticator(receiverName, "token-of-globex", transmitter.AccessManage)
	if both.endpoints, err = transmitter.NewEndpoints(both.transmitters, transmitter.AnyOf(transmitter.ForIssuer(acme, ofAcme), transmitter.ForIssuer(globex, ofGlobex))); err != nil {
		t.Fatal(err)
	}
	return both
}

func (b *tenants) call(t *testing.T, method, target, authorization string, body any) response {
	t.Helper()
	return callHandler(t, b.endpoints, method, target, authorization, body)
}

func TestTokenOfOneTenantIsNotAcceptedByAnother(t *testing.T) {
	both := newTenants(t)
	if both.call(t, "GET", acme+"/streams", "Bearer token-of-acme", nil).status != 200 ||
		both.call(t, "GET", globex+"/streams", "Bearer token-of-acme", nil).status != 401 ||
		both.call(t, "GET", globex+"/streams", "", nil).header.Get("WWW-Authenticate") != "Bearer" {
		t.Fatal("a token for one tenant is not a token for another")
	}
}

func TestStreamOfOneTenantIsNotFoundThroughAnother(t *testing.T) {
	both := newTenants(t)
	created := both.call(t, "POST", acme+"/streams", "Bearer token-of-acme", ssf.Claims{})
	streamID := created.json(t)["stream_id"].(string)
	if created.status != 201 || created.json(t)["iss"] != acme || !strings.HasPrefix(created.json(t)["delivery"].(map[string]any)["endpoint_url"].(string), acme+"/poll/") {
		t.Fatalf("%d %s", created.status, created.body)
	}
	if both.call(t, "GET", globex+"/streams?stream_id="+streamID, "Bearer token-of-globex", nil).status != 404 ||
		both.call(t, "POST", globex+"/poll/"+streamID, "Bearer token-of-globex", ssf.Claims{}).status != 404 {
		t.Fatal("a stream identifier is unique for its issuer only")
	}
	// receivers of the same name have a stream at each tenant
	if both.call(t, "POST", globex+"/streams", "Bearer token-of-globex", ssf.Claims{}).status != 201 {
		t.Fatal("the receiver of the same name at the other tenant")
	}
}

func TestEventOfOneTenantIsNotDeliveredToAnother(t *testing.T) {
	both := newTenants(t)
	ofAcme := both.call(t, "POST", acme+"/streams", "Bearer token-of-acme", ssf.Claims{}).json(t)["stream_id"].(string)
	ofGlobex := both.call(t, "POST", globex+"/streams", "Bearer token-of-globex", ssf.Claims{}).json(t)["stream_id"].(string)
	jtis, err := both.acme.Publish(ctx, ssf.NewGenericEvent("CaepSessionRevoked", nil), ssf.IssSub(acme, "alice"))
	if err != nil || len(jtis) != 1 {
		t.Fatalf("%v %v", jtis, err)
	}
	polled := both.call(t, "POST", acme+"/poll/"+ofAcme, "Bearer token-of-acme", ssf.Claims{}).json(t)["sets"].(map[string]any)
	other := both.call(t, "POST", globex+"/poll/"+ofGlobex, "Bearer token-of-globex", ssf.Claims{}).json(t)["sets"].(map[string]any)
	if len(polled) != 1 || len(other) != 0 || claimsOf(t, polled[jtis[0]].(string))["iss"] != acme {
		t.Fatalf("%v %v", polled, other)
	}
	// the outbox of a tenant is its own, in a store both share
	if counts, _ := both.globex.Outbox().Counts(ctx, transmitter.OutboxPoll); len(counts) != 0 {
		t.Fatalf("%v", counts)
	}
	entries, _ := both.acme.Outbox().Entries(ctx, transmitter.OutboxPoll, transmitter.OutboxPending, 10)
	if entry, _ := both.globex.Outbox().Entry(ctx, entries[0].ID); entry != nil {
		t.Fatalf("%v", entry)
	}
	// a tenant that leaves takes its streams with it and nothing of another
	if deleted, err := both.acme.Streams().DeleteStreams(ctx); err != nil || deleted != 1 {
		t.Fatalf("%d %v", deleted, err)
	}
	if streams, _ := both.globex.Streams().EventStreams(ctx); len(streams) != 1 {
		t.Fatalf("%v", streams)
	}
}

func TestMetadataIsThatOfTheIssuerTheURLIsBelow(t *testing.T) {
	both := newTenants(t)
	metadata := both.call(t, "GET", "https://idp.example/.well-known/ssf-configuration/tenants/globex", "", nil)
	if metadata.status != 200 || metadata.json(t)["issuer"] != globex || metadata.json(t)["configuration_endpoint"] != globex+"/streams" {
		t.Fatalf("%d %s", metadata.status, metadata.body)
	}
	if both.call(t, "GET", globex+"/jwks", "", nil).status != 200 {
		t.Fatal("the keys of a tenant")
	}
}

func TestRequestThatIsBelowNoIssuerIsNotFound(t *testing.T) {
	both := newTenants(t)
	for _, target := range []string{"https://idp.example/streams", "https://idp.example/tenants/initech/streams", "https://idp.example/.well-known/ssf-configuration",
		"https://idp.example/.well-known/ssf-configuration/tenants", "https://other.example/tenants/acme/streams", "https://idp.example/tenants/Acme/streams"} {
		if answer := both.call(t, "GET", target, "Bearer token-of-acme", nil); answer.status != 404 {
			t.Fatalf("%s: %d", target, answer.status)
		}
	}
	// a request without a host is no request
	if answer := both.endpoints.Handle(ctx, transmitter.EndpointRequest{Method: "GET", URL: &url.URL{Path: "/tenants/acme/streams"}}); answer.Status != 404 {
		t.Fatal(answer.Status)
	}
}

func TestHostIsNotCaseSensitiveAndThePortOfHTTPSMayBeNamed(t *testing.T) {
	both := newTenants(t)
	for _, target := range []string{"https://IDP.Example/tenants/acme/streams", "https://idp.example:443/tenants/acme/streams"} {
		if answer := both.call(t, "GET", target, "Bearer token-of-acme", nil); answer.status != 200 {
			t.Fatalf("%s: %d", target, answer.status)
		}
	}
	if answer := both.call(t, "GET", "https://idp.example:8443/tenants/acme/streams", "Bearer token-of-acme", nil); answer.status != 404 {
		t.Fatal(answer.status)
	}
}

func TestTransmittersAreRegisteredAndUnregisteredWhileRunning(t *testing.T) {
	both := newTenants(t)
	if all := both.transmitters.All(); len(all) != 2 || all[0].Issuer() != acme {
		t.Fatalf("%v", all)
	}
	if err := both.transmitters.Register(both.acme); err == nil || !strings.Contains(err.Error(), acme) {
		t.Fatal(err)
	}
	if left := both.transmitters.Unregister(acme); left != both.acme || both.transmitters.Unregister(acme) != nil {
		t.Fatal("unregister")
	}
	if both.call(t, "GET", acme+"/streams", "Bearer token-of-acme", nil).status != 404 || both.call(t, "GET", globex+"/streams", "Bearer token-of-globex", nil).status != 200 {
		t.Fatal("a transmitter that left is not reached")
	}
	if err := both.transmitters.Register(both.acme); err != nil || both.call(t, "GET", acme+"/streams", "Bearer token-of-acme", nil).status != 200 {
		t.Fatal(err)
	}
}

// lookup resolves the transmitter of a tenant when it is asked for.
type lookup struct {
	t     *testing.T
	asked []string
	built map[string]*transmitter.Transmitter
}

func (l *lookup) Resolve(_ context.Context, issuer string) (*transmitter.Transmitter, error) {
	l.asked = append(l.asked, issuer)
	if !strings.HasPrefix(issuer, "https://idp.example/tenants/") || strings.HasSuffix(issuer, "/unknown") {
		return nil, nil
	}
	if l.built[issuer] == nil {
		built, err := transmitter.New(transmitter.NewSettings(issuer), signer(l.t), transmitter.Options{})
		if err != nil {
			return nil, err
		}
		l.built[issuer] = built
	}
	return l.built[issuer], nil
}

func TestTransmitterOfATenantIsResolvedWhenItIsAskedFor(t *testing.T) {
	resolver := &lookup{t: t, built: map[string]*transmitter.Transmitter{}}
	authenticator, _ := transmitter.NewFixedTokenAuthenticator(receiverName, token, transmitter.AccessManage)
	endpoints, err := transmitter.NewEndpoints(resolver, authenticator)
	if err != nil {
		t.Fatal(err)
	}
	if answer := callHandler(t, endpoints, "POST", "https://idp.example/tenants/initech/streams", bearer, ssf.Claims{}); answer.status != 201 || answer.json(t)["iss"] != "https://idp.example/tenants/initech" {
		t.Fatalf("%d %s", answer.status, answer.body)
	}
	// the issuer is read off the URL: one transmitter is asked for, however many there are
	if len(resolver.asked) != 1 || resolver.asked[0] != "https://idp.example/tenants/initech" {
		t.Fatalf("%v", resolver.asked)
	}
	if callHandler(t, endpoints, "GET", "https://idp.example/tenants/unknown/streams", bearer, nil).status != 404 {
		t.Fatal("a tenant nobody knows")
	}
}

// SsfTransmitterSettingsTests

func TestIssuerHasToBeAnHTTPSURLWithoutQueryAndFragment(t *testing.T) {
	for _, bad := range []string{"", "idp.example", "http://idp.example", "ftp://idp.example", "https://", "https://idp.example?tenant=acme", "https://idp.example#x",
		"http://127.attacker.example"} {
		if _, err := transmitter.New(transmitter.NewSettings(bad), signer(t), transmitter.Options{}); err == nil || !strings.Contains(err.Error(), "issuer") {
			t.Fatalf("%q: %v", bad, err)
		}
	}
	// without TLS on a loopback address, and without the slash at its end
	for given, expected := range map[string]string{"https://idp.example/": "https://idp.example", "http://localhost:9000": "http://localhost:9000",
		"http://127.0.0.1:9000/tenants/a": "http://127.0.0.1:9000/tenants/a", "http://[::1]:9000": "http://[::1]:9000"} {
		built, err := transmitter.New(transmitter.NewSettings(given), signer(t), transmitter.Options{})
		if err != nil || built.Issuer() != expected {
			t.Fatalf("%q: %v", given, err)
		}
	}
}

func TestSettingsThatMakeNoSenseAreRefused(t *testing.T) {
	for name, change := range map[string]func(settings *transmitter.Settings){
		"no events":           func(settings *transmitter.Settings) { settings.EventsSupported = nil },
		"no delivery":         func(settings *transmitter.Settings) { settings.DeliveryMethods = nil },
		"default subjects":    func(settings *transmitter.Settings) { settings.DefaultSubjects = "SOME" },
		"no schemes":          func(settings *transmitter.Settings) { settings.AuthorizationSchemes = nil },
		"no audience":         func(settings *transmitter.Settings) { settings.Audience = nil },
		"poll events":         func(settings *transmitter.Settings) { settings.MaxPollEvents = 0 },
		"set size":            func(settings *transmitter.Settings) { settings.MaxSETSize = -1 },
		"interval":            func(settings *transmitter.Settings) { settings.MinVerificationInterval = -1 },
		"inactivity":          func(settings *transmitter.Settings) { settings.InactivityTimeout = 500_000_000 },
		"verification delay":  func(settings *transmitter.Settings) { settings.VerifyStreamAfterCreationDelay = -1 },
		"an unknown delivery": func(settings *transmitter.Settings) { settings.DeliveryMethods = []ssf.DeliveryMethod{7} },
	} {
		settings := transmitter.NewSettings(issuer)
		change(&settings)
		if settings.Validate() == nil {
			t.Fatal(name)
		}
	}
	if _, err := transmitter.New(transmitter.NewSettings(issuer), nil, transmitter.Options{}); err == nil {
		t.Fatal("no signer")
	}
}

func TestDefaultsOfferEverythingToEveryone(t *testing.T) {
	settings := transmitter.NewSettings(issuer)
	if err := settings.Validate(); err != nil {
		t.Fatal(err)
	}
	if len(settings.EventsSupported) != len(eventtypes.Deliverable()) || !settings.Offers(ssf.Push) || !settings.Offers(ssf.Poll) || settings.DeliversRegisteredSubjectsOnly() ||
		settings.Audience("app")[0] != "app" || settings.MaxPollEvents != 100 || settings.IsLocal() || settings.StreamPerDeliveryMethod || settings.VerifyStreamAfterCreation ||
		!settings.Supports("CaepSessionRevoked") || settings.Supports("https://vendor.example/other") {
		t.Fatalf("%+v", settings)
	}
}

func TestMetadataFollowsFromTheSettings(t *testing.T) {
	f := newFixture(t, func(settings *transmitter.Settings, _ *transmitter.Options) {
		settings.DeliveryMethods = []ssf.DeliveryMethod{ssf.Poll}
		settings.DefaultSubjects = transmitter.DefaultSubjectsNone
		settings.AuthorizationSchemes = []string{"urn:ietf:rfc:6749"}
		settings.Audience = func(receiver string) []string { return []string{"https://" + receiver + ".example", "audience-of-all"} }
		// by alias or by URI, each once
		settings.EventsSupported = []string{"CaepSessionRevoked", eventtypes.CaepSessionRevoked, "https://vendor.example/events/door-opened"}
	})
	metadata := f.transmitter.Metadata()
	if metadata.DefaultSubjects() != "NONE" || metadata.SupportsDeliveryMethod(ssf.Push) || !metadata.SupportsDeliveryMethod(ssf.Poll) ||
		len(metadata.AuthorizationSchemes()) != 1 || metadata.AuthorizationSchemes()[0]["spec_urn"] != "urn:ietf:rfc:6749" {
		t.Fatalf("%v", metadata.Claims())
	}
	stream := ssf.NewStreamConfiguration(f.call("POST", "/streams", bearer, ssf.Claims{}).json(t))
	if len(stream.Audience()) != 2 || stream.Audience()[0] != "https://receiver.example" || len(stream.EventsSupported()) != 2 || len(stream.EventsDelivered()) != 2 {
		t.Fatalf("%v", stream.Claims())
	}
	// the settings of a transmitter are its own: changing what it was built from changes nothing
	settings := f.transmitter.Settings()
	settings.EventsSupported[0] = "changed"
	if f.transmitter.Settings().EventsSupported[0] != eventtypes.CaepSessionRevoked {
		t.Fatal("the settings of a transmitter do not change")
	}
}

// SsfSetSignerRotationTests

func ecSigner(t *testing.T, keyID string) *signing.Signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	made, err := signing.NewSigner(key, jose.ES384, keyID)
	if err != nil {
		t.Fatal(err)
	}
	return made
}

func TestKeysWithoutAKeyIDOrWithTheSameOneAreRefused(t *testing.T) {
	// signing.NewSigner refuses a key without a key id already
	key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if _, err := signing.NewSigner(key, jose.ES384, ""); err == nil {
		t.Fatal("a key without a key id")
	}
	if _, err := transmitter.NewKeySigner(nil); err == nil {
		t.Fatal("no key")
	}
	keys, err := transmitter.NewKeySigner(ecSigner(t, "k1"))
	if err != nil {
		t.Fatal(err)
	}
	if keys.Rotate(ecSigner(t, "k1")) == nil || keys.Rotate(nil) == nil || keys.Publish(ecSigner(t, "k1")) == nil {
		t.Fatal("the key id of the key that signs")
	}
	if err := keys.Publish(ecSigner(t, "k2")); err != nil {
		t.Fatal(err)
	}
	if keys.Publish(ecSigner(t, "k2")) == nil || keys.Rotate(ecSigner(t, "k2")) == nil {
		t.Fatal("another key under the id of a published one")
	}
}

// jwkSaying is a private EC key as a JWK in JSON, with the members a key says what it is for
// with.
func jwkSaying(t *testing.T, keyID string, members map[string]any) json.RawMessage {
	t.Helper()
	encoded, err := (&jose.JSONWebKey{Key: ecKey(), KeyID: keyID}).MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	var key map[string]any
	if err := json.Unmarshal(encoded, &key); err != nil {
		t.Fatal(err)
	}
	for name, value := range members {
		key[name] = value
	}
	if encoded, err = json.Marshal(key); err != nil {
		t.Fatal(err)
	}
	return encoded
}

func rawJWKSetOf(t *testing.T, keys ...json.RawMessage) []byte {
	t.Helper()
	encoded, err := json.Marshal(map[string]any{"keys": keys})
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

// RFC 7517, section 4.3: what key_ops lists is all the key is for.
func TestRefusesAKeyWhoseOperationsExcludeSigning(t *testing.T) {
	for _, operations := range [][]string{{"decrypt"}, {"verify"}, {}} {
		key := jwkSaying(t, "k1", map[string]any{"key_ops": operations})
		if _, err := transmitter.NewKeySignerFromJWK(key); err == nil || !strings.Contains(err.Error(), "key_ops") {
			t.Fatalf("%v: %v", operations, err)
		}
		// the first private key of a set signs, and is not passed over for the next
		if _, err := transmitter.NewKeySignerFromJWKSet(rawJWKSetOf(t, key, jwkSaying(t, "k2", nil))); err == nil || !strings.Contains(err.Error(), "key_ops") {
			t.Fatalf("%v: %v", operations, err)
		}
	}
}

// RFC 7517, section 4.2: a key that says it is for encryption does not sign.
func TestRefusesEncryptionKeysWhenLoadingTheSigningKey(t *testing.T) {
	key := jwkSaying(t, "k1", map[string]any{"use": "enc"})
	if _, err := transmitter.NewKeySignerFromJWK(key); err == nil || !strings.Contains(err.Error(), "sig") {
		t.Fatalf("%v", err)
	}
	if _, err := transmitter.NewKeySignerFromJWKSet(rawJWKSetOf(t, key, jwkSaying(t, "k2", nil))); err == nil || !strings.Contains(err.Error(), "sig") {
		t.Fatalf("%v", err)
	}
}

// publishedKeys are the keys of a JWK Set by key id, as JSON objects.
func publishedKeys(t *testing.T, keys *transmitter.KeySigner) map[string]map[string]any {
	t.Helper()
	encoded, err := keys.JWKSet(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var set struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal(encoded, &set); err != nil {
		t.Fatal(err)
	}
	published := map[string]map[string]any{}
	for _, key := range set.Keys {
		for _, private := range []string{"d", "p", "q"} {
			if _, there := key[private]; there {
				t.Fatalf("a private key is published: %s", encoded)
			}
		}
		published[key["kid"].(string)] = key
	}
	return published
}

func operations(key map[string]any) string {
	listed, said := key["key_ops"].([]any)
	if !said {
		return "not said"
	}
	return fmt.Sprint(listed)
}

// RFC 7517, section 4.3: key_ops says what a key is for, and a receiver that goes by it, Web
// Crypto for instance, does not verify with a key that says sign.
func TestPublishedKeysSayVerifyWhereTheKeyThatSignsSaysSign(t *testing.T) {
	signs := jwkSaying(t, "signs", map[string]any{"use": "sig", "key_ops": []string{"sign"}})
	alone, err := transmitter.NewKeySignerFromJWK(signs)
	if err != nil || operations(publishedKeys(t, alone)["signs"]) != "[verify]" {
		t.Fatalf("%v %v", publishedKeys(t, alone), err)
	}
	second := jwkSaying(t, "second", map[string]any{"key_ops": []string{"sign", "verify"}})
	_, publicOnly := privateJWK(t, "public")
	var public jose.JSONWebKey
	must(t, json.Unmarshal(publicOnly, &public))
	publicOnly, err = public.Public().MarshalJSON()
	must(t, err)
	var members map[string]any
	must(t, json.Unmarshal(publicOnly, &members))
	members["key_ops"] = []string{"verify"}
	publicOnly, err = json.Marshal(members)
	must(t, err)
	keys, err := transmitter.NewKeySignerFromJWKSet(rawJWKSetOf(t, publicOnly, signs, second, jwkSaying(t, "plain", nil)))
	if err != nil || keys.KeyID() != "signs" {
		t.Fatalf("%v", err)
	}
	published := publishedKeys(t, keys)
	// the key that signs, and another private key
	if operations(published["signs"]) != "[verify]" || operations(published["second"]) != "[verify]" || published["signs"]["use"] != "sig" {
		t.Fatalf("%v", published)
	}
	// what was given as a public key is published as it is, and a key that says nothing still
	// says nothing
	if operations(published["public"]) != "[verify]" || operations(published["plain"]) != "not said" {
		t.Fatalf("%v", published)
	}
	// the key that signed before still verifies, and one that is retired is forgotten
	set, err := keys.Sign(ctx, ssf.Claims{"iss": issuer})
	must(t, err)
	must(t, keys.Rotate(ecSigner(t, "next")))
	published = publishedKeys(t, keys)
	if operations(published["signs"]) != "[verify]" || operations(published["next"]) != "not said" {
		t.Fatalf("%v", published)
	}
	encoded, _ := keys.JWKSet(ctx)
	var verifying jose.JSONWebKeySet
	must(t, json.Unmarshal(encoded, &verifying))
	parsed, err := jose.ParseSignedCompact(set, []jose.SignatureAlgorithm{jose.ES256})
	must(t, err)
	if _, err := parsed.Verify(verifying.Key("signs")[0]); err != nil {
		t.Fatal(err)
	}
	if !keys.Retire("signs") || keys.Publish(ecSigner(t, "signs")) != nil || operations(publishedKeys(t, keys)["signs"]) != "not said" {
		t.Fatalf("%v", publishedKeys(t, keys))
	}
}

// A key without key_ops is one for anything: a receiver would verify with a key that is there
// to derive keys with.
func TestPublicKeysWithNoAllowedOperationsKeepAnEmptyList(t *testing.T) {
	keys, err := transmitter.NewKeySignerFromJWKSet(rawJWKSetOf(t, jwkSaying(t, "signing", nil),
		jwkSaying(t, "derive", map[string]any{"key_ops": []string{"deriveKey", "deriveBits"}}), jwkSaying(t, "empty", map[string]any{"key_ops": []string{}})))
	if err != nil {
		t.Fatal(err)
	}
	published := publishedKeys(t, keys)
	if operations(published["derive"]) != "[]" || operations(published["empty"]) != "[]" || operations(published["signing"]) != "not said" {
		t.Fatalf("%v", published)
	}
}

func TestSetSignedBeforeTheKeyChangedIsStillVerified(t *testing.T) {
	first, second := ecSigner(t, "k1"), ecSigner(t, "k2")
	keys, err := transmitter.NewKeySigner(first)
	if err != nil {
		t.Fatal(err)
	}
	built, err := transmitter.New(transmitter.NewSettings(issuer), keys, transmitter.Options{})
	if err != nil {
		t.Fatal(err)
	}
	authenticator, _ := transmitter.NewFixedTokenAuthenticator(receiverName, token, transmitter.AccessManage)
	endpoints, _ := transmitter.NewEndpointsOf(built, authenticator)
	client := &http.Client{Transport: routes{"tx.example": endpoints}}
	options := receiver.DefaultVerifierOptions()
	options.ExpectedAudiences = []string{receiverName}
	verifier, err := receiver.NewJWTVerifier(issuer, receiver.NewHTTPJWKSetSource(client, mustURL(t, issuer+"/jwks")), options)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := built.Streams().CreateStream(ctx, receiverName, ssf.NewStreamRequestBuilder().MustBuild())
	if err != nil {
		t.Fatal(err)
	}
	poll := func() map[string]any {
		answer, err := built.PollService().Poll(ctx, receiverName, stream.StreamID(), ssf.Claims{})
		if err != nil {
			t.Fatal(err)
		}
		return answer["sets"].(map[string]any)
	}
	before, _ := built.Publish(ctx, ssf.NewGenericEvent("CaepSessionRevoked", nil), ssf.IssSub(issuer, "alice"))
	// the key is published before it signs, and may be of another kind than the one before
	if err := keys.Publish(second); err != nil || strings.Join(keys.PublishedKeyIDs(), " ") != "k1 k2" || keys.KeyID() != "k1" {
		t.Fatal(err)
	}
	if err := keys.Rotate(second); err != nil || strings.Join(keys.PublishedKeyIDs(), " ") != "k2 k1" || keys.KeyID() != "k2" {
		t.Fatal(err)
	}
	after, _ := built.Publish(ctx, ssf.NewGenericEvent("CaepSessionRevoked", nil), ssf.IssSub(issuer, "bob"))
	sets := poll()
	for _, jti := range []string{before[0], after[0]} {
		if verified, err := verifier.Verify(ctx, sets[jti].(string)); err != nil || verified.JTI() != jti {
			t.Fatalf("%v", err)
		}
	}
	// private keys are never published
	published, _ := built.JWKSet(ctx)
	if strings.Contains(string(published), `"d"`) || !strings.Contains(string(published), `"k1"`) {
		t.Fatal(string(published))
	}
	// a key that does not sign is retired; the one that signs is not
	if keys.Retire("k2") || !keys.Retire("k1") || keys.Retire("k1") || strings.Join(keys.PublishedKeyIDs(), " ") != "k2" {
		t.Fatalf("%v", keys.PublishedKeyIDs())
	}
}

// SsfSetRoundTripTests

func TestScimEventIsReadByTheReceiver(t *testing.T) {
	f := newFixture(t)
	streamID := f.createStream(nil)
	deactivated := scim.Of("ScimProvDeactivate", scim.NewSubject("/Users/4711", "alice"), ssf.Claims{"data": map[string]any{"externalId": "alice"}})
	jtis, err := f.transmitter.PublishSCIM(ctx, deactivated, transmitter.Publication{})
	if err != nil || len(jtis) != 1 {
		t.Fatalf("%v %v", jtis, err)
	}
	sets, _ := f.poll(streamID, nil)
	token, err := ssf.ParseEventToken(claimsOf(t, sets[jtis[0]]))
	if err != nil {
		t.Fatal(err)
	}
	events := scim.InToken(token)
	if len(events) != 1 || events[0].Subject() == nil || events[0].Subject().URI() != "/Users/4711" || events[0].Subject().ExternalID() != "alice" {
		t.Fatalf("%v", token.Claims())
	}
	// a SCIM event without a SCIM subject is refused with a reason
	if _, err := f.transmitter.PublishSCIM(ctx, scim.Of("ScimProvDeactivate", nil, nil), transmitter.Publication{}); err == nil || !strings.Contains(err.Error(), "Publish") {
		t.Fatal(err)
	}
}

// SsfReceiverAuthenticatorTests, SsfReceiverAccessTests

func authenticate(t *testing.T, authenticator transmitter.ReceiverAuthenticator, issuer, authorization string) transmitter.AuthenticationResult {
	t.Helper()
	header := http.Header{}
	if authorization != "" {
		header.Set("Authorization", authorization)
	}
	result, err := authenticator.Authenticate(ctx, transmitter.AuthenticationRequest{Issuer: issuer, Method: "GET", Header: header})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestEveryReceiverIsKnownByItsToken(t *testing.T) {
	first, _ := transmitter.NewFixedTokenAuthenticator("first", "token-1", transmitter.AccessManage)
	second, _ := transmitter.NewFixedTokenAuthenticator("second", "token-2", transmitter.AccessRead)
	both := transmitter.AnyOf(first, second)
	if result := authenticate(t, both, issuer, "Bearer token-2"); result.Receiver != "second" || result.Access != transmitter.AccessRead || !result.Allows(transmitter.AccessRead) ||
		result.Allows(transmitter.AccessManage) {
		t.Fatalf("%+v", result)
	}
	if result := authenticate(t, both, issuer, "bearer token-1"); result.Receiver != "first" || !result.Allows(transmitter.AccessManage) {
		t.Fatalf("%+v", result)
	}
	// the token of no receiver is refused; a request without credentials is not refused but challenged
	if result := authenticate(t, both, issuer, "Bearer token-3"); result.IsAuthenticated() || !result.Refused {
		t.Fatalf("%+v", result)
	}
	if result := authenticate(t, both, issuer, ""); result.IsAuthenticated() || result.Refused {
		t.Fatalf("%+v", result)
	}
	// nobody is authenticated without receivers
	if result := authenticate(t, transmitter.AnyOf(), issuer, "Bearer token-1"); result.IsAuthenticated() || !result.Refused {
		t.Fatalf("%+v", result)
	}
	if _, err := transmitter.NewFixedTokenAuthenticator("first", " ", transmitter.AccessManage); err == nil {
		t.Fatal("no token")
	}
}

func TestReceiverOfOneTransmitterIsUnknownAtAnother(t *testing.T) {
	known, _ := transmitter.NewFixedTokenAuthenticator(receiverName, token, transmitter.AccessManage)
	ofAcme := transmitter.ForIssuer(acme, known)
	if !authenticate(t, ofAcme, acme, bearer).IsAuthenticated() || !authenticate(t, ofAcme, globex, bearer).Refused || authenticate(t, ofAcme, globex, "").Refused {
		t.Fatal("the receivers of one transmitter")
	}
}

func TestReadAccessReadsConfigurationAndStatusAndPolls(t *testing.T) {
	f := newFixture(t)
	streamID := f.createStream(nil)
	reader, _ := transmitter.NewFixedTokenAuthenticator(receiverName, "read-only", transmitter.AccessRead)
	nothing, _ := transmitter.NewFixedTokenAuthenticator(receiverName, "for-something-else", transmitter.AccessNone)
	endpoints, err := transmitter.NewEndpointsOf(f.transmitter, transmitter.AnyOf(reader, nothing))
	if err != nil {
		t.Fatal(err)
	}
	call := func(method, target, authorization string, body any) response {
		return callHandler(t, endpoints, method, issuer+target, authorization, body)
	}
	for _, reads := range []response{call("GET", "/streams", "Bearer read-only", nil), call("GET", "/streams?stream_id="+streamID, "Bearer read-only", nil),
		call("GET", "/status?stream_id="+streamID, "Bearer read-only", nil), call("POST", "/poll/"+streamID, "Bearer read-only", ssf.Claims{})} {
		if reads.status != 200 {
			t.Fatalf("%d %s", reads.status, reads.body)
		}
	}
	// read access does not change anything
	for _, changes := range []response{call("POST", "/streams", "Bearer read-only", ssf.Claims{}), call("PATCH", "/streams", "Bearer read-only", ssf.Claims{"stream_id": streamID}),
		call("DELETE", "/streams?stream_id="+streamID, "Bearer read-only", nil), call("POST", "/status", "Bearer read-only", ssf.Claims{"stream_id": streamID, "status": "paused"}),
		call("POST", "/verify", "Bearer read-only", ssf.Claims{"stream_id": streamID}), call("POST", "/subjects/add", "Bearer read-only", ssf.Claims{})} {
		if changes.status != 403 || changes.header.Get("WWW-Authenticate") != `Bearer error="insufficient_scope"` {
			t.Fatalf("%d %v", changes.status, changes.header)
		}
	}
	// credentials for something else are forbidden and not unknown
	if answer := call("GET", "/streams", "Bearer for-something-else", nil); answer.status != 403 {
		t.Fatal(answer.status)
	}
}

// What is wrong with a key ends up in a log. A parser quotes what it stumbled over, and in a
// file that is no JSON that may be a piece of the private key.
func TestReasonAKeyCannotBeReadHasNothingOfThePrivateKey(t *testing.T) {
	// no JSON: a quote is missing, and a parser would name what follows
	broken := `{"kty":"EC","d":pr1vate-scalar-of-the-key}`
	if _, err := transmitter.NewKeySignerFromJWK([]byte(broken)); err == nil || err.Error() != "not a JWK: it is no JSON object" || errors.Unwrap(err) != nil {
		t.Fatalf("%v", err)
	}
	if _, err := transmitter.NewKeySignerFromJWKSet([]byte(`{"keys":[` + broken + `]}`)); err == nil || err.Error() != "not a JWK Set: it is no JSON object" ||
		errors.Unwrap(err) != nil {
		t.Fatalf("%v", err)
	}
	// JSON: a parser may name what it does not know, a key type for instance, which is here
	// what a private member holds as well. go-jose names no value, and should it come to, the
	// values of the private members are taken out of what it says
	_, err := transmitter.NewKeySignerFromJWK([]byte(`{"kty":"pr1vate-scalar","d":"pr1vate-scalar"}`))
	if err == nil || !strings.HasPrefix(err.Error(), "not a JWK: ") || strings.Contains(err.Error(), "pr1vate-scalar") || errors.Unwrap(err) != nil {
		t.Fatalf("%v", err)
	}
	_, err = transmitter.NewKeySignerFromJWKSet([]byte(`{"keys":[{"kty":"pr1vate-scalar","kid":"a","d":"pr1vate-scalar","oth":[{"r":"pr1vate"}]}]}`))
	if err == nil || strings.Contains(err.Error(), "pr1vate") {
		t.Fatalf("%v", err)
	}
	// and what is wrong with a key that is JSON is still said
	if _, err := transmitter.NewKeySignerFromJWK([]byte(`{"kty":"none"}`)); err == nil || !strings.Contains(err.Error(), "key type") {
		t.Fatalf("%v", err)
	}
}
