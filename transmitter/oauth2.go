package transmitter

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/easyssf/easyssf-go/ssf"
)

const (
	// DefaultManageScope is the scope for everything, CAEP Interoperability Profile 1.0,
	// section 2.7.
	DefaultManageScope = "ssf.manage"
	// DefaultReadScope is the scope for reading, CAEP Interoperability Profile 1.0, section
	// 2.7.
	DefaultReadScope = "ssf.read"
	// DefaultFailurePause is for how long an issuer whose tokens could not be verified is not
	// asked again, by default.
	DefaultFailurePause = 10 * time.Second
)

// OAuth2Settings are what holds for all receivers of a transmitter that call with an access
// token of an authorization server, whatever that is: the scopes, whose tokens are accepted,
// and how the claims of a token are read (SsfOAuth2Settings in Java). Start from
// DefaultOAuth2Settings.
type OAuth2Settings struct {
	// ManageScope is the scope that allows everything, ssf.manage by default.
	ManageScope string
	// ReadScope is the scope that allows reading, ssf.read by default.
	ReadScope string
	// ClientCredentialsOnly says whether only a token of the client itself is accepted,
	// issued with the client credentials grant, and not one a user got for the client; true
	// with DefaultOAuth2Settings. With false a token a user got for the client, with the
	// authorization code grant for example, makes that client the receiver as well.
	ClientCredentialsOnly bool
	// Audiences are what the aud of a token has to name one of; empty, which is the default,
	// for the issuer of the transmitter that is called. Without that every token the client
	// ever got from its authorization server, for whatever API, would open the transmitter.
	Audiences []string
	// ClientIDClaims are the claims the client of a token is read from, the first that is
	// there: client_id (RFC 9068, section 2.2) and azp by default; authorization servers do
	// not agree on it.
	ClientIDClaims []string
	// ClientTokenClaims say how a token shows that the client got it for itself: the value one
	// of these claims has to have, by the name of the claim, with {client_id} for the client
	// and {client_id:lowercase} for it in lower case. By default its sub is the client (RFC
	// 9068, section 2.2). Authorization servers do not agree on it: Keycloak has
	// preferred_username=service-account-{client_id:lowercase} in a JWT and the same as
	// username in an introspection response, others gty=client-credentials.
	ClientTokenClaims map[string]string
	// IntrospectionCacheDuration is for how long the answer of an introspection endpoint for
	// an active token is kept, and never beyond its exp; 0, which is the default, to ask every
	// time. It is also how long a revoked token is still accepted.
	IntrospectionCacheDuration time.Duration
	// InsecureURLPatterns are patterns of the http URLs of authorization servers the
	// transmitter calls without TLS, for their metadata, their keys and their introspection
	// endpoint; in the form of the patterns for push endpoints, http://keycloak:8080/* or
	// http://* for any. For development: what is read over http can be changed by whoever is
	// on the way, and with the keys of an authorization server so can every token.
	InsecureURLPatterns []string
}

// DefaultOAuth2Settings are the settings nobody changed.
func DefaultOAuth2Settings() OAuth2Settings {
	return OAuth2Settings{ManageScope: DefaultManageScope, ReadScope: DefaultReadScope, ClientCredentialsOnly: true}
}

func (s OAuth2Settings) withDefaults() OAuth2Settings {
	if s.ManageScope == "" {
		s.ManageScope = DefaultManageScope
	}
	if s.ReadScope == "" {
		s.ReadScope = DefaultReadScope
	}
	if len(s.ClientIDClaims) == 0 {
		s.ClientIDClaims = []string{"client_id", "azp"}
	}
	if len(s.ClientTokenClaims) == 0 {
		s.ClientTokenClaims = map[string]string{"sub": "{client_id}"}
	}
	return s
}

// Validate reports what is wrong with the settings.
func (s OAuth2Settings) Validate() error {
	if s.IntrospectionCacheDuration < 0 {
		return errors.New("IntrospectionCacheDuration must not be negative")
	}
	if err := ValidatePushEndpointPatterns(s.InsecureURLPatterns); err != nil {
		return err
	}
	for _, pattern := range s.InsecureURLPatterns {
		if pushEndpointPatternScheme(pattern) != "http" {
			return errors.New("a pattern for insecure URLs is one for http URLs: " + ssf.TextForMessage(pattern))
		}
	}
	return nil
}

// AllowsURL reports whether the transmitter calls an authorization server at a URL: for its
// metadata, its keys or its introspection endpoint. Access tokens, the secret of a client and
// the keys tokens are trusted by go there or come from there (RFC 7662, section 4; RFC 8414,
// section 6.1), so it has to be an https URL. An http URL is called if it is one of a loopback
// address, or fits one of the InsecureURLPatterns, which is for development.
func (s OAuth2Settings) AllowsURL(target *url.URL) bool {
	// no user information: a client authenticates to an authorization server with its
	// credentials, not with a password in a URL
	if target == nil || target.Hostname() == "" || ssf.HasUserInfo(target) {
		return false
	}
	if strings.EqualFold(target.Scheme, "https") {
		return true
	}
	return strings.EqualFold(target.Scheme, "http") && (ssf.IsLoopback(target) || MatchesPushEndpointPattern(s.InsecureURLPatterns, target))
}

// AccessToken is an access token, as far as it matters to a transmitter.
type AccessToken struct {
	// Value is the token as it was sent.
	Value string
	// ClientID is the client it was issued for.
	ClientID string
	// Receiver is the name of the receiver that client is at the transmitter that is called.
	Receiver string
	// Scopes are its scopes.
	Scopes []string
	// OfTheClient says whether the client got it for itself.
	OfTheClient bool
	// Confirmation is the cnf claim (RFC 7800, section 3.1), nil for a bearer token.
	Confirmation any
}

// HasScope reports whether the token has the scope.
func (t *AccessToken) HasScope(scope string) bool { return oneOf(t.Scopes, scope) }

// AccessTokenSource says what an access token is, if it is a good one: verified, not expired,
// not revoked as far as that can be known, and for a client that is a receiver. It returns nil
// for a token that is not accepted; an error is a failure that is not the token's and refuses
// the token as well. IssuerTokens and IntrospectedTokens are the two the library has.
type AccessTokenSource interface {
	AccessToken(ctx context.Context, token string, request AuthenticationRequest) (*AccessToken, error)
}

// AccessTokenAuthenticator is a ReceiverAuthenticator for receivers that are OAuth 2.0 clients
// and call the transmitter with an access token: what is the same wherever the token comes
// from (AccessTokenSsfReceiverAuthenticator in Java). Its AccessTokenSource says whose token
// it is.
//
// What the token allows follows from its scopes (CAEP Interoperability Profile 1.0, section
// 2.7): ssf.manage everything, ssf.read reading the configuration and the status of streams
// and polling them. A token with neither is a good token, but not for the transmitter: 403.
//
// Whose token it is: by default only a token of the client itself is accepted, issued with
// the client credentials grant, and not one a user got for the client.
//
// A token bound to its holder is accepted from that holder only: one bound to a client
// certificate (RFC 8705, cnf.x5t#S256) with that certificate in the TLS handshake, one bound to
// a key (DPoP, RFC 9449, cnf.jkt) with the DPoP scheme and a proof for the request, which a
// DPoPProofVerifier verifies. A token bound in a way that is not known here is refused, and so
// is one bound to a key where there is no such verifier.
//
// Which receiver the client is says its AccessTokenSource, or its ReceiverRegistration where
// there is a store of them: it gives the receiver its name and limits what it may do.
type AccessTokenAuthenticator struct {
	source   AccessTokenSource
	settings OAuth2Settings
	// Registrations is where receivers are registered, nowhere if nil. A receiver that is
	// registered at the transmitter that is called has at most the access of its
	// registration. A token whose source names no receiver is one of the receiver that is
	// registered with its client, under the name of that registration; a client that is not
	// registered is a receiver of its client identifier, with what its token allows.
	Registrations ReceiverRegistrationStore
	// ConfiguredClientsOnly says whether only the clients that are registered as receivers
	// may call the transmitter, for tokens whose source names no receiver. A token of another
	// client, with whatever scopes, is then a good token that is not for the transmitter.
	ConfiguredClientsOnly bool
	// DPoP verifies the DPoP proof of a request (RFC 9449). Without it, which is the default,
	// a token that is bound to a key is refused.
	DPoP DPoPProofVerifier
	// Log is where a token that could not be looked at is logged; discarded if nil.
	Log *slog.Logger
}

// NewAccessTokenAuthenticator authenticates receivers by the access tokens the source knows.
func NewAccessTokenAuthenticator(source AccessTokenSource, settings OAuth2Settings) (*AccessTokenAuthenticator, error) {
	if source == nil {
		return nil, errors.New("source must not be nil")
	}
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	return &AccessTokenAuthenticator{source: source, settings: settings.withDefaults()}, nil
}

// Authenticate implements ReceiverAuthenticator.
func (a *AccessTokenAuthenticator) Authenticate(ctx context.Context, request AuthenticationRequest) (AuthenticationResult, error) {
	header := request.Authorization()
	if strings.TrimSpace(header) == "" {
		return NoCredentials(), nil
	}
	scheme, token, found := strings.Cut(header, " ")
	token = strings.TrimSpace(token)
	dpop := strings.EqualFold(scheme, "DPoP")
	if !found || (!dpop && !strings.EqualFold(scheme, "Bearer")) || token == "" {
		return RejectedCredentials(), nil
	}
	accessToken, err := a.source.AccessToken(ctx, token, request)
	if err != nil {
		// nobody is let in on an answer that did not come
		orDiscard(a.Log).Warn("Could not look at an access token", "transmitter", ssf.TextForMessage(request.Issuer), "error", reasonOf(err))
		return RejectedCredentials(), nil
	}
	if accessToken == nil || accessToken.ClientID == "" || (a.settings.ClientCredentialsOnly && !accessToken.OfTheClient) ||
		!a.isPresentedByItsHolder(ctx, accessToken, dpop, request) {
		return RejectedCredentials(), nil
	}
	access := AccessNone
	switch {
	case accessToken.HasScope(a.settings.ManageScope):
		access = AccessManage
	case accessToken.HasScope(a.settings.ReadScope):
		access = AccessRead
	}
	registration, err := a.registration(ctx, accessToken, request)
	if err != nil {
		// nobody is let in on an answer that did not come
		orDiscard(a.Log).Warn("Could not read the registration of a receiver", "transmitter", ssf.TextForMessage(request.Issuer), "error", reasonOf(err))
		return RejectedCredentials(), nil
	}
	if registration == nil {
		if accessToken.Receiver != "" {
			return Authenticated(accessToken.Receiver, access), nil
		}
		if a.ConfiguredClientsOnly {
			access = AccessNone
		}
		return Authenticated(accessToken.ClientID, access), nil
	}
	// the less of what the token and the registration allow
	return Authenticated(registration.Name, min(access, registration.Access)), nil
}

// registration is the registration of the receiver the client of the token is: the one of the
// receiver its source names, or the one with that client at the transmitter that is called. A
// client identifier is unique for its authorization server only, which is why a source that
// knows the receiver says so.
func (a *AccessTokenAuthenticator) registration(ctx context.Context, token *AccessToken, request AuthenticationRequest) (*ReceiverRegistration, error) {
	if a.Registrations == nil {
		return nil, nil
	}
	if token.Receiver != "" {
		return a.Registrations.FindByName(ctx, request.Issuer, token.Receiver)
	}
	return a.Registrations.FindByClientID(ctx, request.Issuer, token.ClientID)
}

// otherConfirmationMethods are the confirmation methods of the registry "JWT Confirmation
// Methods" (RFC 7800, section 6.2) that are not checked here: a key or a reference to one (RFC
// 7800, sections 3.2 to 3.5) and an OSCORE context (RFC 9203). A token that names one of them
// is bound in a way that is not checked, whatever else it names.
var otherConfirmationMethods = []string{"jwk", "jwe", "kid", "jku", "osc"}

// isPresentedByItsHolder is RFC 8705, section 3 and RFC 9449, section 7.1: a token that names
// its holder in cnf is a token for that holder only, and a token that names none is a bearer
// token.
func (a *AccessTokenAuthenticator) isPresentedByItsHolder(ctx context.Context, token *AccessToken, dpop bool, request AuthenticationRequest) bool {
	if token.Confirmation == nil {
		// RFC 9449, section 7.1: the DPoP scheme is for tokens that are bound
		return !dpop
	}
	confirmation, ok := token.Confirmation.(map[string]any)
	if !ok || len(confirmation) == 0 {
		return false
	}
	// bound in a way that cannot be checked here: by another confirmation method than the two
	// (RFC 8705, section 3.1 and RFC 9449, section 6.1), or by none that is known. A member
	// that is no confirmation method says nothing of the holder and is left aside: Keycloak
	// names what a jkt is for next to it ("kc-jkt-type": "DPoP")
	for _, method := range otherConfirmationMethods {
		if _, named := confirmation[method]; named {
			return false
		}
	}
	_, certificate := confirmation["x5t#S256"]
	_, key := confirmation["jkt"]
	if !certificate && !key {
		return false
	}
	if bound, named := confirmation["x5t#S256"]; named {
		thumbprint, ok := bound.(string)
		if !ok || !hasThumbprint(request.ClientCertificate, thumbprint) {
			return false
		}
	}
	if bound, named := confirmation["jkt"]; named {
		thumbprint, ok := bound.(string)
		return dpop && ok && a.hasProof(ctx, token, thumbprint, request)
	}
	return !dpop
}

func hasThumbprint(certificate *x509.Certificate, thumbprint string) bool {
	if certificate == nil {
		return false
	}
	digest := sha256.Sum256(certificate.Raw)
	return subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(digest[:])), []byte(thumbprint)) == 1
}

// hasProof is RFC 9449, section 7.1 with section 4.3: the request has one proof, made for its
// method and URL and for this token, not seen before, and signed with the key the token is
// bound to.
func (a *AccessTokenAuthenticator) hasProof(ctx context.Context, token *AccessToken, keyThumbprint string, request AuthenticationRequest) bool {
	proofs := request.Header.Values("DPoP")
	if a.DPoP == nil || len(proofs) != 1 || strings.TrimSpace(proofs[0]) == "" || strings.Contains(proofs[0], ",") {
		return false
	}
	// without query and fragment, RFC 9449, section 4.2. As it was sent: a path that is put
	// through a URL once more has its escapes escaped, and the proof of a request below a
	// tenant with %2F in its path would never fit
	called := request.URL
	if called == nil || called.Scheme == "" || called.Host == "" {
		return false
	}
	target := called.Scheme + "://" + called.Host + called.EscapedPath()
	verified := a.DPoP.Verify(ctx, proofs[0], request.Method, target, token)
	// checked here, whatever the verifier makes of the token it was given
	if verified == nil || verified.JWK == nil || verified.Claims == nil {
		return false
	}
	thumbprint, err := verified.JWK.Thumbprint(crypto.SHA256)
	if err != nil {
		return false
	}
	tokenHash := sha256.Sum256([]byte(token.Value))
	ath, _ := verified.Claims["ath"].(string)
	return base64.RawURLEncoding.EncodeToString(thumbprint) == keyThumbprint && base64.RawURLEncoding.EncodeToString(tokenHash[:]) == ath
}

// ---- the claims of an access token, which are the same in a JWT (RFC 9068) and in the answer
// of an introspection endpoint (RFC 7662, section 2.2), and which authorization servers do not
// agree on

// clientIDOf is the client the token was issued to, from the first of the given claims that is
// there; "" if none is.
func clientIDOf(claims ssf.Claims, names []string) string {
	for _, name := range names {
		if clientID, ok := claims[name].(string); ok && strings.TrimSpace(clientID) != "" {
			return clientID
		}
	}
	return ""
}

// isOfTheClient reports whether the client got the token for itself: one of the given claims
// has the value that is expected of it.
func isOfTheClient(claims ssf.Claims, clientID string, expected map[string]string) bool {
	for name, pattern := range expected {
		value := strings.ReplaceAll(strings.ReplaceAll(pattern, "{client_id:lowercase}", strings.ToLower(clientID)), "{client_id}", clientID)
		if actual, ok := claims[name].(string); ok && actual == value {
			return true
		}
	}
	return false
}

// scopesOf are the scopes: scope as one string (RFC 9068, section 2.2.3; RFC 7662, section
// 2.2) or as an array, or scp.
func scopesOf(claims ssf.Claims) []string {
	for _, name := range []string{"scope", "scp"} {
		switch value := claims[name].(type) {
		case string:
			return strings.Fields(value)
		case []any, []string:
			return ssf.Strings(value)
		}
	}
	return nil
}

// unverifiedIssuer is the iss of a token that is a JWT, not verified; "" for a token that is
// none, an opaque one, or that names no issuer.
func unverifiedIssuer(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	claims, err := ssf.ParseClaims(payload)
	if err != nil {
		return ""
	}
	issuer, _ := claims["iss"].(string)
	return issuer
}

func isForTheTransmitter(claims ssf.Claims, request AuthenticationRequest, audiences []string) bool {
	expected := audiences
	if len(expected) == 0 {
		expected = []string{request.Issuer}
	}
	for _, audience := range ssf.Audiences(claims["aud"]) {
		if oneOf(expected, audience) {
			return true
		}
	}
	return false
}

// ---- the receivers that are clients of other authorization servers, with tokens that are JWTs

// OAuth2Client is a client of an authorization server.
type OAuth2Client struct {
	// Issuer is the issuer of the authorization server, the iss of its tokens.
	Issuer string
	// ClientID is the identifier of the client there.
	ClientID string
}

// AccessTokenVerifier verifies the access tokens of one authorization server that are JWTs
// (RFC 9068), as a resource server does: the signature with the keys of the issuer, that the
// token is of that issuer, and that it has not expired (SsfAccessTokenVerifier in Java). It
// returns the claims of the token, nil if it is not a good token of the issuer, and an error
// if the token cannot be verified for a reason that is not the token's, the keys of the issuer
// could not be read for instance; the token is refused then, and the reason logged.
type AccessTokenVerifier interface {
	Verify(ctx context.Context, token string) (ssf.Claims, error)
}

// IssuerTokens is an AccessTokenSource for the receivers that are clients of other
// authorization servers than this application: a receiver calls the transmitter with an access
// token its authorization server issued to its client, a JWT (RFC 9068), which the transmitter
// verifies as a resource server does, with an AccessTokenVerifier of the issuer
// (IssuerSsfReceiverAuthenticator in Java).
//
// The issuer and the client have to be ones of a receiver: nobody is a receiver here that is
// not named, with the issuer of its tokens and its client. The token has to be for the
// transmitter, see OAuth2Settings.Audiences. A JWT is verified without asking its issuer: a
// token that was revoked is accepted until it expires. Opaque tokens, and asking the issuer
// about every token, are what IntrospectedTokens is for.
type IssuerTokens struct {
	receivers map[OAuth2Client]string
	verifiers func(ctx context.Context, issuer string) (AccessTokenVerifier, error)
	settings  OAuth2Settings
	// FailurePause is for how long the tokens of an issuer are refused without asking, after
	// what verifies them could not be made, as its metadata could not be read;
	// DefaultFailurePause if 0, negative to ask every time. The issuer of a token is read
	// before anything is verified, so without this pause everybody who sends a token that
	// names an authorization server that is away has the transmitter call it, with every
	// request.
	FailurePause time.Duration
	// Clock tells the time the pause is measured by, time.Now if nil.
	Clock Clock
	// Log is where failures are logged; discarded if nil.
	Log *slog.Logger

	mu       sync.Mutex
	byIssuer map[string]*issuerVerifier
}

// issuerVerifier is what verifies the tokens of one issuer, or when it could not be made.
type issuerVerifier struct {
	mu       sync.Mutex
	verifier AccessTokenVerifier
	failed   bool
	failedAt time.Time
}

// NewIssuerTokens knows the receivers by the client each of them is. verifiers gives what
// verifies the access tokens of an issuer: signature, expiry and that the token is of that
// issuer; asked once for every issuer, when the first token of it comes, so that an
// application starts without its authorization servers. JWTAccessTokenVerifiers is the one of
// the library.
func NewIssuerTokens(receivers map[OAuth2Client]string, verifiers func(ctx context.Context, issuer string) (AccessTokenVerifier, error),
	settings OAuth2Settings) (*IssuerTokens, error) {
	if verifiers == nil {
		return nil, errors.New("verifiers must not be nil")
	}
	named := make(map[OAuth2Client]string, len(receivers))
	for client, receiver := range receivers {
		if client.Issuer == "" || client.ClientID == "" || receiver == "" {
			return nil, errors.New("a receiver needs a name, the issuer of its tokens and its client")
		}
		named[client] = receiver
	}
	return &IssuerTokens{receivers: named, verifiers: verifiers, settings: settings.withDefaults(), byIssuer: map[string]*issuerVerifier{}}, nil
}

func (s *IssuerTokens) knows(issuer string) bool {
	for client := range s.receivers {
		if client.Issuer == issuer {
			return true
		}
	}
	return false
}

// verifier is what verifies the tokens of an issuer, made once for it, also when its first
// tokens come at the same moment: the others wait here, and find the verifier, or the pause if
// it could not be made, when it is their turn.
func (s *IssuerTokens) verifier(ctx context.Context, issuer string) AccessTokenVerifier {
	s.mu.Lock()
	entry := s.byIssuer[issuer]
	if entry == nil {
		entry = &issuerVerifier{}
		s.byIssuer[issuer] = entry
	}
	s.mu.Unlock()
	// by issuer: an authorization server that takes its time does not keep the receivers of
	// the others waiting
	entry.mu.Lock()
	defer entry.mu.Unlock()
	if entry.verifier != nil {
		return entry.verifier
	}
	pause := s.FailurePause
	if pause == 0 {
		pause = DefaultFailurePause
	}
	now := time.Now
	if s.Clock != nil {
		now = s.Clock
	}
	if entry.failed && now().Sub(entry.failedAt) < pause {
		return nil
	}
	verifier, err := s.verifiers(ctx, issuer)
	if err != nil || verifier == nil {
		// its metadata could not be read: nobody of it is let in, and it is not asked again
		// for a moment
		entry.failed, entry.failedAt = true, now()
		orDiscard(s.Log).Warn("Could not make what verifies the access tokens of an issuer", "issuer", ssf.TextForMessage(issuer), "error", reasonOf(err))
		return nil
	}
	entry.failed, entry.verifier = false, verifier
	return verifier
}

// AccessToken implements AccessTokenSource.
func (s *IssuerTokens) AccessToken(ctx context.Context, token string, request AuthenticationRequest) (*AccessToken, error) {
	issuer := unverifiedIssuer(token)
	// only to find what verifies the token, which checks the issuer itself
	if issuer == "" || !s.knows(issuer) {
		return nil, nil
	}
	verifier := s.verifier(ctx, issuer)
	if verifier == nil {
		return nil, nil
	}
	claims, err := verifier.Verify(ctx, token)
	if err != nil {
		// this token is refused and no other: a token is what anybody can send, and what one
		// of them brings about must not keep the receivers of its issuer out
		orDiscard(s.Log).Warn("Could not verify an access token", "issuer", ssf.TextForMessage(issuer), "error", reasonOf(err))
		return nil, nil
	}
	// the issuer is checked here as well, whatever the verifier made of it
	if verified, _ := claims["iss"].(string); claims == nil || verified != issuer || !isForTheTransmitter(claims, request, s.settings.Audiences) {
		return nil, nil
	}
	clientID := clientIDOf(claims, s.settings.ClientIDClaims)
	receiver, known := s.receivers[OAuth2Client{Issuer: issuer, ClientID: clientID}]
	if clientID == "" || !known {
		return nil, nil
	}
	return &AccessToken{Value: token, ClientID: clientID, Receiver: receiver, Scopes: scopesOf(claims),
		OfTheClient: isOfTheClient(claims, clientID, s.settings.ClientTokenClaims), Confirmation: claims["cnf"]}, nil
}

// NewIssuerAuthenticator authenticates the receivers that are clients of other authorization
// servers by the JWTs these issue, see IssuerTokens and AccessTokenAuthenticator.
func NewIssuerAuthenticator(receivers map[OAuth2Client]string, verifiers func(ctx context.Context, issuer string) (AccessTokenVerifier, error),
	settings OAuth2Settings) (*AccessTokenAuthenticator, error) {
	tokens, err := NewIssuerTokens(receivers, verifiers, settings)
	if err != nil {
		return nil, err
	}
	return NewAccessTokenAuthenticator(tokens, settings)
}

// keyAlgorithms are the algorithms an access token or a DPoP proof may be signed with: RSA and
// EC signatures, and no symmetric one or none.
var keyAlgorithms = []jose.SignatureAlgorithm{jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512, jose.ES256, jose.ES384, jose.ES512}
