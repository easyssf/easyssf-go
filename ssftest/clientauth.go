package ssftest

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"net/http"
	"net/url"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/easyssf/easyssf-go/ssf"
)

// How the client of the test transmitter authenticates at its token endpoint: with its secret,
// a JWT it signed (private_key_jwt), a JWT of its platform or its TLS client certificate; a port
// of the client authentication of the TestTransmitter of easyssf-test.

const jwtBearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" //nolint:gosec // a URN of RFC 7523, no credential

type clientAuthenticationMethod int

const (
	withClientSecret clientAuthenticationMethod = iota
	withPrivateKeyJWT
	withClientAssertion
	withTLSClientAuth
)

// clientAuthentication is how the token endpoint authenticates the client; guarded by the mutex
// of the transmitter.
type clientAuthentication struct {
	method           clientAuthenticationMethod
	keys             []jose.JSONWebKey
	assertionIssuer  string
	assertionSubject string
	certificate      *x509.Certificate
	// bound is the certificate the access token was issued to (RFC 8705, section 3)
	bound            *x509.Certificate
	usedAssertionIDs map[string]struct{}
	failures         []string
}

// RequirePrivateKeyJWT makes the token endpoint authenticate the client with private_key_jwt
// (RFC 7523) instead of its secret: the token request has to carry a JWT signed with one of the
// given keys, with the client id as iss and sub, the token endpoint or the issuer as aud, an exp
// in the future and a jti that was not used before. clientKeys are the public keys of the
// client.
func (t *TestTransmitter) RequirePrivateKeyJWT(clientKeys ...jose.JSONWebKey) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.clientAuth.method, t.clientAuth.keys, t.clientAuth.bound = withPrivateKeyJWT, clientKeys, nil
}

// RequirePrivateKeyJWTCertificates makes the token endpoint authenticate the client with
// private_key_jwt like an authorization server that has certificates registered for the client
// and finds the one of an assertion by its thumbprint, as Microsoft Entra ID does: next to what
// RequirePrivateKeyJWT asks for, the assertion has to name one of the certificates in its
// x5t#S256 header (RFC 7515, section 4.1.8) and to be signed with its key. A kid does not find a
// certificate.
func (t *TestTransmitter) RequirePrivateKeyJWTCertificates(clientCertificates ...*x509.Certificate) {
	keys := make([]jose.JSONWebKey, 0, len(clientCertificates))
	for _, certificate := range clientCertificates {
		thumbprint := sha256.Sum256(certificate.Raw)
		keys = append(keys, jose.JSONWebKey{Key: certificate.PublicKey, CertificateThumbprintSHA256: thumbprint[:]})
	}
	t.RequirePrivateKeyJWT(keys...)
}

// RequireClientAssertion makes the token endpoint authenticate the client by a JWT the platform
// it runs on issued for it (RFC 7523, section 2.2), such as the projected service account token
// of a Kubernetes pod, instead of its secret: the transmitter federates with the issuer of the
// platform. The token request has to carry a JWT signed with one of the given keys, with the
// given iss and sub, the token endpoint or the issuer of the transmitter as aud and an exp in the
// future. The same JWT is accepted again until it expires, as the platform replaces it only then.
// issuer is the issuer of the platform, for Kubernetes the one of the cluster; subject the name
// of the client at the platform, for Kubernetes system:serviceaccount:<namespace>:<name>;
// issuerKeys the public keys of the platform. SignClientAssertion makes such a JWT.
func (t *TestTransmitter) RequireClientAssertion(issuer, subject string, issuerKeys ...jose.JSONWebKey) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.clientAuth.method, t.clientAuth.keys, t.clientAuth.bound = withClientAssertion, issuerKeys, nil
	t.clientAuth.assertionIssuer, t.clientAuth.assertionSubject = issuer, subject
}

// RequireClientCertificate makes the token endpoint authenticate the client by the certificate
// of its TLS handshake (RFC 8705, section 2) instead of its secret, and binds the access token to
// it: stream management and poll requests with the token are answered with 401 unless the client
// presents the certificate there as well (RFC 8705, section 3). For a transmitter that serves
// over TLS, see StartTLS.
func (t *TestTransmitter) RequireClientCertificate(clientCertificate *x509.Certificate) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.clientAuth.method, t.clientAuth.certificate = withTLSClientAuth, clientCertificate
}

// RequireClientSecret makes the token endpoint authenticate the client by its secret again, the
// default.
func (t *TestTransmitter) RequireClientSecret() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.clientAuth.method, t.clientAuth.bound = withClientSecret, nil
}

// ClientAuthenticationFailures say why the transmitter refused clients, in the order of the
// requests: at the token endpoint, and at the other endpoints for an access token without the
// certificate it is bound to. A snapshot.
func (t *TestTransmitter) ClientAuthenticationFailures() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]string{}, t.clientAuth.failures...)
}

// SignClientAssertion signs a JWT as a platform does for a workload, to authenticate with where
// RequireClientAssertion asks for one: with the token endpoint as aud, a jti and an iat of its
// own. issuerKey is the key of the platform, issuer its issuer, subject the name of the client
// at the platform.
func (t *TestTransmitter) SignClientAssertion(issuerKey *SigningKey, issuer, subject string, expiresAt time.Time) string {
	return Sign(issuerKey, JWTType, ssf.Claims{
		"iss": issuer, "sub": subject, "aud": t.TokenURL(), "jti": newJTI(), "iat": time.Now().Unix(), "exp": expiresAt.Unix(),
	})
}

// authenticateClient authenticates the client of a token request; it returns why the client is
// refused, "" if it is authenticated.
func (t *TestTransmitter) authenticateClient(r *http.Request, form url.Values) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	failure := t.authenticateClientLocked(r, form)
	if failure != "" {
		t.clientAuth.failures = append(t.clientAuth.failures, failure)
	}
	return failure
}

func (t *TestTransmitter) authenticateClientLocked(r *http.Request, form url.Values) string {
	auth := &t.clientAuth
	switch auth.method {
	case withPrivateKeyJWT:
		return t.verifyClientAssertion(form, ClientID, ClientID, true)
	case withClientAssertion:
		return t.verifyClientAssertion(form, auth.assertionIssuer, auth.assertionSubject, false)
	case withTLSClientAuth:
		// RFC 8705, section 2: the certificate in the handshake, client_id in the request
		presented := peerCertificate(r)
		if presented == nil {
			return "The client presented no certificate"
		}
		if !presented.Equal(auth.certificate) {
			return "The certificate " + presented.Subject.String() + " is not the one of the client"
		}
		if form.Get("client_id") != ClientID {
			return "client_id is missing or wrong"
		}
		return ""
	}
	user, password, basic := r.BasicAuth()
	if (basic && user == ClientID && password == ClientSecret) ||
		(form.Get("client_id") == ClientID && form.Get("client_secret") == ClientSecret) {
		return ""
	}
	return "The client secret is missing or wrong"
}

// verifyClientAssertion verifies the assertion of a client that authenticates with a JWT (RFC
// 7523, section 3): one it signed itself, private_key_jwt (OpenID Connect Core, section 9), or
// one the platform it runs on issued for it. issuer and subject are the expected iss and sub;
// once says whether an assertion is taken only once, by its jti: the token of a platform is
// presented until the platform replaces it.
func (t *TestTransmitter) verifyClientAssertion(form url.Values, issuer, subject string, once bool) string {
	if form.Get("client_assertion_type") != jwtBearer || form.Get("client_assertion") == "" {
		return "client_assertion_type and client_assertion are required"
	}
	if form.Has("client_id") && form.Get("client_id") != ClientID {
		return "client_id is wrong"
	}
	assertion, err := jose.ParseSignedCompact(form.Get("client_assertion"), []jose.SignatureAlgorithm{
		jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512, jose.ES256, jose.ES384, jose.ES512, jose.EdDSA})
	if err != nil {
		return "The client assertion cannot be read: " + err.Error()
	}
	var payload []byte
	keyID := assertion.Signatures[0].Header.KeyID
	named, _ := assertion.Signatures[0].Header.ExtraHeaders[jose.HeaderKey("x5t#S256")].(string)
	certificateNamed, certificateRegistered := false, false
	for _, key := range t.clientAuth.keys {
		if len(key.CertificateThumbprintSHA256) > 0 {
			// a certificate is found by its thumbprint alone, as Microsoft Entra ID does with
			// the x5t#S256 header (RFC 7515, section 4.1.8)
			certificateRegistered = true
			if base64.RawURLEncoding.EncodeToString(key.CertificateThumbprintSHA256) != named {
				continue
			}
			certificateNamed = true
		} else if keyID != "" && key.KeyID != "" && keyID != key.KeyID {
			continue
		}
		// an error: a key of another type than the algorithm of the assertion, or not this key
		if payload, err = assertion.Verify(key.Key); err == nil {
			break
		}
	}
	if payload == nil && certificateRegistered && !certificateNamed {
		return "The client assertion does not name a certificate of the client in its x5t#S256 header"
	}
	if payload == nil {
		if once {
			return "The client assertion is not signed with a key of the client"
		}
		return "The client assertion is not signed with a key of " + issuer
	}
	claims, err := ssf.ParseClaims(payload)
	if err != nil {
		return "The client assertion cannot be read: " + err.Error()
	}
	if ssf.StringMember(claims, "iss") != issuer || ssf.StringMember(claims, "sub") != subject {
		if once {
			return "iss and sub of the client assertion must be the client id"
		}
		return "iss and sub of the client assertion must be " + issuer + " and " + subject
	}
	audience := ssf.Audiences(claims["aud"])
	if !containsString(audience, t.TokenURL()) && !containsString(audience, t.issuer) {
		return "aud of the client assertion must be the token endpoint or the issuer"
	}
	if expiresAt, ok := ssf.Int64(claims["exp"]); !ok || expiresAt <= time.Now().Unix() {
		return "The client assertion is expired"
	}
	if once {
		jti := ssf.StringMember(claims, "jti")
		if _, used := t.clientAuth.usedAssertionIDs[jti]; jti == "" || used {
			return "The client assertion has no jti or was used before"
		}
		if t.clientAuth.usedAssertionIDs == nil {
			t.clientAuth.usedAssertionIDs = map[string]struct{}{}
		}
		t.clientAuth.usedAssertionIDs[jti] = struct{}{}
	}
	return ""
}

// bindAccessToken binds the access token to the certificate it is issued to (RFC 8705, section
// 3), where the client authenticates with one.
func (t *TestTransmitter) bindAccessToken(r *http.Request) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.clientAuth.bound = nil
	if t.clientAuth.method == withTLSClientAuth {
		t.clientAuth.bound = peerCertificate(r)
	}
}

// presentsBoundCertificate reports whether the request presents the certificate the access token
// is bound to, true if it is bound to none.
func (t *TestTransmitter) presentsBoundCertificate(r *http.Request, endpoint string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	bound := t.clientAuth.bound
	if bound == nil {
		return true
	}
	if presented := peerCertificate(r); presented != nil && presented.Equal(bound) {
		return true
	}
	t.clientAuth.failures = append(t.clientAuth.failures, "The access token is bound to a certificate the client did not present at "+endpoint)
	return false
}

// peerCertificate is the certificate the client presented in the TLS handshake, nil if none or
// if the request did not come over TLS.
func peerCertificate(r *http.Request) *x509.Certificate {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return nil
	}
	return r.TLS.PeerCertificates[0]
}

func containsString(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}
