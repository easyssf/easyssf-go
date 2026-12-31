package receiver

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/easyssf/easyssf-go/ssf"
)

// Client authentication at the token endpoint without a secret: with the TLS client certificate
// (RFC 8705), with a JWT the client signs (private_key_jwt, RFC 7523) or with a JWT the client
// is given by the platform it runs on (RFC 7523, section 2.2); a port of the additions to
// ClientCredentialsSsfTransmitterTokenProvider, SsfClientAssertionProvider and
// FileSsfClientAssertionProvider of org.easyssf.receiver.transmitter.

const (
	// clientAssertionType is the client_assertion_type of a JWT (RFC 7523, section 2.2).
	clientAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	// clientAssertionLifetime is how long a client assertion the receiver signs is valid.
	clientAssertionLifetime = time.Minute
)

// clientAuthentication is how a ClientCredentialsTokenProvider authenticates.
type clientAuthentication int

const (
	authenticateWithSecret clientAuthentication = iota
	authenticateWithTLS
	authenticateWithPrivateKeyJWT
	authenticateWithClientAssertion
)

// ClientAssertionProvider provides the JWT the receiver authenticates with at the token endpoint
// as client_assertion (RFC 7523, section 2.2), when the receiver does not sign it itself: a
// token the platform issues for the workload, such as the projected service account token of a
// Kubernetes pod, which the authorization server accepts through a federation with the issuer of
// the platform. Implement it to obtain the assertion in another way than from a file
// (FileClientAssertionProvider), for example from a metadata service or an agent of the
// platform.
type ClientAssertionProvider interface {
	// ClientAssertion is the assertion, a JWT in compact serialization that is valid now. It is
	// called for every token request, so an implementation that caches the assertion has to mind
	// its expiry. An error, or an empty assertion, fails the token request as if the token
	// endpoint were unavailable; it is tried again.
	ClientAssertion(ctx context.Context) (string, error)
}

// ClientAssertionProviderFunc is a ClientAssertionProvider written as a function.
type ClientAssertionProviderFunc func(ctx context.Context) (string, error)

// ClientAssertion implements ClientAssertionProvider.
func (f ClientAssertionProviderFunc) ClientAssertion(ctx context.Context) (string, error) {
	return f(ctx)
}

// FileClientAssertionProvider is a ClientAssertionProvider that reads the assertion from a file,
// such as the projected service account token of a Kubernetes pod
// (/var/run/secrets/tokens/<name>). The file is read for every token request, as the platform
// replaces the token before it expires.
type FileClientAssertionProvider struct{ path string }

// NewFileClientAssertionProvider reads the assertion from the file at path, which holds the JWT
// and nothing else; it need not exist yet.
func NewFileClientAssertionProvider(path string) *FileClientAssertionProvider {
	return &FileClientAssertionProvider{path: path}
}

// ClientAssertion implements ClientAssertionProvider.
func (p *FileClientAssertionProvider) ClientAssertion(context.Context) (string, error) {
	content, err := os.ReadFile(p.path)
	if err != nil {
		return "", said(err, "could not read the client assertion from %s", p.path)
	}
	assertion := strings.TrimSpace(string(content))
	if assertion == "" {
		return "", said(nil, "the client assertion file %s is empty", p.path)
	}
	return assertion, nil
}

// String is the file, without its content.
func (p *FileClientAssertionProvider) String() string { return "client assertion file " + p.path }

// NewTLSClientAuthTokenProvider is a provider for a client that authenticates with its X.509
// certificate in the TLS handshake, OAuth 2.0 Mutual-TLS Client Authentication (RFC 8705, section
// 2): the methods tls_client_auth and self_signed_tls_client_auth, which differ only in how the
// authorization server checks the certificate. The token request names the client with client_id
// (RFC 8705, section 2) and carries no secret.
//
// The certificate is not part of the request, the HTTP client presents it: give a client whose
// transport has the key material (tls.Config.Certificates or GetClientCertificate). The access
// tokens of such a client are usually bound to its certificate (RFC 8705, section 3), so the
// calls to the transmitter have to present it as well: give the stream client and the poller the
// same HTTP client. tokenURL is the token endpoint; of an authorization server that publishes
// mtls_endpoint_aliases (RFC 8705, section 5) the token_endpoint of those.
func NewTLSClientAuthTokenProvider(client *http.Client, tokenURL *url.URL, clientID string, options ClientCredentialsOptions) *ClientCredentialsTokenProvider {
	provider := NewClientCredentialsTokenProvider(client, tokenURL, clientID, "", options)
	provider.authentication = authenticateWithTLS
	return provider
}

// NewClientAssertionTokenProvider is a provider for a client that authenticates with a JWT it is
// given instead of one it signs (RFC 7523, section 2.2): the token of the workload that the
// platform issues, such as the projected service account token of a Kubernetes pod, accepted by
// an authorization server that federates with the issuer of the platform. The assertion is asked
// for with every token request. clientID is sent as client_id; "" sends none, for an
// authorization server that tells the client by the assertion alone.
func NewClientAssertionTokenProvider(client *http.Client, tokenURL *url.URL, clientID string, assertions ClientAssertionProvider, options ClientCredentialsOptions) *ClientCredentialsTokenProvider {
	provider := NewClientCredentialsTokenProvider(client, tokenURL, strings.TrimSpace(clientID), "", options)
	provider.authentication = authenticateWithClientAssertion
	provider.assertions = assertions
	return provider
}

// NewPrivateKeyJWTTokenProvider is a provider for a client that authenticates with a JWT it
// signs with its private key, the method private_key_jwt (OpenID Connect Core 1.0, section 9;
// RFC 7523, sections 2.2 and 3). The authorization server verifies the JWT with the public key
// registered for the client, as a certificate or in its JWK Set. Every token request carries a
// new assertion that is valid for a minute from now (iat, nbf, exp), with the client id as iss
// and sub, a jti of its own and the token endpoint as aud, unless
// options.ClientAssertionAudience names another audience. For an authorization server that finds
// the key by its certificate, Microsoft Entra ID for instance, see
// options.ClientAssertionCertificate.
//
// privateKey is the *rsa.PrivateKey or *ecdsa.PrivateKey to sign with. The algorithm is RS256
// for an RSA key and ES256, ES384 or ES512 by the curve of an EC key, unless
// options.ClientAssertionAlgorithm names another one that fits the key: RS256, RS384, RS512,
// PS256, PS384 or PS512 for an RSA key. A key of the curve P-256 is used with a warning
// (options.Log), as ES256 is being deprecated (draft-jones-jose-update-alg-recommendations);
// prefer an RSA key of 3072 bits or more or the curve P-384. keyID is the kid header of the
// assertion, by which an authorization server picks the key from the JWK Set of the client; ""
// sends none.
func NewPrivateKeyJWTTokenProvider(client *http.Client, tokenURL *url.URL, clientID string, privateKey crypto.PrivateKey, keyID string, options ClientCredentialsOptions) (*ClientCredentialsTokenProvider, error) {
	if strings.TrimSpace(clientID) == "" {
		return nil, errors.New("the client id must not be empty")
	}
	algorithm, err := defaultAssertionAlgorithm(privateKey)
	if err != nil {
		return nil, err
	}
	if requested := options.ClientAssertionAlgorithm; requested != "" && requested != algorithm {
		_, isRSA := privateKey.(*rsa.PrivateKey)
		if !isRSA || !(strings.HasPrefix(string(requested), "RS") || strings.HasPrefix(string(requested), "PS")) {
			return nil, fmt.Errorf("the algorithm %s does not fit the key of the client, whose algorithm is %s", requested, algorithm)
		}
		if _, ok := SupportedAlgorithm(string(requested)); !ok {
			return nil, fmt.Errorf("not an asymmetric signature algorithm: %s", requested)
		}
		algorithm = requested
	}
	signerOptions := (&jose.SignerOptions{}).WithType("JWT")
	if keyID = strings.TrimSpace(keyID); keyID != "" {
		signerOptions = signerOptions.WithHeader(jose.HeaderKey("kid"), keyID)
	}
	if certificate := options.ClientAssertionCertificate; certificate != nil {
		signer, isSigner := privateKey.(crypto.Signer)
		certified, hasEqual := certificate.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
		if !isSigner || !hasEqual || !certified.Equal(signer.Public()) {
			return nil, fmt.Errorf("the certificate %s is not the one of the private key of the client", certificate.Subject)
		}
		// RFC 7515, section 4.1.8: the SHA-256 digest of the DER encoding, base64url
		thumbprint := sha256.Sum256(certificate.Raw)
		signerOptions = signerOptions.WithHeader(jose.HeaderKey("x5t#S256"), base64.RawURLEncoding.EncodeToString(thumbprint[:]))
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: algorithm, Key: privateKey}, signerOptions)
	if err != nil {
		return nil, fmt.Errorf("the private key of the client cannot sign with %s: %w", algorithm, err)
	}
	provider := NewClientCredentialsTokenProvider(client, tokenURL, clientID, "", options)
	provider.authentication = authenticateWithPrivateKeyJWT
	provider.assertionSigner = signer
	if algorithm == jose.ES256 {
		// draft-jones-jose-update-alg-recommendations-00, section 3.1: deprecated
		orDiscard(options.Log).Warn("The client assertions are signed with ES256: algorithms on 256-bit elliptic curves are being "+
			"deprecated for JOSE, use an RSA key of 3072 bits or more or an EC key of the curve P-384 or P-521",
			"client", clientID, "token_endpoint", ssf.URLForMessage(tokenURL))
	}
	return provider, nil
}

// defaultAssertionAlgorithm is the algorithm a key signs client assertions with: RS256 for an
// RSA key; for an EC key the curve decides (RFC 7518, section 3.4).
func defaultAssertionAlgorithm(privateKey crypto.PrivateKey) (jose.SignatureAlgorithm, error) {
	switch key := privateKey.(type) {
	case *rsa.PrivateKey:
		return jose.RS256, nil
	case *ecdsa.PrivateKey:
		switch key.Curve.Params().BitSize {
		case 256:
			return jose.ES256, nil
		case 384:
			return jose.ES384, nil
		case 521:
			return jose.ES512, nil
		}
	}
	return "", fmt.Errorf("the private key must be an *rsa.PrivateKey or an *ecdsa.PrivateKey of the curve P-256, P-384 or P-521, not a %T", privateKey)
}

// signedClientAssertion is the JWT the client authenticates with: RFC 7523, section 3 for the
// claims, a new jti each time, as the authorization server may refuse a second use. The typ
// header and nbf are optional there; Microsoft Entra ID lists both for its certificate
// credentials.
func (p *ClientCredentialsTokenProvider) signedClientAssertion() (string, error) {
	now := p.options.Clock()
	audience := strings.TrimSpace(p.options.ClientAssertionAudience)
	if audience == "" {
		audience = p.tokenURL.String()
	}
	payload, _ := json.Marshal(map[string]any{
		"iss": p.clientID, "sub": p.clientID, "aud": audience, "jti": ssf.NewJTI(),
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(clientAssertionLifetime).Unix(),
	})
	jws, err := p.assertionSigner.Sign(payload)
	if err != nil {
		return "", unavailable(err, "could not sign the client assertion for the token endpoint %s", ssf.URLForMessage(p.tokenURL))
	}
	assertion, err := jws.CompactSerialize()
	if err != nil {
		return "", unavailable(err, "could not sign the client assertion for the token endpoint %s", ssf.URLForMessage(p.tokenURL))
	}
	return assertion, nil
}

func (p *ClientCredentialsTokenProvider) providedClientAssertion(ctx context.Context) (string, error) {
	if p.assertions == nil {
		return "", unavailable(nil, "there is no client assertion provider for the token endpoint %s", ssf.URLForMessage(p.tokenURL))
	}
	assertion, err := p.assertions.ClientAssertion(ctx)
	if err != nil {
		return "", unavailable(err, "could not obtain the client assertion for the token endpoint %s", ssf.URLForMessage(p.tokenURL))
	}
	if strings.TrimSpace(assertion) == "" {
		return "", unavailable(nil, "there is no client assertion for the token endpoint %s", ssf.URLForMessage(p.tokenURL))
	}
	return assertion, nil
}

// ParsePrivateKeyPEM reads the RSA or EC private key of a PEM document: PKCS #8 (PRIVATE KEY),
// PKCS #1 (RSA PRIVATE KEY) or SEC 1 (EC PRIVATE KEY). Encrypted keys are not supported: Go's
// standard library does not decrypt PKCS #8, decrypt the key before it is given to the receiver.
func ParsePrivateKeyPEM(content []byte) (crypto.PrivateKey, error) {
	for rest := content; ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			return nil, errors.New("it holds no private key in PEM format")
		}
		var key any
		var err error
		switch block.Type {
		case "PRIVATE KEY":
			key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
		case "RSA PRIVATE KEY":
			if block.Headers["DEK-Info"] != "" {
				return nil, errors.New("the private key is encrypted, which is not supported")
			}
			key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
		case "EC PRIVATE KEY":
			if block.Headers["DEK-Info"] != "" {
				return nil, errors.New("the private key is encrypted, which is not supported")
			}
			key, err = x509.ParseECPrivateKey(block.Bytes)
		case "ENCRYPTED PRIVATE KEY":
			return nil, errors.New("the private key is encrypted, which is not supported")
		default:
			// a certificate before the key, for instance
			continue
		}
		if err != nil {
			return nil, err
		}
		if _, err := defaultAssertionAlgorithm(key); err != nil {
			return nil, err
		}
		return key, nil
	}
}

// LoadPrivateKey reads the private key of easyssf.receiver.oauth2.private-key-jwt.private-key:
// the PEM content itself, or its location, a path with or without the file: prefix.
func LoadPrivateKey(value string) (crypto.PrivateKey, error) {
	if strings.Contains(value, "-----BEGIN ") {
		return ParsePrivateKeyPEM([]byte(value))
	}
	path := strings.TrimPrefix(strings.TrimSpace(value), "file:")
	content, err := os.ReadFile(path) //nolint:gosec // the location of the key is configuration, not input
	if err != nil {
		return nil, err
	}
	return ParsePrivateKeyPEM(content)
}

// ParseCertificatePEM reads the first X.509 certificate of a PEM document (CERTIFICATE).
func ParseCertificatePEM(content []byte) (*x509.Certificate, error) {
	for rest := content; ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			return nil, errors.New("it holds no certificate in PEM format")
		}
		if block.Type == "CERTIFICATE" {
			return x509.ParseCertificate(block.Bytes)
		}
	}
}

// LoadCertificate reads the certificate of easyssf.receiver.oauth2.private-key-jwt.certificate:
// the PEM content itself, or its location, a path with or without the file: prefix.
func LoadCertificate(value string) (*x509.Certificate, error) {
	if strings.Contains(value, "-----BEGIN ") {
		return ParseCertificatePEM([]byte(value))
	}
	path := strings.TrimPrefix(strings.TrimSpace(value), "file:")
	content, err := os.ReadFile(path) //nolint:gosec // the location of the certificate is configuration, not input
	if err != nil {
		return nil, err
	}
	return ParseCertificatePEM(content)
}
