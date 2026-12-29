package receiver

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"log/slog"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-jose/go-jose/v4"

	"github.com/easyssf/easyssf-go/internal/wtf8"
	"github.com/easyssf/easyssf-go/ssf"
)

// SecEventJWTType is the media type a SET must be explicitly typed with (RFC 8417, section 2.3).
const SecEventJWTType = ssf.SETJWTType

// Verifier verifies an encoded Security Event Token (RFC 8417): its signature and claims, in JWS
// compact serialization. It returns a RejectedError for an invalid SET and a
// TransmitterUnavailableError when the keys could not be obtained.
type Verifier interface {
	Verify(ctx context.Context, encodedSET string) (*ssf.EventToken, error)
}

// KnowsIssuer is implemented by a Verifier that can tell whether it verifies the SETs of an
// issuer, that is whether the issuer is one of the transmitters of the receiver; JWTVerifier and
// IssuerRoutingVerifier do. The issuer of a SET that was rejected is not verified: before it is
// used for something that is kept, a metric tag for instance, it has to be a known one, or every
// caller of the push endpoint could add a value of its own. A verifier that wraps one of them
// should pass the method on, or all rejected SETs count for no transmitter.
type KnowsIssuer interface {
	KnowsIssuer(issuer string) bool
}

// MaxJTILength is the longest jti a SET may have, in characters. RFC 7519 sets no limit, but the
// jti is what the receiver remembers a SET by, and the stores of receiver/sqlstore keep it in a
// column of this length: a SET with a longer one could neither be recorded as processed nor be
// acknowledged, and would be delivered again for good.
const MaxJTILength = 255

// DefaultAcceptedAlgorithms are the JWS algorithms a SET may be signed with unless others are
// configured: RSA with PKCS #1 v1.5 or PSS padding and ECDSA on the curves P-384 and P-521.
// Neither SSF 1.0 nor the CAEP Interoperability Profile prescribes an algorithm; the profile
// required RS256 in earlier drafts. The algorithms on 256-bit elliptic curves (ES256, EdDSA) are
// left out, as draft-jones-jose-update-alg-recommendations deprecates them; they are accepted
// when asked for, with a warning.
var DefaultAcceptedAlgorithms = []jose.SignatureAlgorithm{
	jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512, jose.ES384, jose.ES512,
}

// draft-jones-jose-update-alg-recommendations-00, section 3: deprecated; EdDSA (RFC 8037) is
// Ed25519 in go-jose
var algorithmsOn256BitCurves = []jose.SignatureAlgorithm{jose.ES256, jose.EdDSA}

// SupportedAlgorithms are the asymmetric signature algorithms SETs may be signed with: the RSA,
// RSA-PSS and ECDSA algorithms of RFC 7518, section 3, and EdDSA (RFC 8037).
var SupportedAlgorithms = []jose.SignatureAlgorithm{
	jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512, jose.ES256, jose.ES384, jose.ES512, jose.EdDSA,
}

// SupportedAlgorithm returns the algorithm with the given JWS name if it is one of the
// SupportedAlgorithms.
func SupportedAlgorithm(name string) (jose.SignatureAlgorithm, bool) {
	for _, algorithm := range SupportedAlgorithms {
		if string(algorithm) == strings.TrimSpace(name) {
			return algorithm, true
		}
	}
	return "", false
}

// ExpectedAudiencesProvider supplies the audiences a SET must be addressed to, consulted for every
// SET: for example the audience of a stream once it is registered. Any audience is accepted while
// it returns none.
type ExpectedAudiencesProvider func() ([]string, error)

// VerifierOptions say how a JWTVerifier verifies SETs; the Java setters. Read for every SET. The
// zero value is not usable, start from DefaultVerifierOptions.
type VerifierOptions struct {
	// ExpectedAudiences are the audiences a SET must be addressed to; it has to be addressed to
	// at least one of them. Any audience is accepted while this is empty and no provider is set.
	ExpectedAudiences []string
	// ExpectedAudiencesProvider supplies the audiences instead of ExpectedAudiences.
	ExpectedAudiencesProvider ExpectedAudiencesProvider
	// AcceptedAlgorithms are the JWS algorithms SETs may be signed with, the
	// DefaultAcceptedAlgorithms by default; only the SupportedAlgorithms are allowed. An
	// algorithm on a 256-bit elliptic curve (ES256, EdDSA) is accepted when listed, with a
	// warning.
	AcceptedAlgorithms []jose.SignatureAlgorithm
	// MinRSAKeySize is the minimum size of RSA signing keys in bits, 0 to accept any. 2048 by
	// default; neither SSF 1.0 nor the CAEP Interoperability Profile prescribes a size, set 3072
	// where the transmitter signs with such a key.
	MinRSAKeySize int
	// RequireTypeHeader says whether a SET must have a typ header of secevent+jwt (RFC 8417,
	// section 2.3). true by default.
	RequireTypeHeader bool
	// SubjectCompatibility says how strictly the subject of a SET is validated: ssf.Strict
	// requires the top-level sub_id claim of SSF 1.0, ssf.Legacy accepts SETs of transmitters
	// following earlier drafts, which put the subject into the event payload.
	SubjectCompatibility ssf.SubjectCompatibilityMode
	// ClockSkew is how far in the future a SET may be issued according to the local clock. One
	// minute by default.
	ClockSkew time.Duration
	// Policies are asked about every SET once its signature and claims are verified, in their
	// order: SETMaxAgePolicy for the age of a SET by its events, or one of the application. A
	// SET a policy refuses is not returned. ApplySETPolicies adds to them.
	Policies []SETPolicy
	// Clock is the clock iat is checked against.
	Clock Clock
	// Log is where the verifier warns about accepted algorithms that are being deprecated;
	// discarded if nil.
	Log *slog.Logger
}

// DefaultVerifierOptions are the defaults: the DefaultAcceptedAlgorithms, 2048 bit keys, typ required, strict subjects,
// one minute of skew.
func DefaultVerifierOptions() VerifierOptions {
	return VerifierOptions{
		AcceptedAlgorithms:   append([]jose.SignatureAlgorithm(nil), DefaultAcceptedAlgorithms...),
		MinRSAKeySize:        2048,
		RequireTypeHeader:    true,
		SubjectCompatibility: ssf.Strict,
		ClockSkew:            time.Minute,
		Clock:                SystemClock,
	}
}

// JWTVerifier is a Verifier that verifies SET signatures against the transmitter's JWK Set and
// validates the claims required by RFC 8417 and the SSF profile (NimbusSsfSetVerifier in Java,
// JwtSsfSetVerifier in .NET and Rust).
//
// go-jose checks the signature only. Every claim rule is applied here, so that the error codes
// of RFC 8935 stay ours: a SET has no exp (RFC 8417, section 2.2), and a JWT library's claim
// validation would reject every SET.
type JWTVerifier struct {
	issuer  string
	keys    JWKSetSource
	options VerifierOptions
}

// NewJWTVerifier is a verifier for the SETs of one transmitter. It fails if
// options.AcceptedAlgorithms is empty or names an algorithm that is not asymmetric.
func NewJWTVerifier(issuer string, keys JWKSetSource, options VerifierOptions) (*JWTVerifier, error) {
	if len(options.AcceptedAlgorithms) == 0 {
		return nil, errors.New("AcceptedAlgorithms must not be empty")
	}
	for _, algorithm := range options.AcceptedAlgorithms {
		if _, ok := SupportedAlgorithm(string(algorithm)); !ok {
			return nil, errors.New("not an asymmetric signature algorithm: " + string(algorithm))
		}
	}
	if options.Clock == nil {
		options.Clock = SystemClock
	}
	var deprecated []string
	for _, algorithm := range algorithmsOn256BitCurves {
		if contains(options.AcceptedAlgorithms, algorithm) {
			deprecated = append(deprecated, string(algorithm))
		}
	}
	if len(deprecated) > 0 {
		orDiscard(options.Log).Warn("SETs may be signed with algorithms on 256-bit elliptic curves, which are being deprecated for JOSE; "+
			"ask the transmitter for RSA with 3072 bits or more, ES384 or ES512", "transmitter", issuer, "algorithms", deprecated)
	}
	return &JWTVerifier{issuer: issuer, keys: keys, options: options}, nil
}

// KnowsIssuer implements KnowsIssuer: the issuer of this verifier.
func (v *JWTVerifier) KnowsIssuer(issuer string) bool { return issuer != "" && issuer == v.issuer }

// Issuer is the issuer every SET must be issued by.
func (v *JWTVerifier) Issuer() string { return v.issuer }

// Options say how SETs are verified.
func (v *JWTVerifier) Options() VerifierOptions { return v.options }

// Verify implements Verifier.
func (v *JWTVerifier) Verify(ctx context.Context, encodedSET string) (*ssf.EventToken, error) {
	encodedSET = strings.TrimSpace(encodedSET)
	if encodedSET == "" {
		return nil, Rejected(InvalidRequest, "The SET is empty")
	}
	parts := strings.Split(encodedSET, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" {
		return nil, Rejected(InvalidRequest, "The SET is not a JWS in compact serialization")
	}
	if parts[2] == "" {
		return nil, Rejected(InvalidRequest, "The SET is not a signed JWT")
	}
	rawHeader, header, err := decodeHeader(parts[0])
	if err != nil {
		return nil, Rejected(InvalidRequest, "The SET is not a signed JWT: %v", err)
	}
	// RFC 8417, section 2.3
	if v.options.RequireTypeHeader && !strings.EqualFold(ssf.StringMember(header, "typ"), SecEventJWTType) {
		return nil, Rejected(InvalidRequest, "The SET must be typed with a typ header of %s", SecEventJWTType)
	}
	algorithm, supported := SupportedAlgorithm(ssf.StringMember(header, "alg"))
	if !supported || !contains(v.options.AcceptedAlgorithms, algorithm) {
		return nil, Rejected(InvalidKey, "The SET is signed with the algorithm %q, which is not accepted", ssf.StringMember(header, "alg"))
	}
	key, err := v.selectKey(ctx, ssf.StringMember(header, "kid"), algorithm)
	if err != nil {
		return nil, err
	}
	jws, err := jose.ParseSignedCompact(encodedSET, []jose.SignatureAlgorithm{algorithm})
	if err != nil {
		return nil, Rejected(InvalidRequest, "The SET is not a signed JWT: %v", err)
	}
	payload, err := jws.Verify(key.Key)
	if err != nil {
		return nil, Rejected(InvalidKey, "The signature of the SET is invalid")
	}
	claims, err := ssf.ParseClaims(payload)
	if err != nil {
		return nil, Rejected(InvalidRequest, "The payload of the SET is not a JSON object: %v", err)
	}
	// RFC 8259, section 8.2: a JSON string may hold an escaped surrogate without its pair, which
	// is not Unicode. encoding/json reads it as U+FFFD, so an identifier with one, a jti for
	// instance, would be remembered and acknowledged as another one than the transmitter sent;
	// in any other claim the handlers would get text the transmitter did not write
	if !ssf.IsUnicodeJSON(rawHeader) || !ssf.IsUnicodeJSON(payload) {
		return nil, Rejected(InvalidRequest, "The SET holds text that is not Unicode, a surrogate without its pair (RFC 8259, section 8.2)")
	}
	token, err := v.validateClaims(claims)
	if err != nil {
		return nil, err
	}
	// a SET of the transmitter, whatever comes now: what the receiver demands of it
	for _, policy := range v.options.Policies {
		if err := policy.Check(ctx, token); err != nil {
			return nil, err
		}
	}
	return token, nil
}

func (v *JWTVerifier) expectedAudiences() ([]string, error) {
	if v.options.ExpectedAudiencesProvider != nil {
		return v.options.ExpectedAudiencesProvider()
	}
	return v.options.ExpectedAudiences, nil
}

func (v *JWTVerifier) selectKey(ctx context.Context, kid string, algorithm jose.SignatureAlgorithm) (*jose.JSONWebKey, error) {
	keys, err := v.keys.JWKSet(ctx, false)
	if err != nil {
		return nil, err
	}
	if key := v.matching(keys, kid, algorithm); key != nil {
		return key, nil
	}
	if kid != "" {
		// the transmitter may have rotated its keys since the JWK Set was fetched
		keys, err = v.keys.JWKSet(ctx, true)
		if err != nil {
			return nil, err
		}
		if key := v.matching(keys, kid, algorithm); key != nil {
			return key, nil
		}
	}
	return nil, Rejected(InvalidKey, "The SET is signed with an unknown key")
}

func (v *JWTVerifier) matching(keys *jose.JSONWebKeySet, kid string, algorithm jose.SignatureAlgorithm) *jose.JSONWebKey {
	var candidates []*jose.JSONWebKey
	for i := range keys.Keys {
		key := &keys.Keys[i]
		if kid != "" && key.KeyID != kid {
			continue
		}
		if key.Use == "enc" {
			continue
		}
		if key.Algorithm != "" && key.Algorithm != string(algorithm) {
			continue
		}
		if !keyTypeMatches(key, algorithm) {
			continue
		}
		if bits := RSAKeyBits(key); v.options.MinRSAKeySize > 0 && bits > 0 && bits < v.options.MinRSAKeySize {
			continue
		}
		candidates = append(candidates, key)
	}
	// without a kid only an unambiguous JWK Set is usable
	switch {
	case kid != "" && len(candidates) > 0:
		return candidates[0]
	case kid == "" && len(candidates) == 1:
		return candidates[0]
	}
	return nil
}

func (v *JWTVerifier) validateClaims(claims ssf.Claims) (*ssf.EventToken, error) {
	if iss, _ := claims["iss"].(string); iss != v.issuer {
		return nil, Rejected(InvalidIssuer, "The SET was not issued by the expected transmitter")
	}
	expected, err := v.expectedAudiences()
	if err != nil {
		return nil, err
	}
	if aud, present := claims["aud"]; present && !wellFormedAudience(aud) {
		return nil, Rejected(InvalidRequest, "The aud claim of the SET is malformed")
	}
	audiences := ssf.Audiences(claims["aud"])
	if len(expected) > 0 && !anyIn(audiences, expected) {
		return nil, Rejected(InvalidAudience, "The SET is not addressed to this receiver")
	}
	jti := ssf.StringMember(claims, "jti")
	if jti == "" {
		return nil, Rejected(InvalidRequest, "The SET has no jti claim")
	}
	if utf8.RuneCountInString(jti) > MaxJTILength {
		return nil, Rejected(InvalidRequest, "The jti claim of the SET is longer than %d characters", MaxJTILength)
	}
	if strings.Contains(jti, "\x00") {
		// Unicode, and JSON can write it (RFC 8259, section 7), but PostgreSQL does not take it
		// in a text column: the SET could not be recorded as processed
		return nil, Rejected(InvalidRequest, "The jti claim of the SET holds the character U+0000")
	}
	issuedAt, ok := ssf.Int64(claims["iat"])
	if !ok {
		return nil, Rejected(InvalidRequest, "The SET has no iat claim")
	}
	if issuedAt > v.options.Clock().Unix()+int64(v.options.ClockSkew/time.Second) {
		return nil, Rejected(InvalidRequest, "The SET was issued in the future")
	}
	events := ssf.ObjectMember(claims, "events")
	if len(events) == 0 {
		return nil, Rejected(InvalidRequest, "The SET has no events claim")
	}
	// RFC 8417, section 2.2: the name of an event is a URI. One without a name is refused here,
	// rather than failing in every handler and coming back forever
	for eventType := range events {
		if strings.TrimSpace(eventType) == "" {
			return nil, Rejected(InvalidRequest, "The SET has an event without an event type")
		}
	}
	if v.options.SubjectCompatibility == ssf.Strict && len(ssf.ObjectMember(claims, "sub_id")) == 0 {
		return nil, Rejected(InvalidRequest, "The SET has no top-level sub_id claim, which SSF 1.0 requires "+
			"(the subject compatibility mode legacy accepts SETs of transmitters that put the subject into the event)")
	}
	token := ssf.EventTokenFromClaims(claims)
	if token == nil {
		return nil, Rejected(InvalidRequest, "The SET lacks jti, iss, iat or events")
	}
	return token, nil
}

// RSAKeyBits is the size of an RSA key in bits, 0 for other key types.
func RSAKeyBits(key *jose.JSONWebKey) int {
	if public, ok := key.Key.(*rsa.PublicKey); ok {
		return public.N.BitLen()
	}
	return 0
}

func keyTypeMatches(key *jose.JSONWebKey, algorithm jose.SignatureAlgorithm) bool {
	switch key.Key.(type) {
	case *rsa.PublicKey:
		return strings.HasPrefix(string(algorithm), "RS") || strings.HasPrefix(string(algorithm), "PS")
	case *ecdsa.PublicKey:
		return strings.HasPrefix(string(algorithm), "ES")
	case ed25519.PublicKey:
		return algorithm == jose.EdDSA
	}
	return false
}

func wellFormedAudience(aud any) bool {
	switch v := aud.(type) {
	case string:
		return true
	case []any:
		for _, element := range v {
			if _, ok := element.(string); !ok {
				return false
			}
		}
		return true
	}
	return false
}

func anyIn(values, set []string) bool {
	for _, value := range values {
		for _, candidate := range set {
			if value == candidate {
				return true
			}
		}
	}
	return false
}

func contains(algorithms []jose.SignatureAlgorithm, algorithm jose.SignatureAlgorithm) bool {
	for _, candidate := range algorithms {
		if candidate == algorithm {
			return true
		}
	}
	return false
}

func decodeHeader(segment string) ([]byte, ssf.Claims, error) {
	raw, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil {
		return nil, nil, err
	}
	header, err := ssf.ParseClaims(raw)
	return raw, header, err
}

// unverifiedJTI reads the jti claim of a SET before it is verified, as it stands in the payload:
// one that is not Unicode is kept as the transmitter wrote it (see the package wtf8), where
// UnverifiedPayload reads U+FFFD. "" if the SET cannot be parsed or has no jti.
func unverifiedJTI(encodedSET string) string {
	parts := strings.Split(strings.TrimSpace(encodedSET), ".")
	if len(parts) < 2 {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	jti, _ := wtf8.StringMember(raw, "jti")
	return jti
}

// UnverifiedPayload reads the claims of a SET before it is verified, to decide how to verify it.
// Nothing read this way is trusted. nil if the SET cannot be parsed.
func UnverifiedPayload(encodedSET string) ssf.Claims {
	parts := strings.Split(strings.TrimSpace(encodedSET), ".")
	if len(parts) < 2 {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil
	}
	claims, err := ssf.ParseClaims(raw)
	if err != nil {
		return nil
	}
	return claims
}

// UnverifiedIssuer reads the iss claim of a SET before it is verified, to decide how to verify
// it. Nothing read this way is trusted. "" if the SET cannot be parsed or has no issuer.
func UnverifiedIssuer(encodedSET string) string {
	return ssf.StringMember(UnverifiedPayload(encodedSET), "iss")
}

// IssuerRoutingVerifier verifies SETs of several transmitters: the iss claim of a SET selects the
// Verifier of that transmitter, which then verifies the SET, including its issuer. A SET of an
// unknown issuer is rejected.
type IssuerRoutingVerifier struct {
	verifiers map[string]Verifier
}

// NewIssuerRoutingVerifier routes by issuer.
func NewIssuerRoutingVerifier(verifiers map[string]Verifier) *IssuerRoutingVerifier {
	return &IssuerRoutingVerifier{verifiers: verifiers}
}

// KnowsIssuer implements KnowsIssuer: the issuers that have a verifier.
func (v *IssuerRoutingVerifier) KnowsIssuer(issuer string) bool {
	_, ok := v.verifiers[issuer]
	return ok && issuer != ""
}

// Verify implements Verifier.
func (v *IssuerRoutingVerifier) Verify(ctx context.Context, encodedSET string) (*ssf.EventToken, error) {
	issuer := UnverifiedIssuer(encodedSET)
	verifier, ok := v.verifiers[issuer]
	if !ok {
		return nil, Rejected(InvalidIssuer, "The SET was not issued by a known transmitter")
	}
	return verifier.Verify(ctx, encodedSET)
}
