package transmitter

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/easyssf/easyssf-go/ssf"
)

const (
	// DefaultDPoPMaxAge is for how long a DPoP proof is accepted after it was made, by default.
	DefaultDPoPMaxAge = 60 * time.Second
	// DefaultMaxDPoPProofs is how many proofs an InMemoryDPoPProofStore remembers at a time
	// by default.
	DefaultMaxDPoPProofs = 100_000
	// maxDPoPProofLength: a proof is a small JWT with a key in its header; what is larger is
	// none.
	maxDPoPProofLength = 16 * 1024
	minRSAKeySize      = 2048
)

// DPoPProof is a DPoP proof that was verified.
type DPoPProof struct {
	// JWK is the public key in its header, the one it is signed with.
	JWK *jose.JSONWebKey
	// Claims are its claims.
	Claims ssf.Claims
}

// DPoPProofVerifier verifies the DPoP proof of a request (RFC 9449, section 4.3): that it is
// a proof, signed with the key in its header, made for this request a moment ago, and not
// used before. That the key is the one the access token is bound to, and that the proof is one
// for that token, the AccessTokenAuthenticator checks (SsfDpopProofVerifier in Java).
type DPoPProofVerifier interface {
	// Verify takes the value of the DPoP header, the method of the request, its URL without
	// query and fragment (RFC 9449, section 4.2) and the access token the request came
	// with. It returns the proof, nil if it is not a good one.
	Verify(ctx context.Context, proof, method, targetURI string, accessToken *AccessToken) *DPoPProof
}

// DPoPProofStore remembers the DPoP proofs that were used, so that none is used twice (RFC
// 9449, section 11.1). One in memory serves one instance; several instances behind a load
// balancer need one they share (SsfDpopProofStore in Java).
type DPoPProofStore interface {
	// FirstUse notes that a proof is used, if it was not used before. proofID names the
	// proof: derived from its jti and the key it was signed with, not the jti itself. until
	// is when the proof is too old to be accepted anyway and may be forgotten. It reports
	// whether the proof is used for the first time; false also if the store cannot remember
	// it, as a proof that may be used again is refused, and so is one with an error.
	FirstUse(ctx context.Context, proofID string, until time.Time) (bool, error)
}

// InMemoryDPoPProofStore is a DPoPProofStore in memory, for one instance. It remembers a
// limited number of proofs: when it is full it refuses rather than forgets, as a proof it
// forgot could be used again.
type InMemoryDPoPProofStore struct {
	clock     Clock
	maxProofs int

	mu     sync.Mutex
	used   map[string]time.Time
	tidied time.Time
}

// NewInMemoryDPoPProofStore remembers up to maxProofs proofs at a time, DefaultMaxDPoPProofs
// if that is 0; clock tells the time, time.Now if nil.
func NewInMemoryDPoPProofStore(clock Clock, maxProofs int) *InMemoryDPoPProofStore {
	if clock == nil {
		clock = time.Now
	}
	if maxProofs <= 0 {
		maxProofs = DefaultMaxDPoPProofs
	}
	return &InMemoryDPoPProofStore{clock: clock, maxProofs: maxProofs, used: map[string]time.Time{}}
}

// FirstUse implements DPoPProofStore.
func (s *InMemoryDPoPProofStore) FirstUse(_ context.Context, proofID string, until time.Time) (bool, error) {
	if proofID == "" {
		return false, errors.New("proofID must not be empty")
	}
	now := s.clock()
	s.mu.Lock()
	defer s.mu.Unlock()
	// once a second at most, and whenever there is no room
	if len(s.used) >= s.maxProofs || s.tidied.Add(time.Second).Before(now) {
		for id, expiry := range s.used {
			if !expiry.After(now) {
				delete(s.used, id)
			}
		}
		s.tidied = now
	}
	if len(s.used) >= s.maxProofs {
		return false, nil
	}
	if _, used := s.used[proofID]; used {
		return false, nil
	}
	s.used[proofID] = until
	return true, nil
}

// Size is how many proofs are remembered.
func (s *InMemoryDPoPProofStore) Size() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.used)
}

// JWTDPoPProofVerifier is a DPoPProofVerifier with go-jose (NimbusSsfDpopProofVerifier in
// Java). A proof is a JWT of the type dpop+jwt with a public RSA or EC key in its header,
// signed with that key, with a jti, the method (htm) and the URL (htu) of the request and an
// iat that is at most the maximum age away, in either direction as clocks differ.
type JWTDPoPProofVerifier struct {
	proofs DPoPProofStore
	clock  Clock
	maxAge time.Duration
}

// NewJWTDPoPProofVerifier verifies proofs and remembers the ones that were used in proofs, an
// InMemoryDPoPProofStore if nil. clock tells the time, time.Now if nil; maxAge is for how long
// a proof is accepted after it was made, and how far in the future its iat may be,
// DefaultDPoPMaxAge if 0.
func NewJWTDPoPProofVerifier(proofs DPoPProofStore, clock Clock, maxAge time.Duration) (*JWTDPoPProofVerifier, error) {
	if maxAge < 0 {
		return nil, errors.New("maxAge must be positive")
	}
	if maxAge == 0 {
		maxAge = DefaultDPoPMaxAge
	}
	if clock == nil {
		clock = time.Now
	}
	if proofs == nil {
		proofs = NewInMemoryDPoPProofStore(clock, 0)
	}
	return &JWTDPoPProofVerifier{proofs: proofs, clock: clock, maxAge: maxAge}, nil
}

// Verify implements DPoPProofVerifier.
func (v *JWTDPoPProofVerifier) Verify(ctx context.Context, proof, method, targetURI string, accessToken *AccessToken) *DPoPProof {
	if proof == "" || len(proof) > maxDPoPProofLength || method == "" || targetURI == "" {
		return nil
	}
	jws, err := jose.ParseSignedCompact(strings.TrimSpace(proof), keyAlgorithms)
	if err != nil || len(jws.Signatures) != 1 {
		return nil
	}
	header := jws.Signatures[0].Header
	key := header.JSONWebKey
	// RFC 9449, section 4.2
	if typ, _ := header.ExtraHeaders[jose.HeaderType].(string); typ != "dpop+jwt" || key == nil || !isProofKey(key, header.Algorithm) {
		return nil
	}
	payload, err := jws.Verify(key)
	if err != nil {
		return nil
	}
	claims, err := ssf.ParseClaims(payload)
	if err != nil || claims == nil {
		return nil
	}
	jti, _ := claims["jti"].(string)
	htm, _ := claims["htm"].(string)
	htu, _ := claims["htu"].(string)
	made, dated := secondsOf(claims["iat"])
	if strings.TrimSpace(jti) == "" || !dated || htm != method || !isSameURI(htu, targetURI) {
		return nil
	}
	now := v.clock()
	if made.Before(now.Add(-v.maxAge)) || made.After(now.Add(v.maxAge)) {
		return nil
	}
	digest, err := key.Thumbprint(crypto.SHA256)
	if err != nil {
		return nil
	}
	thumbprint := base64.RawURLEncoding.EncodeToString(digest)
	// the key of the token, where the token names one: checked by the authenticator as well,
	// and here so that nobody fills the memory of proofs with proofs of keys of their own
	if accessToken != nil {
		if confirmation, ok := accessToken.Confirmation.(map[string]any); ok {
			if bound, ok := confirmation["jkt"].(string); ok && bound != thumbprint {
				return nil
			}
		}
	}
	// last, so that only a proof that is good otherwise is remembered; until it is too old to
	// be accepted anyway
	if first, err := v.proofs.FirstUse(ctx, proofID(thumbprint, jti), made.Add(v.maxAge).Add(time.Second)); err != nil || !first {
		return nil
	}
	return &DPoPProof{JWK: key, Claims: claims}
}

// isProofKey is RFC 9449, section 4.3, check 5 and 7: a public asymmetric key, which an RSA or
// an EC key is, that makes signatures of the algorithm.
func isProofKey(key *jose.JSONWebKey, algorithm string) bool {
	switch public := key.Key.(type) {
	case *rsa.PublicKey:
		// NIST SP 800-131A: an RSA key of less than 2048 bits signs nothing any more
		return public.N.BitLen() >= minRSAKeySize && (strings.HasPrefix(algorithm, "RS") || strings.HasPrefix(algorithm, "PS"))
	case *ecdsa.PublicKey:
		return strings.HasPrefix(algorithm, "ES")
	}
	return false
}

// isSameURI is RFC 9449, section 4.3, check 9, with the normalization of RFC 3986, section
// 6.2.2 and 6.2.3: the query and the fragment are left out, scheme and host are compared
// whatever their case, and the default port may be named or not.
func isSameURI(htu, targetURI string) bool {
	proved, ok := normalizedURI(htu)
	if !ok {
		return false
	}
	target, ok := normalizedURI(targetURI)
	return ok && proved == target
}

func normalizedURI(text string) (string, bool) {
	parsed, err := url.Parse(text)
	if err != nil || parsed.Scheme == "" || parsed.Hostname() == "" {
		return "", false
	}
	scheme := strings.ToLower(parsed.Scheme)
	port := parsed.Port()
	if (port == "443" && scheme == "https") || (port == "80" && scheme == "http") {
		port = ""
	}
	host := strings.ToLower(parsed.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		host += ":" + port
	}
	path := parsed.EscapedPath()
	if path == "" {
		path = "/"
	}
	return scheme + "://" + host + path, true
}

// proofID is what a proof is remembered by: its jti with the key that signed it, as two
// clients may come to the same jti. As a hash, which also keeps the store from holding what a
// client sent as it is.
func proofID(thumbprint, jti string) string {
	digest := sha256.New()
	for _, part := range []string{thumbprint, jti} {
		// with its length, so that no two lists of parts make the same input
		digest.Write([]byte(strconv.Itoa(len(part)) + ":"))
		digest.Write([]byte(part))
	}
	return hex.EncodeToString(digest.Sum(nil))
}
