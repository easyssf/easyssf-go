package transmitter

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/go-jose/go-jose/v4"

	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/ssf/signing"
)

// KeySigner is a SETSigner with its keys in memory (NimbusSsfSetSigner in Java): it signs with
// one key and publishes that one and the ones it signed with before, until they are retired.
// Safe for concurrent use.
type KeySigner struct {
	mu      sync.RWMutex
	signing *signing.Signer
	// the public keys that are published besides the one that signs
	others []jose.JSONWebKey
	// the key_ops of the published keys that say what they are for, by key id: go-jose does
	// not keep them. A list that is empty is one as well: a key for nothing
	operations map[string][]string
}

// NewKeySigner signs with the signer, see signing.NewSigner; it needs a key id, as a receiver
// finds the key of a SET by it once there are several.
func NewKeySigner(signer *signing.Signer) (*KeySigner, error) {
	if signer == nil {
		return nil, errors.New("signer must not be nil")
	}
	if signer.KeyID() == "" {
		return nil, errors.New("the key of a transmitter needs a key id")
	}
	return &KeySigner{signing: signer}, nil
}

// GenerateKeySigner signs with an RSA key of 2048 bits that is made now, under RS256 and a
// random key id: for tests and for trying things out, as the key is gone with the process and
// every start has another.
func GenerateKeySigner() (*KeySigner, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	signer, err := signing.NewSigner(key, jose.RS256, newID())
	if err != nil {
		return nil, err
	}
	return NewKeySigner(signer)
}

// Sign implements SETSigner.
func (s *KeySigner) Sign(_ context.Context, claims ssf.Claims) (string, error) {
	s.mu.RLock()
	signer := s.signing
	s.mu.RUnlock()
	return signer.Sign(claims)
}

// JWKSet implements SETSigner: the key that signs first, then the others.
func (s *KeySigner) JWKSet(context.Context) ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	keys := signing.JWKSet(s.signing)
	keys.Keys = append(keys.Keys, s.others...)
	if len(s.operations) == 0 {
		return json.Marshal(keys)
	}
	published := make([]json.RawMessage, 0, len(keys.Keys))
	for _, key := range keys.Keys {
		encoded, err := key.MarshalJSON()
		if err != nil {
			return nil, err
		}
		if operations, said := s.operations[key.KeyID]; said {
			var members map[string]any
			if err := json.Unmarshal(encoded, &members); err != nil {
				return nil, err
			}
			members["key_ops"] = operations
			if encoded, err = json.Marshal(members); err != nil {
				return nil, err
			}
		}
		published = append(published, encoded)
	}
	return json.Marshal(map[string]any{"keys": published})
}

// publishedOperations are the key_ops of the public part of a key as it is published (RFC
// 7517, section 4.3): what a private key is for, its public part is not. A key that signs is
// published as one that verifies, and likewise one that decrypts or unwraps as one that
// encrypts or wraps; what is derived with both parts of a key is nothing its public part
// does. A key none of whose operations are left is published with an empty list, and not
// without one, which would say that it is for anything: a receiver would verify with a key
// that is there to derive keys with. A key that was given as a public key keeps what it says.
func publishedOperations(operations []string, private bool) []string {
	published := make([]string, 0, len(operations))
	for _, operation := range operations {
		if private {
			switch operation {
			case "sign", "verify":
				operation = "verify"
			case "decrypt", "encrypt":
				operation = "encrypt"
			case "unwrapKey", "wrapKey":
				operation = "wrapKey"
			default:
				continue
			}
		}
		if !oneOf(published, operation) {
			published = append(published, operation)
		}
	}
	return published
}

// operationsOf are the key_ops a JWK in JSON has, nil if it has none.
func operationsOf(jwk []byte) (*[]string, error) {
	var said struct {
		Operations *[]string `json:"key_ops"`
	}
	if err := json.Unmarshal(jwk, &said); err != nil {
		return nil, errors.New("not a JWK: " + whyNot(jwk, err))
	}
	return said.Operations, nil
}

// publishing notes what the key of a JWK says it is for, for when it is published.
func (s *KeySigner) publishing(keyID string, jwk []byte, private bool) error {
	operations, err := operationsOf(jwk)
	if err != nil || operations == nil {
		return err
	}
	if s.operations == nil {
		s.operations = map[string][]string{}
	}
	s.operations[keyID] = publishedOperations(*operations, private)
	return nil
}

// KeyID is the key id of the key that signs.
func (s *KeySigner) KeyID() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.signing.KeyID()
}

// PublishedKeyIDs are the key ids of the published keys, the one that signs first.
func (s *KeySigner) PublishedKeyIDs() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ids := make([]string, 0, 1+len(s.others))
	ids = append(ids, s.signing.KeyID())
	for _, other := range s.others {
		ids = append(ids, other.KeyID)
	}
	return ids
}

// Publish publishes a key ahead of signing with it, so that receivers that cache the JWK Set
// have it when the first SET signed with it arrives; Rotate starts signing with it.
func (s *KeySigner) Publish(next *signing.Signer) error {
	if next == nil || next.KeyID() == "" {
		return errors.New("the key of a transmitter needs a key id")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if next.KeyID() == s.signing.KeyID() {
		return errors.New("the key that signs has that key id")
	}
	for _, other := range s.others {
		if other.KeyID == next.KeyID() {
			return errors.New("a published key has that key id")
		}
	}
	s.others = append(s.others, next.PublicJWK())
	return nil
}

// Rotate starts signing with another key. The key that signed until now stays published, see
// Retire. The new key has a key id that no published key has, unless it is that key, published
// ahead.
func (s *KeySigner) Rotate(next *signing.Signer) error {
	if next == nil || next.KeyID() == "" {
		return errors.New("the key of a transmitter needs a key id")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if next.KeyID() == s.signing.KeyID() {
		return errors.New("the key that signs has that key id")
	}
	published := next.PublicJWK()
	others := []jose.JSONWebKey{s.signing.PublicJWK()}
	for _, other := range s.others {
		if other.KeyID != next.KeyID() {
			others = append(others, other)
			continue
		}
		// without the key itself, should it have been published ahead; another key under its
		// id is refused
		if !sameKey(other, published) {
			return errors.New("a published key has that key id")
		}
	}
	// the key as it is given now says nothing of what it is for
	delete(s.operations, next.KeyID())
	s.signing, s.others = next, others
	return nil
}

func sameKey(first, second jose.JSONWebKey) bool {
	one, err := first.Thumbprint(crypto256)
	other, otherErr := second.Thumbprint(crypto256)
	return err == nil && otherErr == nil && string(one) == string(other)
}

// Retire takes a key that does not sign out of the JWK Set: every SET signed with it was
// delivered or given up, and verified. A SET that is still on its way cannot be verified after
// that. It reports whether the key was published; false also for the key that signs, which is
// not taken out.
func (s *KeySigner) Retire(keyID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for index, other := range s.others {
		if other.KeyID == keyID {
			s.others = append(append([]jose.JSONWebKey(nil), s.others[:index]...), s.others[index+1:]...)
			delete(s.operations, keyID)
			return true
		}
	}
	return false
}

// NewKeySignerFromJWK signs with a private key as a file or a secret holds it: a JWK (RFC
// 7517) in JSON, RSA, EC or Ed25519, with its kid. It signs with the alg of the key if it has
// one, else with the algorithm of its curve for an EC key and RS256 for an RSA key, which the
// CAEP Interoperability Profile 1.0 requires (section 2.6); NimbusSsfSetSigner.ofJwk in Java.
//
// A key that says it is for something else is refused: one whose use is not sig (RFC 7517,
// section 4.2), and one whose key_ops do not have sign (section 4.3).
func NewKeySignerFromJWK(jwk []byte) (*KeySigner, error) {
	var key jose.JSONWebKey
	if err := json.Unmarshal(jwk, &key); err != nil {
		return nil, errors.New("not a JWK: " + whyNot(jwk, err))
	}
	signer, err := signerOf(key, jwk)
	if err != nil {
		return nil, err
	}
	built := &KeySigner{signing: signer}
	if err := built.publishing(signer.KeyID(), jwk, true); err != nil {
		return nil, err
	}
	return built, nil
}

// NewKeySignerFromJWKSet signs with the first private key of a JWK Set (RFC 7517, section 5)
// in JSON and publishes all its keys, each of which needs a key id of its own. That is the
// form in which several instances of an application are given the same keys, and in which a
// key is changed for all of them: a new set with the new key first and the key before still
// in it, until the SETs signed with it are delivered; NimbusSsfSetSigner.ofJwkSet in Java.
//
// The first private key is the one that signs, whatever it says it is for: one that is for
// encryption is refused as NewKeySignerFromJWK refuses it, and not passed over. A key that
// says what it is for with key_ops is published with those of its public part: one that signs
// as one that verifies, as a receiver that goes by them (Web Crypto) would not verify with a
// key that says sign, and one that derives keys as a key for nothing.
func NewKeySignerFromJWKSet(jwkSet []byte) (*KeySigner, error) {
	var keys jose.JSONWebKeySet
	if err := json.Unmarshal(jwkSet, &keys); err != nil {
		return nil, errors.New("not a JWK Set: " + whyNot(jwkSet, err))
	}
	var raw struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(jwkSet, &raw); err != nil || len(raw.Keys) != len(keys.Keys) {
		return nil, errors.New("not a JWK Set")
	}
	signs := -1
	for index, key := range keys.Keys {
		if key.Key != nil && !key.IsPublic() {
			signs = index
			break
		}
	}
	if signs < 0 {
		return nil, errors.New("the JWK Set has no private key to sign with")
	}
	signer, err := signerOf(keys.Keys[signs], raw.Keys[signs])
	if err != nil {
		return nil, err
	}
	built := &KeySigner{signing: signer}
	if err := built.publishing(signer.KeyID(), raw.Keys[signs], true); err != nil {
		return nil, err
	}
	seen := map[string]bool{signer.KeyID(): true}
	for index, key := range keys.Keys {
		if index == signs {
			continue
		}
		if key.KeyID == "" {
			return nil, errors.New("every key of a JWK Set needs a key id")
		}
		if seen[key.KeyID] {
			return nil, fmt.Errorf("two keys of the JWK Set have the key id %s", key.KeyID)
		}
		seen[key.KeyID] = true
		published := key.Public()
		if !published.Valid() {
			return nil, fmt.Errorf("the key %s of the JWK Set cannot be published", key.KeyID)
		}
		if err := built.publishing(key.KeyID, raw.Keys[index], !key.IsPublic()); err != nil {
			return nil, err
		}
		built.others = append(built.others, published)
	}
	return built, nil
}

// signerOf signs with a private JWK. jwk is its JSON, for the key_ops, which go-jose does not
// read.
func signerOf(key jose.JSONWebKey, jwk []byte) (*signing.Signer, error) {
	if key.Key == nil || key.IsPublic() {
		return nil, errors.New("the JWK is no private key to sign with")
	}
	if key.KeyID == "" {
		return nil, errors.New("the key of a transmitter needs a key id")
	}
	// RFC 7517, section 4.2: a key that says it is for encryption does not sign
	if key.Use != "" && key.Use != "sig" {
		return nil, fmt.Errorf("a SET is signed with a key whose use is sig or not said, not %s", key.Use)
	}
	// RFC 7517, section 4.3: what key_ops lists is all the key is for, also where it has no
	// use
	operations, err := operationsOf(jwk)
	if err != nil {
		return nil, err
	}
	if operations != nil && !oneOf(*operations, "sign") {
		return nil, fmt.Errorf("a SET is signed with a key whose key_ops have sign or are not said, not %v", *operations)
	}
	return signing.NewSigner(key.Key, jose.SignatureAlgorithm(key.Algorithm), key.KeyID)
}

// privateMembers are the members of a JWK that are private: of an RSA key (RFC 7518, section
// 6.3.2), of an EC or an OKP key (section 6.2.2; RFC 8037, section 2) and of a symmetric one
// (section 6.4.1).
var privateMembers = []string{"d", "p", "q", "dp", "dq", "qi", "k", "r", "t"}

// whyNot is why a text is no key, without anything of a private key: what the parser says is
// for whoever configures the transmitter, and ends up in a log. A text that is no JSON is not
// quoted at all, as a parser quotes what it stumbled over, which may be a piece of the key; of
// a text that is JSON, the values of the private members are taken out of what the parser
// says. The error of the parser is no cause of what is returned, as it says the same.
func whyNot(text []byte, parser error) string {
	var document map[string]any
	if err := json.Unmarshal(text, &document); err != nil || document == nil {
		return "it is no JSON object"
	}
	reason := parser.Error()
	var secrets []string
	collectPrivate(document, &secrets)
	// the longest first, so that none is left over as the rest of another
	sort.SliceStable(secrets, func(i, j int) bool { return len(secrets[i]) > len(secrets[j]) })
	for _, secret := range secrets {
		reason = strings.ReplaceAll(reason, secret, "(left out)")
	}
	return reason
}

func collectPrivate(value any, secrets *[]string) {
	switch members := value.(type) {
	case map[string]any:
		for name, member := range members {
			_, object := member.(map[string]any)
			_, list := member.([]any)
			if oneOf(privateMembers, name) && !object && !list {
				if secret := fmt.Sprint(member); secret != "" {
					*secrets = append(*secrets, secret)
				}
				continue
			}
			// the keys of a set, and the other primes of an RSA key (oth)
			collectPrivate(member, secrets)
		}
	case []any:
		for _, member := range members {
			collectPrivate(member, secrets)
		}
	}
}
