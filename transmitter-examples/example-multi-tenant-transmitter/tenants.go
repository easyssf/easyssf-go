package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/easyssf/easyssf-go/transmitter"
)

// receiverName is the name of the receiver of a tenant. It is the same for every tenant on
// purpose: a receiver is known for its transmitter only.
const receiverName = "receiver"

var (
	errTenantExists = errors.New("there is a tenant of that name already")
	tenantName      = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`)
)

// Tenant is a tenant of the application.
type Tenant struct {
	// Name is the name of the tenant, the last segment of its issuer.
	Name string
	// Transmitter is the transmitter of the tenant.
	Transmitter *transmitter.Transmitter
	// receiverToken is the bearer token of its one receiver; an application would keep the
	// clients of the tenant and validate their access tokens.
	receiverToken string
	// receiver knows that receiver, at this tenant and at no other.
	receiver transmitter.ReceiverAuthenticator
}

// Issuer is the issuer of the transmitter of the tenant.
func (t *Tenant) Issuer() string { return t.Transmitter.Issuer() }

// TenantDirectory are the tenants of the application, in memory, and the two things the
// endpoints of the transmitters ask about them with the issuer of a request:
//
//   - transmitter.Resolver: which transmitter is that? A tenant is served from the moment it
//     is in the directory and no longer when it is gone.
//   - transmitter.ReceiverAuthenticator: which receiver of that tenant is calling? The token
//     of a receiver of one tenant is no token at another.
//
// An application with a database would look the tenant up there, and cache it: Resolve is
// called for every request.
//
// The transmitters share the stores of streams and subject registrations, the outbox of
// undelivered SETs and the pusher. Each of these is asked with the issuer, so the tenants do
// not see each other in them. What a tenant has of its own is its settings and its signing
// key.
type TenantDirectory struct {
	ctx     context.Context
	baseURL string
	log     *slog.Logger
	shared  transmitter.Options

	mu       sync.RWMutex
	byIssuer map[string]*Tenant
}

// NewTenantDirectory keeps the tenants below baseURL; their transmitters work until ctx is
// done.
func NewTenantDirectory(ctx context.Context, baseURL string, log *slog.Logger) *TenantDirectory {
	return &TenantDirectory{ctx: ctx, baseURL: strings.TrimSuffix(baseURL, "/"), log: log, byIssuer: map[string]*Tenant{},
		shared: transmitter.Options{
			StreamStore: transmitter.NewInMemoryStreamStore(), SubjectStore: transmitter.NewInMemoryStreamSubjectStore(),
			OutboxStore: transmitter.NewInMemoryOutboxStore(nil), Pusher: transmitter.NewHTTPSETPusher(nil), Log: log,
		}}
}

func (d *TenantDirectory) issuerOf(name string) string { return d.baseURL + "/tenants/" + name }

// Add adds a tenant: from now on its transmitter metadata is published and its receiver can
// create a stream. It fails with errTenantExists if there is a tenant of that name.
func (d *TenantDirectory) Add(name, receiverToken string) (*Tenant, error) {
	if !tenantName.MatchString(name) {
		return nil, errors.New("the name of a tenant is lower case letters, digits and '-'")
	}
	settings := transmitter.NewSettings(d.issuerOf(name))
	settings.EventsSupported = []string{"CaepSessionRevoked", "CaepCredentialChange"}
	// this demo runs without TLS; a transmitter pushes over https only unless it is told so
	if strings.HasPrefix(d.baseURL, "http://") {
		settings.InsecurePushEndpointPatterns = []string{"http://*"}
	}
	// the SETs of a tenant name the receiver of that tenant
	settings.Audience = func(receiver string) []string { return []string{d.issuerOf(name) + "/receivers/" + receiver} }
	signer, err := transmitter.GenerateKeySigner()
	if err != nil {
		return nil, err
	}
	// compares the token of this tenant, and of no other, in constant time; a receiver with a
	// token may do everything here
	receiver, err := transmitter.NewFixedTokenAuthenticator(receiverName, receiverToken, transmitter.AccessManage)
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.byIssuer[settings.Issuer] != nil {
		return nil, fmt.Errorf("%w: %s", errTenantExists, name)
	}
	built, err := transmitter.New(settings, signer, d.shared)
	if err != nil {
		return nil, err
	}
	built.Start(d.ctx)
	tenant := &Tenant{Name: name, Transmitter: built, receiverToken: receiverToken, receiver: receiver}
	d.byIssuer[tenant.Issuer()] = tenant
	d.log.Info("A tenant is a transmitter", "tenant", name, "issuer", tenant.Issuer())
	return tenant, nil
}

// Remove removes a tenant and returns it, nil if there is none of that name: its endpoints
// are gone with it. Its streams are deleted first, so that nothing of it stays in the stores
// the tenants share.
func (d *TenantDirectory) Remove(ctx context.Context, name string) *Tenant {
	d.mu.Lock()
	tenant := d.byIssuer[d.issuerOf(name)]
	delete(d.byIssuer, d.issuerOf(name))
	d.mu.Unlock()
	if tenant == nil {
		return nil
	}
	if _, err := tenant.Transmitter.Streams().DeleteStreams(ctx); err != nil {
		d.log.Warn("Could not delete the streams of a tenant", "tenant", name, "error", err)
	}
	tenant.Transmitter.Stop(ctx)
	d.log.Info("A tenant is gone", "tenant", name)
	return tenant
}

// Find is the tenant of that name, nil if there is none.
func (d *TenantDirectory) Find(name string) *Tenant {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.byIssuer[d.issuerOf(name)]
}

// All are the tenants, by name.
func (d *TenantDirectory) All() []*Tenant {
	d.mu.RLock()
	defer d.mu.RUnlock()
	all := make([]*Tenant, 0, len(d.byIssuer))
	for _, tenant := range d.byIssuer {
		all = append(all, tenant)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Name < all[j].Name })
	return all
}

// Resolve implements transmitter.Resolver.
func (d *TenantDirectory) Resolve(_ context.Context, issuer string) (*transmitter.Transmitter, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if tenant := d.byIssuer[issuer]; tenant != nil {
		return tenant.Transmitter, nil
	}
	return nil, nil
}

// Authenticate implements transmitter.ReceiverAuthenticator.
func (d *TenantDirectory) Authenticate(ctx context.Context, request transmitter.AuthenticationRequest) (transmitter.AuthenticationResult, error) {
	d.mu.RLock()
	tenant := d.byIssuer[request.Issuer]
	d.mu.RUnlock()
	if tenant == nil {
		if request.Authorization() != "" {
			return transmitter.RejectedCredentials(), nil
		}
		return transmitter.NoCredentials(), nil
	}
	return tenant.receiver.Authenticate(ctx, request)
}

// Close stops the transmitters of all tenants.
func (d *TenantDirectory) Close() {
	for _, tenant := range d.All() {
		tenant.Transmitter.Stop(context.Background())
	}
}

func newToken() string {
	random := make([]byte, 24)
	_, _ = rand.Read(random)
	return hex.EncodeToString(random)
}
