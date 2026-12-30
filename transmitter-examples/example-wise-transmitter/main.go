// A trust domain authority that tells its relying parties what happens to its workloads, with
// the events of the OpenID WISE profile (Workload Identity Shared Events), which is a draft.
// easyssf has no constants for its event types, and the application needs none: config.json
// names the family and its 26 event types at easyssf.event-families, which gives each an
// alias (WiseWorkloadDisabled) and lets the name of the family stand for all of them; wise.go
// says what each is about, and the routes here publish them, built member by member. The Go
// port of the Spring Boot example-wise-transmitter.
//
//	go run ./transmitter-examples/example-wise-transmitter
//
// BASE_URL, TRUST_DOMAIN, RECEIVER_TOKEN and INSECURE_PUSH_URLS override what config.json
// says.
package main

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/transmitter"
)

//go:embed config.json
var configuration string

// placeholder is ${NAME:default}, as the configuration of the Spring Boot example has it.
var placeholder = regexp.MustCompile(`\$\{([A-Z_]+):([^}]*)\}`)

// settings are what config.json says: the trust domain the application is the authority of,
// what is the same for all of easyssf in the application (ssf.Settings, the family of the
// profile), and the transmitter.
type settings struct {
	TrustDomain string
	Shared      ssf.Settings
	Transmitter transmitter.Config
}

// configured binds config.json, with the environment in place of its placeholders. An
// application with viper or koanf binds the same structs from YAML: they have the tags for it.
func configured() (settings, error) {
	document := placeholder.ReplaceAllStringFunc(configuration, func(found string) string {
		parts := placeholder.FindStringSubmatch(found)
		if value := os.Getenv(parts[1]); value != "" {
			return value
		}
		return parts[2]
	})
	bound := struct {
		Example struct {
			TrustDomain string `json:"trust-domain"`
		} `json:"example"`
		Easyssf struct {
			ssf.Settings
			Transmitter transmitter.Config `json:"transmitter"`
		} `json:"easyssf"`
	}{}
	bound.Easyssf.Transmitter = transmitter.DefaultConfig()
	err := json.Unmarshal([]byte(document), &bound)
	return settings{TrustDomain: bound.Example.TrustDomain, Shared: bound.Easyssf.Settings, Transmitter: bound.Easyssf.Transmitter}, err
}

// application is the transmitter of the configuration and the routes of the example in front
// of its endpoints.
func application(ctx context.Context, config settings, log *slog.Logger) (*transmitter.Transmitter, http.Handler, error) {
	// the family and its event types first: the transmitter names them in events-supported
	if err := config.Shared.Apply(); err != nil {
		return nil, nil, err
	}
	// in memory, and with a key that is generated for this run
	built, err := transmitter.NewFromConfig(ctx, config.Transmitter, transmitter.ConfigOptions{Options: transmitter.Options{Log: log}})
	if err != nil {
		return nil, nil, err
	}
	events := &workloadEvents{transmitter: built.Transmitter, trustDomain: config.TrustDomain}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /workloads/{workload}/disable", events.disable)
	mux.HandleFunc("POST /events/{event}", events.publish)
	// everything else is the transmitter's: metadata, JWK Set, stream management, poll
	mux.Handle("/", built.Endpoints)
	return built.Transmitter, mux, nil
}

// workloadEvents is what happens to the workloads of the trust domain, as events of the OpenID
// WISE profile (draft). It is open to everybody: this is a demo, a trust domain authority
// would publish from where it disables workloads, revokes credentials and rotates its keys.
//
// The event types are named by the aliases they have as event types of the family in
// config.json, and wise.go says what each is about. easyssf has no model of events of a draft:
// they are built member by member, with the names the profile has for the members.
type workloadEvents struct {
	transmitter *transmitter.Transmitter
	trustDomain string
}

// disable: a workload is disabled, and its credential is revoked with it: two events of
// different types that have one cause, which their SETs say with the same txn (WISE,
// "Correlating Related Events"). reason is why: compromise, policy_violation, administrative
// or maintenance.
func (e *workloadEvents) disable(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("workload")
	reason := r.URL.Query().Get("reason")
	if reason == "" {
		reason = "administrative"
	}
	txn := rand.Text()
	disabledType, _ := wiseEventTypeNamed("workload-disabled")
	revokedType, _ := wiseEventTypeNamed("credential-revoked")
	subject := e.subject(disabledType, name, nil)

	disabled := ssf.NewGenericEventBuilder(disabledType.alias()).
		EventTimestamp(time.Now()).
		InitiatingEntity(ssf.InitiatingEntityAdmin).
		Member("reason", reason)
	// "the resulting credential cancellation is signaled separately through accompanying
	// credential-revoked events" (WISE, workload-disabled)
	revocation := "cessation"
	if reason == "compromise" {
		revocation = "compromise"
	}
	revoked := ssf.NewGenericEventBuilder(revokedType.alias()).
		EventTimestamp(time.Now()).
		Member("credential_type", "wit").
		Member("credential_id", "jti:"+name+"-wit").
		Member("reason", revocation)

	sets := []string{}
	for _, builder := range []*ssf.GenericEventBuilder{disabled, revoked} {
		event, err := builder.Build()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		made, err := e.transmitter.PublishWith(r.Context(), event, subject, transmitter.Publication{TransactionID: txn})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		sets = append(sets, made...)
	}
	answer(w, http.StatusOK, map[string]any{"subject": subject, "txn": txn, "sets": sets})
}

// publish: any event of the profile, by its name: POST /events/credential-rotated. ?workload=
// is the workload the event is about, for an event about a workload; an event about the trust
// domain needs none. ?txn= is what the SET has in common with others of the same cause, if
// any. The body are the members of the event as the profile names them; the time of the event
// is added.
func (e *workloadEvents) publish(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("event")
	eventType, known := wiseEventTypeNamed(name)
	if !known {
		http.Error(w, "The WISE profile has no event "+name, http.StatusNotFound)
		return
	}
	workloadName := r.URL.Query().Get("workload")
	if eventType.scope == workload && strings.TrimSpace(workloadName) == "" {
		http.Error(w, name+" is about a workload: name it with ?workload=", http.StatusBadRequest)
		return
	}
	members := map[string]any{}
	if body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20)); err != nil || (len(strings.TrimSpace(string(body))) > 0 && json.Unmarshal(body, &members) != nil) {
		http.Error(w, "The members of the event are a JSON object", http.StatusBadRequest)
		return
	}
	var missing []string
	for _, member := range eventType.required {
		if members[member] == nil {
			missing = append(missing, member)
		}
	}
	if len(missing) > 0 {
		http.Error(w, fmt.Sprintf("%s needs %v", name, missing), http.StatusBadRequest)
		return
	}
	// every WISE event says when it happened, in seconds (WISE, "Common Mandatory Claims"): a
	// member of the event, which is not the iat of its SET. It is set after the members of
	// the request, which cannot replace it or take it out
	event, err := ssf.NewGenericEventBuilder(eventType.alias()).
		Members(members).
		EventTimestamp(time.Now()).
		Build()
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	subject := e.subject(eventType, workloadName, members)
	// one SET for each stream that asked for the event and follows the subject
	sets, err := e.transmitter.PublishWith(r.Context(), event, subject, transmitter.Publication{TransactionID: strings.TrimSpace(r.URL.Query().Get("txn"))})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if sets == nil {
		sets = []string{}
	}
	answer(w, http.StatusOK, map[string]any{"event": eventType.alias(), "subject": subject, "sets": sets})
}

// subject is the subject of an event, in the uri format: a workload by its Workload
// Identifier, a URI with the trust domain as its authority (WISE, "URI Format"), and a trust
// domain by its origin, without a path (WISE, "Trust Domain Subject"). That is the trust
// domain the event names, another one where a federation with it begins or ends, and the one
// of this authority where the event names none. A deployment with SPIFFE writes
// spiffe://trust.example.com/ns/production/sa/payment-service for a workload.
func (e *workloadEvents) subject(eventType wiseEventType, workloadName string, payload map[string]any) ssf.Claims {
	if eventType.scope == trustDomain {
		if named, ok := payload["trust_domain"].(string); ok {
			return ssf.URI("wimse://" + named)
		}
		return ssf.URI("wimse://" + e.trustDomain)
	}
	return ssf.URI("wimse://" + e.trustDomain + "/workload/" + workloadName)
}

func answer(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	listen := flag.String("listen", ":9005", "address to listen on")
	flag.Parse()
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	config, err := configured()
	if err != nil {
		return err
	}
	tx, handler, err := application(ctx, config, log)
	if err != nil {
		return err
	}
	tx.Start(ctx)
	defer tx.Stop(context.Background())

	server := &http.Server{Addr: *listen, Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
	}()
	log.Info("The WISE example transmitter listens", "addr", *listen, "issuer", tx.Issuer(), "trustDomain", config.TrustDomain)
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
