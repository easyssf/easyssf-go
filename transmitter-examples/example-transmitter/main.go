// An application that is an SSF transmitter and nothing else: an issuer, the events it supports
// and one receiver under easyssf.transmitter in config.json, and two routes that stand for
// whatever in an application knows that something happened to a user and calls
// Transmitter.Publish. Streams and SETs that were not delivered are kept in a SQLite file, so
// that they are there after a restart. The Go port of the Spring Boot example-transmitter.
//
//	go run ./transmitter-examples/example-transmitter
//
// BASE_URL, RECEIVER_TOKEN and INSECURE_PUSH_URLS override what config.json says; -db names
// the database file, "" keeps everything in memory.
package main

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"syscall"
	"time"

	_ "modernc.org/sqlite"

	"github.com/easyssf/easyssf-go/sqlcore"
	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/ssf/caep"
	"github.com/easyssf/easyssf-go/transmitter"
	"github.com/easyssf/easyssf-go/transmitter/sqlstore"
)

//go:embed config.json
var configuration string

// placeholder is ${NAME:default}, as the configuration of the Spring Boot example has it.
var placeholder = regexp.MustCompile(`\$\{([A-Z_]+):([^}]*)\}`)

// transmitterConfig binds easyssf.transmitter of config.json over the defaults, with the
// environment in place of its placeholders. An application with viper or koanf binds the
// same struct from YAML: transmitter.Config has the tags for it.
func transmitterConfig() (transmitter.Config, error) {
	document := placeholder.ReplaceAllStringFunc(configuration, func(found string) string {
		parts := placeholder.FindStringSubmatch(found)
		if value := os.Getenv(parts[1]); value != "" {
			return value
		}
		return parts[2]
	})
	bound := struct {
		Easyssf struct {
			Transmitter transmitter.Config `json:"transmitter"`
		} `json:"easyssf"`
	}{}
	bound.Easyssf.Transmitter = transmitter.DefaultConfig()
	err := json.Unmarshal([]byte(document), &bound)
	return bound.Easyssf.Transmitter, err
}

// stores are the tables of the transmitter in a SQLite file, created if they are not there.
// An application with a migration tool runs schema.sql of transmitter/sqlstore instead.
func stores(ctx context.Context, file string) (*sqlstore.Stores, func(), error) {
	db, err := sql.Open("sqlite", file)
	if err != nil {
		return nil, nil, err
	}
	// one writer at a time is what a SQLite file takes
	db.SetMaxOpenConns(1)
	ops := sqlcore.NewOperations(db, sqlcore.SQLite)
	if _, err := sqlstore.Prepare(ctx, ops, "EASYSSF_", true); err != nil {
		_ = db.Close()
		return nil, nil, err
	}
	return sqlstore.NewStores(ops, "EASYSSF_", nil), func() { _ = db.Close() }, nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	listen := flag.String("listen", ":9003", "address to listen on")
	database := flag.String("db", filepath.Join(os.TempDir(), "easyssf-example-transmitter.sqlite"), "the SQLite file, \"\" for memory")
	flag.Parse()
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	config, err := transmitterConfig()
	if err != nil {
		return err
	}
	options := transmitter.Options{Log: log}
	if *database != "" {
		kept, closeDatabase, err := stores(ctx, *database)
		if err != nil {
			return err
		}
		defer closeDatabase()
		options = kept.Options(options)
	}
	// the transmitter of the configuration: its settings, its receiver, its endpoints. The key
	// is generated for this run, as the configuration names none (signing.jwk-set-location)
	built, err := transmitter.NewFromConfig(ctx, config, transmitter.ConfigOptions{Options: options})
	if err != nil {
		return err
	}
	tx := built.Transmitter
	tx.Start(ctx)
	defer tx.Stop(context.Background())

	mux := http.NewServeMux()
	// what happens to the users of the application. Open to everybody: this is a demo, an
	// application publishes from where it ends sessions and changes credentials
	mux.HandleFunc("POST /users/{user}/revoke-sessions", func(w http.ResponseWriter, r *http.Request) {
		// every stream that asked for the event and follows the user gets a SET (CAEP 1.0,
		// section 3.1)
		publish(w, r, tx, caep.NewEvent("CaepSessionRevoked").
			EventTimestamp(time.Now()).
			InitiatingEntity(ssf.InitiatingEntityAdmin).
			ReasonAdmin("en", "Sessions ended by an administrator"))
	})
	mux.HandleFunc("POST /users/{user}/change-password", func(w http.ResponseWriter, r *http.Request) {
		// CAEP 1.0, section 3.3
		publish(w, r, tx, caep.NewEvent("CaepCredentialChange").
			EventTimestamp(time.Now()).
			CredentialType("password").
			ChangeType("update").
			InitiatingEntity(ssf.InitiatingEntityUser))
	})
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		// whether the outbox can be reached, which is asked of the database every ten seconds
		// at most, and what it holds
		if failure := tx.Health().Failure(r.Context()); failure != nil {
			answer(w, http.StatusServiceUnavailable, map[string]any{"issuer": tx.Issuer(), "status": "down", "outbox": failure.Error()})
			return
		}
		health := map[string]any{"issuer": tx.Issuer(), "status": "up"}
		for _, kind := range []string{transmitter.OutboxPush, transmitter.OutboxPoll} {
			counts, err := tx.Outbox().Counts(r.Context(), kind)
			if err != nil {
				http.Error(w, err.Error(), http.StatusServiceUnavailable)
				return
			}
			health[kind] = counts
		}
		answer(w, http.StatusOK, health)
	})
	// everything else is the transmitter's: metadata, JWK Set, stream management, poll
	mux.Handle("/", built.Endpoints)

	server := &http.Server{Addr: *listen, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
	}()
	log.Info("The example transmitter listens", "addr", *listen, "issuer", tx.Issuer(), "database", *database)
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func publish(w http.ResponseWriter, r *http.Request, tx *transmitter.Transmitter, builder *caep.Builder) {
	user := r.PathValue("user")
	event, err := builder.Event()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	// one SET for each stream that gets the event; none if no stream wants it
	sets, err := tx.Publish(r.Context(), event, ssf.IssSub(tx.Issuer(), user))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if sets == nil {
		sets = []string{}
	}
	answer(w, http.StatusOK, map[string]any{"user": user, "event": event.EventType(), "sets": sets})
}

func answer(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
