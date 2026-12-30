// One application whose tenants are each an SSF transmitter: an issuer below a path of its
// own, a signing key of its own, receivers of its own. The tenants are no configuration: they
// are kept in the directory (tenants.go), which is the two things the endpoints ask with the
// issuer of a request, and are added and removed while the application runs. The Go port of
// the Spring Boot example-multi-tenant-transmitter.
//
//	go run ./transmitter-examples/example-multi-tenant-transmitter
//
// It starts with the tenants acme and globex, whose receivers have the tokens acme-token and
// globex-token. BASE_URL says where the receivers reach the application.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/ssf/caep"
	"github.com/easyssf/easyssf-go/transmitter"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	listen := flag.String("listen", ":9002", "address to listen on")
	flag.Parse()
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	baseURL := os.Getenv("BASE_URL")
	if baseURL == "" {
		baseURL = "http://localhost:9002"
	}
	tenants := NewTenantDirectory(ctx, baseURL, log)
	defer tenants.Close()
	for _, name := range []string{"acme", "globex"} {
		// a token one can guess, so that the README can name it; never outside a demo
		if _, err := tenants.Add(name, name+"-token"); err != nil {
			return err
		}
	}
	// the endpoints of every tenant: the directory says which transmitter a request is for,
	// and which receiver of that tenant is calling. No route is added for a tenant
	endpoints, err := transmitter.NewEndpoints(tenants, tenants)
	if err != nil {
		return err
	}
	endpoints.Log = log

	server := &http.Server{Addr: *listen, Handler: routes(tenants, endpoints), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
	}()
	log.Info("The example multi-tenant transmitter listens", "addr", *listen, "base-url", baseURL)
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// routes are what the operator of the application does with its tenants, and what happens to
// the users of a tenant, under /admin/tenants, and the endpoints of the transmitters for
// everything else. The admin routes are open to everybody: this is a demo, an application
// puts them behind its own security.
func routes(tenants *TenantDirectory, endpoints http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /admin/tenants", func(w http.ResponseWriter, r *http.Request) {
		all := tenants.All()
		described := make([]map[string]any, 0, len(all))
		for _, tenant := range all {
			described = append(described, describe(r.Context(), tenant, false))
		}
		answer(w, http.StatusOK, described)
	})
	// adds a tenant while the application runs. The answer has the token of its receiver,
	// which is shown this once
	mux.HandleFunc("POST /admin/tenants/{name}", func(w http.ResponseWriter, r *http.Request) {
		tenant, err := tenants.Add(r.PathValue("name"), newToken())
		switch {
		case errors.Is(err, errTenantExists):
			answer(w, http.StatusConflict, map[string]any{"error": err.Error()})
		case err != nil:
			answer(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		default:
			answer(w, http.StatusCreated, describe(r.Context(), tenant, true))
		}
	})
	mux.HandleFunc("DELETE /admin/tenants/{name}", func(w http.ResponseWriter, r *http.Request) {
		if tenants.Remove(r.Context(), r.PathValue("name")) == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	// all sessions of a user of the tenant are ended: the transmitter of that tenant, and of
	// no other, tells its receivers (CAEP 1.0, section 3.1)
	mux.HandleFunc("POST /admin/tenants/{name}/users/{user}/revoke-sessions", func(w http.ResponseWriter, r *http.Request) {
		tenant := tenants.Find(r.PathValue("name"))
		if tenant == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		event, err := caep.NewEvent("CaepSessionRevoked").
			EventTimestamp(time.Now()).
			InitiatingEntity(ssf.InitiatingEntityAdmin).
			ReasonAdmin("en", "Sessions ended by the operator of "+tenant.Name).
			Event()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		// one SET for each stream of the tenant that gets the event
		sets, err := tenant.Transmitter.Publish(r.Context(), event, ssf.IssSub(tenant.Issuer(), r.PathValue("user")))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if sets == nil {
			sets = []string{}
		}
		answer(w, http.StatusOK, map[string]any{"tenant": tenant.Name, "user": r.PathValue("user"), "sets": sets})
	})
	mux.Handle("/", endpoints)
	return mux
}

func describe(ctx context.Context, tenant *Tenant, withToken bool) map[string]any {
	issuer := tenant.Issuer()
	// the metadata is before the path of the issuer (SSF 1.0, section 7.2)
	origin := issuer
	if parsed, err := url.Parse(issuer); err == nil {
		origin = parsed.Scheme + "://" + parsed.Host
	}
	streams, _ := tenant.Transmitter.Streams().Streams(ctx, receiverName)
	description := map[string]any{"name": tenant.Name, "issuer": issuer, "ssf_configuration": origin + transmitter.MetadataPath(issuer),
		"streams": len(streams)}
	if withToken {
		description["receiver_token"] = tenant.receiverToken
	}
	return description
}

func answer(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
