// An application between a transmitter and the services behind it: towards the transmitter it
// is a receiver, with one stream there; towards its services it is a transmitter with an
// issuer of its own, and they are its receivers. That is for services the first transmitter
// does not know, cannot reach, or is not to be asked for a stream each. The one piece of SSF
// code is the relay, a receiver.Handler that publishes every event of a verified SET again.
// The Go port of the Spring Boot example-relay, without its login of users.
//
//	go run ./transmitter-examples/example-transmitter    # upstream, port 9003
//	go run ./transmitter-examples/example-relay          # port 9004
//
// UPSTREAM_ISSUER and UPSTREAM_TOKEN name the transmitter it hears from and its token there,
// BASE_URL where the application is reached, by that transmitter and by its services.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/easyssf/easyssf-go/receiver"
	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/ssf/eventtypes"
	"github.com/easyssf/easyssf-go/transmitter"
)

func env(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

// upstream is the receiver half: the application has a stream at the transmitter it hears
// from, which it creates itself on startup and is pushed to. The defaults are the receiver
// demo of example-transmitter.
func upstream(baseURL string) receiver.Config {
	config := receiver.DefaultConfig()
	config.TransmitterIssuer = env("UPSTREAM_ISSUER", "http://localhost:9003")
	// a transmitter on plain http is accepted for development only
	config.AllowInsecureHTTP = strings.HasPrefix(config.TransmitterIssuer, "http://")
	config.TransmitterAccessToken = env("UPSTREAM_TOKEN", "demo-token")
	config.Stream.Management = receiver.StreamManagementReceiver
	config.Stream.EventsRequested = []string{"CaepSessionRevoked", "CaepCredentialChange"}
	config.Stream.Description = "example-relay"
	config.Push.DeliveryEndpointURL = baseURL + config.Push.EndpointPath
	config.Push.ExpectedAuthHeader = "Bearer example-relay-push-secret"
	return config
}

// downstream is the transmitter half: an issuer of its own, and the services as its receivers,
// each with a token of its own.
func downstream(baseURL string) transmitter.Config {
	config := transmitter.DefaultConfig()
	config.Issuer = baseURL
	config.EventsSupported = []string{"CaepSessionRevoked", "CaepCredentialChange"}
	// lets a service on any machine be pushed to without TLS, to try things out
	config.InsecurePushEndpointURLs = []string{"http://*"}
	config.Receivers = map[string]transmitter.ReceiverConfig{
		"example-resource-server": {AccessToken: env("RESOURCE_SERVER_TOKEN", "example-resource-server-token")},
	}
	return config
}

// relay publishes every event of a SET the application received again, as a transmitter of
// its own: a service gets a new SET, issued and signed by the application, with a jti of its
// own, about the subject the first transmitter named.
//
// A SET that is delivered twice is passed on once: a handler is called again when another
// handler failed for the SET, and the relay publishes under the idempotency key of the SET it
// received, so the transmitter makes the same SET of it both times, with the same jti.
func relay(tx *transmitter.Transmitter, log *slog.Logger) receiver.Handler {
	return receiver.HandlerFunc(func(ctx context.Context, received *receiver.Context) error {
		for _, event := range received.Events() {
			subject := received.SubjectFor(event.EventType())
			if subject == nil || subject.IsEmpty() {
				log.Warn("An event without a subject is not passed on", "event", eventtypes.AliasOf(event.EventType()))
				continue
			}
			// an application whose services know users in another way maps the subject here
			sets, err := tx.PublishWith(ctx, event, subject.Raw(), transmitter.Publication{IdempotencyKey: received.IdempotencyKey()})
			if err != nil {
				// the SET is delivered again, and passed on then
				return err
			}
			log.Info("An event is passed on", "event", eventtypes.AliasOf(event.EventType()), "received", received.EventToken().JTI(), "sets", sets)
		}
		return nil
	})
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	listen := flag.String("listen", ":9004", "address to listen on")
	flag.Parse()
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	baseURL := strings.TrimSuffix(env("BASE_URL", "http://localhost:9004"), "/")

	// what both halves share comes first: the event types of the application, if it had any
	if err := (ssf.Settings{}).Apply(); err != nil {
		return err
	}
	built, err := transmitter.NewFromConfig(ctx, downstream(baseURL), transmitter.ConfigOptions{Options: transmitter.Options{Log: log}})
	if err != nil {
		return err
	}
	rcv, err := receiver.New(upstream(baseURL), receiver.WithLogger(log), receiver.WithHandler(relay(built.Transmitter, log)))
	if err != nil {
		return err
	}
	built.Transmitter.Start(ctx)
	defer built.Transmitter.Stop(context.Background())
	// creates the stream at the transmitter upstream, and tries again until that is there
	rcv.Start(ctx)
	defer rcv.Stop(context.Background())

	mux := http.NewServeMux()
	// upstream pushes here
	mux.Handle("POST "+rcv.PushEndpointPath(), rcv.PushHandler())
	// and the services find the transmitter, manage their streams and poll here
	mux.Handle("/", built.Endpoints)

	server := &http.Server{Addr: *listen, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
	}()
	log.Info("The example relay listens", "addr", *listen, "upstream", env("UPSTREAM_ISSUER", "http://localhost:9003"), "issuer", built.Transmitter.Issuer())
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
