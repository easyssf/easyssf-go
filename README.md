# easyssf-go

Building blocks for the
[OpenID Shared Signals Framework (SSF)](https://openid.net/specs/openid-sharedsignals-framework-1_0.html)
in Go, for applications that receive security events: a **receiver** library on `net/http` that
mounts on any Go web framework, an in-process **test transmitter**, and database stores on
`database/sql`. A port of [easyssf for Java](https://github.com/easyssf/easyssf), following the
layout of [easyssf-dotnet](https://github.com/easyssf/easyssf-dotnet) and
[easyssf-rust](https://github.com/easyssf/easyssf-rust); the four share their test suites, their
database tables and their configuration keys.

**Turn a Go application into an SSF receiver without implementing SET validation, metadata
discovery, PUSH and POLL delivery, stream management and replay protection yourself.** Reacting to
a security event is a function:

```go
rcv, err := receiver.New(config,
    receiver.WithHandler(receiver.ForEventFunc("CaepSessionRevoked",
        func(ctx context.Context, event *receiver.Context) error {
            subject := event.Subject()
            // end what you hold for subject.SessionID() or subject.Sub()
            return nil
        })))
if err != nil {
    log.Fatal(err)                                    // every configuration failure at once
}
rcv.Start(ctx)                                        // registers the stream, starts polling
mux.Handle("POST "+rcv.PushEndpointPath(), rcv.PushHandler()) // POST /ssf/push
```

Version 0.9.0 is at feature parity with [easyssf 0.9.0 for Java](https://github.com/easyssf/easyssf);
the version follows the Java library, and below 1.0 a release may break the API when the
CHANGELOG says so. Go 1.26 or later, no cgo, Apache-2.0.

## Packages

| Package | Holds |
|---|---|
| `ssf` | The vocabulary: SETs, subjects, delivery methods, stream requests and configurations, transmitter metadata, the events of all families (`ssf.Event`), the SET builder; `ssf/eventtypes` the event type URIs with aliases and families; `ssf/caep`, `ssf/risc`, `ssf/scim` the typed events and their builders; `ssf/signing` signs SETs |
| `receiver` | The receiver: verification, de-duplication with a lease, push and poll, stream management, typed handlers, token revocation, session termination, metrics; `Config` and `Receiver`, which assembles a receiver from it; `PushHandler` (an `http.Handler`) and `RevocationMiddleware` |
| `receiver/sqlstore` | The three tables shared with Java, .NET and Rust, on `database/sql`: SQLite, PostgreSQL, MySQL and MariaDB, with the versions of their schema |
| `transmitter` | A minimal transmitter, a first cut: settings, stream management, signed SETs through an outbox, pushed and polled, the endpoints as an `http.Handler`; in memory, see [A transmitter](#a-transmitter) |
| `transmitter/sqlstore` | The stores of a transmitter on `database/sql`, in the tables of `easyssf-transmitter-jdbc`: streams, subjects, the outbox and a lock, with the versions of their schema |
| `sqlcore` | What the database stores of both sides share: `Operations`, the dialects, the `Migrator`, the keys of rows; `receiver/sqlstore` hands its types on under the names it had |
| `ssftest` | `TestTransmitter`: signs SETs, serves metadata and the JWK Set, issues tokens, emulates stream management and the poll endpoint, in-process through an `*http.Client` it hands out, no socket involved |
| `conformance` (own module) | Runs the OpenID conformance suite's SSF receiver test plans against the receiver, with the suite started by testcontainers-go, see [Conformance](#conformance) |

There is no package per web framework: `PushHandler` is an `http.Handler`, so it mounts on
`net/http`, chi and gorilla/mux as it is, and on gin and echo through `gin.WrapH` and
`echo.WrapHandler`. Anything else calls `PushHandler.Handle(ctx, authorizationHeader, body)` and
sends the status and body it returns (see [Any framework](#any-framework)).

## What it does

- **Verifies a SET** (RFC 8417): signature against the transmitter's JWK Set, `typ`, `iss`, `aud`,
  `jti`, `iat`, `events` and the top-level `sub_id` SSF 1.0 requires. Rejections carry the error
  codes of RFC 8935 (`invalid_request`, `invalid_key`, `invalid_issuer`, `invalid_audience`).
  go-jose checks the signature only; every claim rule is the library's, because a SET has no
  `exp` and a JWT library's claim validation would reject every SET.
- **Caches the JWK Set** and fetches it again when a SET names a key it does not know, rate
  limited so that bogus SETs cannot make the receiver flood the transmitter.
- Accepts only asymmetric signature algorithms, by default `RS256`, `RS384`, `RS512`, `PS256`,
  `PS384`, `PS512`, `ES384` and `ES512`, and RSA keys of at least 2048 bits. The algorithms on
  256-bit elliptic curves (`ES256`, `EdDSA`), which are being deprecated for JOSE, are accepted
  when `set-validation.accepted-algorithms` lists them, with a warning. A `jti` of more than 255
  characters or with U+0000, which the stores could not keep, is rejected, as is a SET with text
  that is not Unicode (an escaped surrogate without its pair, RFC 8259, section 8.2) and one
  with an event that has no type.
- Holds a SET to **what the receiver demands of it** beyond that: an age limit by event type,
  family or namespace from the configuration, and the `SETPolicy`s of the application, see
  [What a receiver demands of a SET](#what-a-receiver-demands-of-a-set).
- Resolves **subjects** (RFC 9493): every simple format, complex subjects, aliases, the `scim`
  format, and the conventions of early SSF drafts and of Keycloak behind explicit modes.
- Knows the **event types** of SSF, CAEP, RISC and SCIM Events (RFC 9967) by URI and by alias
  (`CaepSessionRevoked`), and lets you register aliases and families for the event types of
  your own or of a profile that is still a draft, see
  [Event types of an application](#event-types-of-an-application). The **typed
  handlers** `CaepHandler`, `RiscHandler` and `ScimHandler` dispatch by kind with typed access
  to the payload (`event.CredentialType()`, `event.Reason()`, `event.Data()`).
- **Receives pushed SETs** (RFC 8935): checks the transmitter's `Authorization` header in constant
  time, verifies, **skips SETs it has already processed** (`jti` de-duplication with a lease and
  claim renewal, so a SET another instance is handling is left alone and one abandoned by a crash
  is taken over), hands verified events to the handlers, answers `202`, `400` with an error
  document, `401`, `413`, `500` or `503`. The handlers run detached from the request context and a
  panic in one is a failed handler, so a transmitter that disconnects does not cancel them. The
  header is checked before the body is read; with several transmitters every one can have an
  **endpoint of its own** (`push.endpoints`), which knows its header without reading the SET.
- **Polls for SETs** (RFC 8936): short or long polling, acknowledgements and error reports ride on
  the next request and wait in a `PollAckStore` until it succeeded, invalid SETs are reported with
  their error code, as is a SET listed under another `jti` than its own, `Retry-After` and `429`
  are honoured, the acknowledgements owed are flushed on shutdown, batch after batch. A poll goes
  on fetching a backlog only after a response of which a SET was settled, and the report of a
  SET whose `jti` no store keeps (too long, not Unicode) is kept in memory until a request
  carried it, so that such a SET does not come again for good. An answer
  that is not a poll response (no `sets` object, RFC 8936, section 2.3) fails the poll instead of
  passing for "no SETs", unless `poll.allow-empty-response` says otherwise.
- **Discovers the transmitter** from its `.well-known/ssf-configuration`, at the SSF location and
  at the one OpenID providers tend to use, and holds its issuer and endpoints to `https` unless a
  loopback address or `allow-insecure-http` says otherwise.
- **Manages its stream** (SSF 1.0, section 8.1): looks a stream up by id, or reuses, updates or
  creates the stream it wants (`ssf.StreamRequest`, with the properties a transmitter defines for
  itself), in the background with retries, learns the audience of the SETs
  and the poll endpoint from it, refuses a stream the transmitter created with another issuer,
  validates **verification events** by stream and state, and deletes the stream on shutdown when
  asked. The management and poll endpoints are called with a fixed token or one obtained with the
  **client credentials grant**, renewed ahead of its expiry and after a `401`. The client
  authenticates with its secret, with a JWT it signs (`private_key_jwt`), with a JWT of its
  platform (a Kubernetes service account token, say) or with its TLS client certificate (RFC
  8705), see [Authenticating without a secret](#authenticating-without-a-secret).
- **Revokes access tokens and sessions**: `session-revoked` events fill a `TokenRevocationStore`;
  `RevocationMiddleware` rejects tokens with that `sid` or that `sub` issued up to the event. A
  `SessionTerminator` ends server-side sessions as the event arrives, or takes the login out of
  them, by what `event-actions` maps the event type to;
  `SubjectMatchesWithin` tells
  which sessions belong to the subject of an event, `scim` subjects included. Both act **only
  within the issuers the transmitter of the event is responsible for**, see
  [The issuers of a transmitter](#the-issuers-of-a-transmitter).
- **Shares its state between instances** with `receiver/sqlstore`: processed SETs, revocations
  and the acknowledgements owed in the tables of the Java library, so that a SET pushed to one
  instance is handled once and acknowledged by whichever instance polls next.
- Records **metrics** through the `Metrics` interface under the Java names and reports its
  **health** per transmitter: metadata resolved, stream registered, last poll.

## Getting started

```sh
go get github.com/easyssf/easyssf-go
```

The configuration keys are those of the Spring Boot starter and the .NET options, in kebab-case,
under `easyssf.receiver`; `receiver.Config` carries `json`, `yaml` and `mapstructure` tags, so
bind it with `encoding/json`, `yaml.v3`, koanf or viper over `receiver.DefaultConfig()`:

```yaml
easyssf:
  receiver:
    transmitter-issuer: https://idp.example/realms/demo   # required
    expected-audience: https://my-app.example             # or let the receiver register the stream
    push:
      expected-auth-header: "Bearer ${SSF_PUSH_SECRET}"   # recommended
```

```go
config := receiver.DefaultConfig()
decoder := yaml.NewDecoder(file)
decoder.KnownFields(true)                               // a misspelt key fails instead of keeping the default
if err := decoder.Decode(&wrapper{EasySSF: struct{ Receiver *receiver.Config }{&config}}); err != nil { ... }

rcv, err := receiver.New(config,
    receiver.WithLogger(slog.Default()),
    receiver.WithHandler(receiver.ForEventFunc("CaepCredentialChange", credentialsChanged)))
if err != nil { ... }                                   // the configuration is validated, every failure at once
rcv.Start(ctx)                                          // registers the stream, starts polling
defer rcv.Stop(context.Background())                    // sends the acknowledgements it owes
```

Decode the configuration strictly: `Config.Validate` checks the values it gets, but a key the
decoder did not recognise is dropped before that, and a misspelt `expected-auth-header` or
`allow-insecure-http` then silently keeps its default. `yaml.v3` has `Decoder.KnownFields(true)`,
`encoding/json` `Decoder.DisallowUnknownFields()`, mapstructure `ErrorUnused: true` (viper's
`UnmarshalExact`, koanf's `UnmarshalWithConf` with that in `DecoderConfig`).

```go

mux := http.NewServeMux()
mux.Handle("POST "+rcv.PushEndpointPath(), rcv.PushHandler())
// after the middleware that validates the access token and leaves its claims on the request
revoked := receiver.RevocationMiddleware(rcv.TokenRevocationStore(), func(r *http.Request) (receiver.TokenClaims, bool) {
    claims, ok := r.Context().Value(jwtClaimsKey).(MyClaims)
    return receiver.TokenClaims{Issuer: claims.Iss, Subject: claims.Sub, SessionID: claims.Sid, IssuedAt: claims.Iat}, ok
})
mux.Handle("GET /api/orders", revoked(orders))
mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) { json.NewEncoder(w).Encode(rcv.Health(r.Context())) })
```

To poll instead of being pushed to, and to let the receiver register its own stream:

```yaml
easyssf:
  receiver:
    transmitter-issuer: https://idp.example/realms/demo
    delivery-method: poll
    stream:
      management: receiver
      events-requested: [CaepSessionRevoked, CaepCredentialChange]
    poll:
      long-polling: true
    oauth2:
      token-uri: https://idp.example/realms/demo/protocol/openid-connect/token
      client-id: my-app
      client-secret: "..."
```

The audience of the stream is learned from the registration, so `expected-audience` is not needed;
until the stream is registered, SETs are left for redelivery (`503`). Every stream the
transmitter returns must carry its issuer, or the stream is not used: its SETs would not verify.

- **Several instances** register under the same credentials and reuse the one stream, as the
  registrar finds it on startup. Several instances that start at the same time against a
  transmitter with no stream yet may each create one, unless the transmitter allows a single
  stream per receiver (Keycloak does); every event is then delivered once per stream, with a `jti`
  of its own, which the dedup store cannot tell apart. Start one instance first, or let the
  transmitter manage the stream.
- **`stream.delete-on-shutdown` is for a single instance**: the stream is shared, so the first
  instance to stop deletes it for the others, and the next one to start creates a new stream with
  a new audience.

Several transmitters go under
`easyssf.receiver.transmitters.<name>`, each with the same settings; the one at `easyssf.receiver`
is named `default`, and the push endpoint authenticates each by its own header.
`receiver.WithTransmitterCustomizer` replaces parts of any transmitter before it is assembled.

### A push endpoint per transmitter

The shared endpoint of a receiver with several transmitters has to read the SET before it knows
whose `Authorization` header to expect. `easyssf.receiver.push.endpoints: per-transmitter` gives
every transmitter that delivers by push an endpoint at the endpoint path followed by its name,
`/ssf/push/default` and `/ssf/push/<name>`; `both` keeps the shared endpoint as well, and `shared`,
the default, changes nothing. `Receiver.PushEndpoints()` serves what the setting asks for, by the
path of the request:

```go
mux.Handle("POST "+rcv.PushEndpointPath(), rcv.PushEndpoints())      // POST /ssf/push
mux.Handle("POST "+rcv.PushEndpointPath()+"/", rcv.PushEndpoints())  // POST /ssf/push/<name>
```

The endpoint of a transmitter checks the `expected-auth-header` of that transmitter before it
reads the body and rejects a valid SET of another transmitter of the receiver with
`invalid_issuer`; a name that is not the one of a transmitter that pushes is answered with `404`.
`Receiver.PushHandlerFor(name)` is the handler of one transmitter, to mount it elsewhere, and
`PushHandler.AuthenticateFor` and `HandleFor` are what a framework without `http.Handler` calls.

### The issuers of a transmitter

A transmitter is responsible for its own issuer, the `iss` of its SETs: the two ready-made
handlers only act on the sessions and tokens of that issuer, ignore an event whose subject names
another, with a warning, and hand the issuers to the `SessionTerminator` for the subjects that
name none (an email address, a session identifier). The signature of a SET proves who sent it,
not that the sender is responsible for the subject, which matters as soon as a receiver has more
than one transmitter, the identity providers of the tenants of an application for instance. If a
transmitter is not the issuer of the tokens and sessions, an SSF service next to the identity
provider say, tell the receiver which issuers it is responsible for besides its own:

```yaml
easyssf:
  receiver:
    transmitter-issuer: https://ssf.example
    subject-issuers: [https://idp.example/realms/demo]
```

Without that, its events are ignored. Your own handlers find the issuers in
`event.SubjectIssuers()` and ask `event.IsSubjectIssuer(issuer)`; a receiver assembled by hand
sets `ProcessorOptions.SubjectIssuers`.

### Authenticating without a secret

`easyssf.receiver.oauth2.client-authentication-method` says how the receiver authenticates at the
token endpoint: `client_secret_basic` (the default) or `client_secret_post` with
`oauth2.client-secret`, or without a secret:

```yaml
oauth2:
  token-uri: https://idp.example/realms/demo/protocol/openid-connect/token
  client-id: my-app
  client-authentication-method: private-key-jwt   # RFC 7523
  private-key-jwt:
    private-key: file:/etc/ssf/receiver.key        # RSA or EC, PEM; a path or the PEM content
    key-id: receiver-key                           # optional kid
    # algorithm: PS256                             # default RS256, or ES256/ES384/ES512 by the curve
    # audience: https://idp.example/realms/demo    # default the token endpoint
    # certificate: file:/etc/ssf/receiver.crt      # names the certificate in x5t#S256, for Entra ID
```

- **`private-key-jwt`** (`private_key_jwt`, OpenID Connect Core 1.0, section 9; RFC 7523): every
  token request carries a new JWT signed with the key of the receiver, valid for a minute.
  Encrypted keys are not supported, Go's standard library does not decrypt PKCS #8. A key of the
  curve P-256 is used with a warning, as `ES256` is being deprecated. For an authorization server
  that finds the key of the client by its certificate and not by a `kid`, Microsoft Entra ID for
  instance, `private-key-jwt.certificate` is the certificate of the key in PEM format, a path or
  the content: the JWT names it in its `x5t#S256` header (RFC 7515, section 4.1.8); with
  `algorithm: PS256` that is what Entra documents for its certificate credentials. Not yet tried
  against an Entra tenant. In code: `receiver.NewPrivateKeyJWTTokenProvider` with
  `ClientCredentialsOptions.ClientAssertionCertificate`.
- **`client-assertion`**: a JWT the platform issues for the workload, such as the projected
  service account token of a Kubernetes pod, read from `oauth2.client-assertion.file` with every
  token request, or provided by a `receiver.ClientAssertionProvider` given with
  `receiver.WithClientAssertionProvider`. `client-id` is optional. In code:
  `receiver.NewClientAssertionTokenProvider` with a `receiver.NewFileClientAssertionProvider`.
- **`tls-client-auth`** (`tls_client_auth` and `self_signed_tls_client_auth`, RFC 8705): the
  client certificate authenticates, the token request names the client with `client_id`. The
  certificate is the one of the `*http.Client` given with `receiver.WithHTTPClient`
  (`tls.Config.Certificates` of its transport); there is no setting for it, as Go has no
  counterpart of Spring's SSL bundles. The same client calls the transmitter, so
  certificate-bound access tokens (RFC 8705, section 3) work at the stream management and poll
  endpoints. In code: `receiver.NewTLSClientAuthTokenProvider`.

Every setting, with its default, is documented on `receiver.Config` and its sub-structs
(`go doc ./receiver Config`); the keys are those of the
[.NET configuration table](https://github.com/easyssf/easyssf-dotnet#configuration) in
kebab-case, with durations as strings such as `"30s"` or `"24h"`. The HTTP timeout of
`easyssf.receiver.http.timeout` applies per call, so that a long poll can wait longer; the default
client has no `Timeout` of its own, and one given with `WithHTTPClient` caps every call.

A management, metadata or JWK Set call that fails with a connection error or a `408`, `429`,
`500`, `502`, `503` or `504` is tried again, twice by default, after a quarter of a second
doubling up to five seconds or the `Retry-After` the transmitter sends
(`easyssf.receiver.http.retry.max-retries`, `initial-backoff`, `max-backoff`; `max-retries: 0`
turns it off). Poll requests are not retried: the poller has its interval and pauses on
`Retry-After`. The stream registrar keeps retrying a failed registration regardless.

Every endpoint of a transmitter, configured or taken from its metadata or stream, the poll
endpoint included, must use `https`, or `http` on loopback (`allow-insecure-http` lifts that, for
development only); the poll endpoint is checked before every request, as the access token goes
there. A response body larger than `easyssf.receiver.http.max-response-size` (`"4MB"` by
default) fails the call without being buffered. A
redirect is followed only within the origin of the request, the same scheme, host and port, and
only to a scheme the policy allows, whatever the `http.Client` passed in would do: an `https`
endpoint cannot send the receiver's token to `http`, to another host or to another port.

An issuer or an endpoint with user information (`https://user:password@host/`) is refused, and
so is `push.delivery-endpoint-url` with it: an issuer names a transmitter, a push is authorized
with the `authorization_header` of the stream and a poll with an access token, so nothing of SSF
needs a password in a URL, and RFC 9110, section 4.2.4 deprecates it.

**What messages and logs say.** A transmitter may put a token into the URL of its poll
endpoint, so the URLs the other side provides are not named: a failed poll is `Poll request
failed with status 503`, a failed stream management call `Stream management request (POST)
failed with status 400: invalid_request`, and the health has no JWK Set location. A URL of your
configuration, the issuer, the metadata locations derived from it and the token endpoint, is
named without query, fragment and user information. And what somebody else says is not quoted
where a message is logged or kept (`Poller.LastPollError`, `StreamRegistrar.LastError`, the
health): the error of an `http.Client`, of a store, a handler or a `TokenProvider` of yours is
named by its type, `*net.OpError`, as its message may quote the URL it called. Of an error
response of the transmitter the error code is taken if it is one of RFC 8935, RFC 6749 or RFC
6750 or one of the transmitter of easyssf (`ssf.KnownErrorCode`), and not the description. The
error itself is still there for `errors.As` and `errors.Is`, and a handler that failed is the
`First` of the `*HandlingError`. An `http.RoundTripper` of yours that has
something to say returns an `*ssf.HTTPError`, whose message is shown.

Every call to a transmitter goes through a `receiver.Authorizer`: the bearer token of its
`TokenProvider`, and the headers of `easyssf.receiver.headers` (an API key, a tenant), which are
sent with every call including those for metadata and keys. For headers on particular endpoints
only, or anything else a transmitter wants, compose `receiver.StaticHeaders`,
`receiver.EndpointHeaders` and your own `receiver.AuthorizerFunc` (the endpoint a request is for
is `receiver.EndpointOf(ctx)`) with `receiver.Authorizers` and give the result to
`receiver.NewStreamClient` and `receiver.NewPoller` in a `WithTransmitterCustomizer`.

### chi, gorilla/mux, gin, echo

```go
r.Method(http.MethodPost, rcv.PushEndpointPath(), rcv.PushHandler())   // chi
r.Handle(rcv.PushEndpointPath(), rcv.PushHandler()).Methods("POST")    // gorilla/mux
g.POST(rcv.PushEndpointPath(), gin.WrapH(rcv.PushHandler()))           // gin
e.POST(rcv.PushEndpointPath(), echo.WrapHandler(rcv.PushHandler()))    // echo
```

The revocation middleware is `func(http.Handler) http.Handler`, which chi and gorilla take as
they are and gin and echo through their adapters.

### Any framework

`PushHandler.Handle(ctx, authorizationHeader, body)` returns a status and an optional JSON body.
Give it a context that outlives the request so that a transmitter that disconnects does not cancel
the handlers, and call `Authenticate` before the body is read, so that a caller without the
expected header does not make the endpoint read up to 256 KiB:

```go
if refused := rcv.PushHandler().Authenticate(authorization); refused != nil {
    // send refused.Status and refused.Body without reading the body of the request
}
response := rcv.PushHandler().Handle(context.WithoutCancel(reqCtx), authorization, body)
// send response.Status and, if not nil, response.Body as application/json with Content-Language: en
```

Assembling the parts by hand reads like the plain Java section of the Java README: a `Verifier`
over a `JWKSetSource`, a `Processor` with a `JTIDedupStore` and handlers, a `PushHandler` over
the processor, a `StreamClient` with a `StreamRegistrar`, a `Poller`; see
`receiver/processor_test.go`, `receiver/stream_test.go` and `receiver/poll_test.go`.

### Typed handlers

```go
type stepUp struct{ receiver.NoopCaepHandler }

func (stepUp) OnAssuranceLevelChange(ctx context.Context, event *caep.Event, context *receiver.Context) error {
    if event.ChangeDirection() == "decrease" {
        // require a step-up for context.Subject().Sub() to event.CurrentLevel()
    }
    return nil
}

rcv, err := receiver.New(config, receiver.WithHandler(receiver.Caep(stepUp{})))
```

`receiver.Risc` and `receiver.Scim` do the same for RISC 1.0 and SCIM Events; a handler that also
implements `OnCaepEvent` (`OnRiscEvent`, `OnScimEvent`) sees every event of its family first and
dispatches with `receiver.DispatchCaepEvent` when it wants to.

A handler for the events of one type without the methods per kind is a function:
`Context.Events()` gives the events of a SET as the types of their families (`*caep.Event`,
`*risc.Event`, `*scim.Event`, `*ssf.StreamEvent`, and `*ssf.GenericEvent` for an event type that
has no model), `receiver.EventsOf[*caep.Event](event)` those of one, and `receiver.ForEvents`
calls a function for each:

```go
audit := receiver.ForEvents(func(ctx context.Context, event *caep.Event, set *receiver.Context) error {
    log.Info("CAEP event", "event", event.Alias(), "by", event.Initiator(), "jti", set.EventToken().JTI())
    return nil
})
```

The type is one of those, or `ssf.Event` for all of them. A handler for another type, one of
the application that implements `ssf.Event` for instance, would never be called, as the
receiver makes the events: `receiver.New` refuses it, and `receiver.CheckHandler(handler)`
tells for a handler that is given to a `Processor` directly.

### Ending sessions

An application whose sessions are not access tokens (an OIDC client with a session cookie) gives
the receiver a `SessionTerminator` over its session store; `receiver.SubjectMatchesWithin` compares
the subject of an event with the claims of the ID token a user logged in with, among the sessions
of users of the issuers the transmitter of the event is responsible for:

```go
func (s *sessions) TerminateSessions(ctx context.Context, subject *ssf.Subject, issuers []string) (int, error) {
    ended := 0
    for id, session := range s.all() {
        if receiver.SubjectMatchesWithin(subject, session.IDTokenClaims, session.Username, nil, issuers) {
            s.end(id)
            ended++
        }
    }
    return ended, nil
}

rcv, err := receiver.New(config, receiver.WithSessionTerminator(sessions))
```

`easyssf.receiver.event-actions` says what an event does, by event type (alias or URI), and
`session-termination` how a `scim` subject is matched (`externalId` and `id` with `sub`,
`userName` with `preferred_username` by default):

```yaml
event-actions:                               # the first two are the defaults, entries add to them
  CaepSessionRevoked: terminate-session      # the session the event names, or all of the user if it names none
  CaepCredentialChange: logout-user          # all sessions of the user, and the session it names
  CaepAssuranceLevelChange: require-authentication   # the login is taken out, the session stays
  RiscAccountDisabled: log                   # logged with its subject, nothing changes
  CaepRiskLevelChange: notify-security       # an action of the application
```

`ignore` takes a default away. `require-authentication` needs a terminator that also implements
`receiver.AuthenticationRequirer` (`RequireAuthentication(ctx, subject, issuers)`); one that
cannot take the login out of a session ends it, so that nobody stays logged in who should not.
The lists `session-termination.session-event-types` and `user-event-types` of earlier releases
are deprecated, still work and are removed in 0.11.0: a list that is set replaces the events
mapped to its action.

The event is named by its alias or URI. An alias is found whatever its case is, as an
environment variable or a loader that lowers keys has it (`caepsessionrevoked`); such an entry
goes before one that writes the alias as it is, so the environment wins over a file. A key that
is no event type, a misspelt alias for instance, fails `Config.Validate` and with it
`receiver.New`.

The key is not about sessions alone. Any other name is that of a `receiver.EventAction` given
with `receiver.WithEventAction`, which is applied to every event of the types mapped to it,
whatever the event is about, a user, a device or a workload; `log` and `ignore` are there for any
event type as well. The three actions on sessions and the two defaults need session termination
to be on (`session-termination.enabled`, which it is by default, and a `SessionTerminator`):
where there are no sessions, an action for them is not applied, and a warning says so when the
receiver starts. Other handlers see the event whatever it is mapped to: token revocation acts on
a session revoked event also when it is mapped to `log`. A receiver without sessions maps its event types to
its own actions:

```go
isolate := receiver.EventActionFunc("isolate-workload", func(ctx context.Context, event ssf.Event, set *receiver.Context) error {
    return mesh.Isolate(ctx, set.SubjectFor(event.EventType()).Identifier().Value())   // idempotent
})
rcv, err := receiver.New(config, receiver.WithEventAction(isolate))   // event-actions: {<event type URI>: isolate-workload}
```

An action with the name of one of the receiver takes its place, and a name nobody has fails
`receiver.New`. An event type has one action; what depends on more than the type, the reason of
an event for instance, is decided in the action or in a handler.

The `issuers` are those of [the transmitter of the event](#the-issuers-of-a-transmitter). An event
whose subject names another issuer does not reach the terminator; for the subjects that name none
(an email address, a session or opaque identifier, a `scim` resource) `SubjectMatchesWithin` only
matches claims whose `iss` is one of them, so a session of a login that does not tell its issuer
is not ended. Pass them on: with `receiver.SubjectMatches`, which matches whatever the issuer, a
transmitter ends the sessions of the users of another identity provider.

### What a receiver demands of a SET

RFC 8417 does not limit the age of a SET, and nothing is refused for its age by default. A
receiver for which an event is worth nothing, or does harm, when it comes late says how old a SET
may be (`iat`); an older one is refused with `invalid_request`:

```yaml
set-validation:
  max-age: 24h                               # every SET nothing else is said of
  event-max-age:
    caep: 1h                                 # a family: caep, risc, scim, ssf or one of easyssf.event-families
    CaepSessionRevoked: 5m                   # an event type, by alias or URI
    "https://events.example/billing/": 10m   # what the URIs of some event types start with, ending in / or :
```

The event type comes before such a start, the longest start first, that before the family, and
that before `max-age`; a SET with several events is held to the shortest. A name that is none of
these fails `Config.Validate`, as does a start without the scheme of a URI (`foo/`), and an alias
is found whatever its case is. A transmitter delivers
a SET again that could not be delivered, with the `iat` it had: the limit has to be longer than
the transmitter keeps trying, or SETs are lost that way. The age is taken without a clock skew.

### Event types of an application

An event type of an application gets an alias, so that it can be named wherever an event type
is. The event types of a specification are a family, known by what their URIs begin with:
`eventtypes.CAEP`, `RISC`, `SCIM` and `SSF`. The event types of an application, or of a
profile that is still a draft, are named together by a family that is registered, and can then
be named where a family is, in the age a SET may have for instance. easyssf has no constant
for a draft, as its namespace may still change; for the Workload Identity Shared Events
profile (OpenID WISE) that is:

```go
wise, err := eventtypes.RegisterFamily("wise", "https://schemas.openid.net/secevent/wise/event-type/")
err = wise.RegisterEventTypes("workload-disabled", "credential-revoked")
err = eventtypes.RegisterAlias("AcmeLogin", "https://events.acme.example/login")
```

An event type of a family is named by what follows the namespace in its URI and gets an alias
as the built-in ones have theirs, the name of the family and its own in Pascal case:
`WiseWorkloadDisabled` (`Family.AliasOf`, `Family.EventType` for the URI). The name of the
family stands for all its event types where several are listed: `events-requested: [wise,
CaepSessionRevoked]` asks for the two above and one of CAEP, and on the transmitter
`events-supported` and the `events` of a receiver take it the same way
(`eventtypes.ResolveAll`); `caep` is every CAEP event type easyssf has a constant for. A
family nobody named event types of would be a list of nothing and is refused there. What a
peer sends is event types and is not read that way. An event of such a type is an
`*ssf.GenericEvent`, which a transmitter builds member by member:

```go
event, err := ssf.NewGenericEventBuilder("WiseWorkloadDisabled").
    EventTimestamp(time.Now()).                    // event_timestamp, in seconds
    InitiatingEntity(ssf.InitiatingEntityAdmin).
    ReasonAdmin("en", "Decommissioned").           // once per language
    Member("reason", "administrative").            // any other member
    Build()
```

`ssf.Settings` takes both from a configuration and registers them, the families first. It is
what a receiver and a transmitter of one application have in common, so it is bound from
`easyssf` and not from `easyssf.receiver`, and applied before `receiver.New`:

```yaml
easyssf:
  event-families:
    wise:
      namespace: https://schemas.openid.net/secevent/wise/event-type/
      event-types: [workload-disabled, credential-revoked]
    acme: https://events.acme.example/           # the namespace alone
  event-aliases:
    AcmeLogin: https://events.acme.example/login
```

```go
var settings ssf.Settings                    // bound from easyssf
if err := settings.Apply(); err != nil {     // a *ssf.SettingsError names the setting and its entry
```

A name is a family or an alias of an event type, never both, whatever its case, and the name
of a family has no `:` or `/`: where a configuration takes either, the name tells which one is
meant. A name or a namespace another family has is refused, and so is an event type of a
family whose alias is taken or whose URI is none. Families and aliases are kept once for the
process. `easyssf.receiver.event-aliases`, where the aliases were before 0.10.0, still
works, is deprecated and goes with 0.11.0.

What else an application demands, by event type, family or transmitter, is a `receiver.SETPolicy`.
It is asked about every SET that is verified and refuses one with `receiver.Rejected` and an error
code of RFC 8935, section 2.4; a refused SET is not handled, not recorded as processed, and its
transmitter is told the error:

```go
onlySessions := receiver.SETPolicyFunc(func(ctx context.Context, token *ssf.EventToken) error {
    if _, ok := token.Events()[eventtypes.CaepSessionRevoked]; !ok {
        return receiver.Rejected(receiver.AccessDenied, "Only session-revoked events are taken from this transmitter")
    }
    return nil
})
rcv, err := receiver.New(config, receiver.WithSETPolicy(onlySessions))
```

`receiver.New` gives the age limits of the configuration and then these policies to the verifier
each transmitter ends up with, also one a `WithTransmitterCustomizer` put in. Without a
`Receiver`: `VerifierOptions.Policies`, `receiver.ApplySETPolicies(verifier, policies...)` for a
verifier of another kind, and `receiver.NewSETMaxAgePolicyBuilder()` for the age limit.

### Sharing state between instances

A SET is pushed to one instance of an application. `receiver/sqlstore` keeps the processed SETs,
the revocations and the acknowledgements a poller owes in the database of the application, in the
tables of the Java library (`EASYSSF_PROCESSED_SET`, `EASYSSF_REVOCATION`, `EASYSSF_POLL_ACK`):

```go
db, err := sql.Open("pgx", databaseURL)
stores := sqlstore.NewStores(sqlstore.NewOperations(db, sqlstore.PostgreSQL), config)
if err := stores.PrepareTables(ctx); err != nil { ... }   // migrates or checks the tables, per easyssf.receiver.data
cleanup := stores.Cleanup()                               // purges expired rows every data.cleanup-interval
cleanup.Start(ctx)
rcv, err := receiver.New(config, append(stores.Options(), receiver.WithHandler(...))...)
```

`sqlstore.SQLite` (modernc.org/sqlite, no cgo), `sqlstore.PostgreSQL` (pgx), `sqlstore.MySQL` and
`sqlstore.MariaDB` (go-sql-driver) are the known dialects, `sqlstore.DialectFor(driverName)` picks
one; the statements are plain SQL with `?` placeholders, rewritten to `$n` for PostgreSQL, and
`sqlstore.StoreStatements` with `NewStoresWithStatements` changes one for an installation that
needs it.

The schema has versions. With `initialize-schema: always` (or `embedded` on SQLite)
`PrepareTables` creates the table `EASYSSF_SCHEMA_VERSION` and all three tables and applies the
numbered migrations (`sqlstore.Migrate`), each once, also where several instances start together;
with `never` it changes nothing and fails if the version table says the tables are behind. Either
way it then checks every table: **identifiers have to be compared exactly**, a table whose
collation takes `order-A` and `order-a` for one is refused with the statements that change it.
`schema.sql`, `schema-mysql.sql`, `schema-mariadb.sql` and `migration/*.sql` of the package are
the files of the Java library byte for byte, for Flyway or Liquibase: an installation with its own
migration tool runs the numbered scripts from `V2` on, `V1__baseline.sql` is the schema of 0.9.0.

**Upgrading from 0.9.0 on MySQL or MariaDB:** the tables have to be rebuilt so that identifiers
are compared exactly. `initialize-schema: always` does it on startup, as migration 2, which takes
as long as the tables are large; otherwise, and to choose the moment, run `schema-mysql.sql` or
`schema-mariadb.sql` with your table prefix before startup. See the CHANGELOG for the revocations
that have to be reapplied.

**Issuers of up to 255 characters**: that is what the tables keep. `receiver.New` fails for a
transmitter with a longer issuer when it is given these stores and uses them for it (the one
for acknowledgements only for a transmitter that is polled), and names the setting. The stores
refuse such an issuer themselves as well, and a longer poll endpoint of a poller that is known by
it, without quoting it. Ids of sessions and subjects may be longer, they are kept as their SHA-256
then.
On another store, implement `JTIDedupStore`, `TokenRevocationStore` and `PollAckStore` and give
them to `receiver.New` with `WithDedupStore`, `WithTokenRevocationStore` and `WithPollAckStore`.

## Testing your receiver

`ssftest.TestTransmitter` signs SETs, serves its metadata and JWK Set, hands out access tokens and
emulates the stream management and poll endpoints, all in-process through the `*http.Client` it
hands out: give it to the receiver as its HTTP client, no socket is involved.

```go
transmitter := ssftest.New()
rcv, err := receiver.New(configFor(transmitter.Issuer()), receiver.WithHTTPClient(transmitter.Client))
set := transmitter.Set("CaepSessionRevoked", ssf.Complex(ssf.IssSub(transmitter.Issuer(), "alice"), ssf.Opaque("session-1")))
// POST set to /ssf/push, or transmitter.QueueSet(set) for a polling receiver
ssftest.Eventually(t, 5*time.Second, "the acknowledgement", func() bool { return len(transmitter.AcknowledgedSets()) == 1 })
```

`transmitter.SetAvailable(false)` simulates an outage, `transmitter.ExpireAccessTokens()` a
rejected token, `transmitter.SetLongPollHold(d)` a transmitter that holds long polls,
`ssftest.ClientFor(a, b)` routes to several transmitters, `ssftest.GenerateKey(1024, "weak")` makes
keys a receiver has to reject, `ssftest.Sign` and `ssftest.SignWith` sign claims with any key and
algorithm, `ssftest.Unsigned` makes an `alg: none` token. `transmitter.PublishJWKs` publishes keys
of any type, for a transmitter that does not sign with RSA, and
`transmitter.PushAuthorizationHeader(streamID)` returns the `Authorization` header the receiver
set for a stream, which the stream configurations the transmitter returns do not contain.

The client authenticates with `ssftest.ClientSecret` by default. For a receiver that authenticates
without a secret, `transmitter.RequirePrivateKeyJWT(publicKey)` makes the token endpoint verify a
signed assertion (`private_key_jwt`), and
`transmitter.RequireClientAssertion(issuer, subject, issuerKey)` one that a platform issued, such
as a Kubernetes service account token, which `transmitter.SignClientAssertion` makes. Mutual TLS
needs a handshake, which the in-process client does not have: serve the transmitter over TLS on a
loopback port and name the certificate of the client:

```go
transmitter := ssftest.New()
client := ssftest.NewTLSIdentity("receiver")
server := transmitter.StartTLS(ssftest.NewTLSIdentity("transmitter", transmitter.Host()), client)
defer server.Close()
transmitter.RequireClientCertificate(client.Certificate)
rcv, err := receiver.New(config, receiver.WithHTTPClient(server.Client(client))) // presents the certificate
```

The transmitter keeps its issuer, issues its token to that certificate only and accepts the token
at the stream management and poll endpoints only with it (RFC 8705, sections 2 and 3).
`transmitter.ClientAuthenticationFailures()` tells why a client was refused.

A SET of your own is built with `ssf.NewSET` and signed with `ssf/signing`, which the test
transmitter uses too (`transmitter.Signer()`):

```go
claims, err := ssf.NewSET(issuer).Audience("https://app.example").
	Subject(ssf.Complex(ssf.IssSub(issuer, "alice"), ssf.Opaque("session-1"))).
	Event("CaepSessionRevoked", caep.NewPayload().EventTimestamp(time.Now()).InitiatingEntity("admin").Build()).
	Claims()
signer, err := signing.NewSigner(privateKey, jose.RS256, "key-1") // RSA, ECDSA or Ed25519
set, err := signer.Sign(claims)                                   // typ secevent+jwt, kid key-1
```

`caep.NewEvent`, `risc.NewEvent` and `scim.NewEvent` build an event with a method for each claim
its family reads, and refuse an event type of another family:
`ssf.NewSET(issuer).AddEvent(caep.NewEvent("CaepCredentialChange").CredentialType("password").MustEvent())`.

## A transmitter

Package `transmitter` is a minimal SSF transmitter, a port of the core of `easyssf-transmitter`
of the Java library. **A first cut**: it is here to use the types of `ssf` from the producing
side and to be something a receiver can be run against; its API may still change, and it keeps
everything in memory.

```go
settings := transmitter.NewSettings("https://idp.example")
settings.EventsSupported = []string{"CaepSessionRevoked", "CaepCredentialChange"}
signer, err := transmitter.NewKeySigner(key)        // a *signing.Signer with a key id; GenerateKeySigner() for a test
tx, err := transmitter.New(settings, signer, transmitter.Options{})
tx.Start(ctx)                                       // tries failed pushes again, keeps the outbox tidy
defer tx.Stop(ctx)

receivers, err := transmitter.NewFixedTokenAuthenticator("receiver", accessToken, transmitter.AccessManage)
endpoints, err := transmitter.NewEndpointsOf(tx, receivers)
mux.Handle("/", endpoints)                          // or ask transmitter.MayHandle(r.URL.EscapedPath())

// when a session ends
event, err := caep.NewEvent("CaepSessionRevoked").Event()
jtis, err := tx.Publish(ctx, event, ssf.IssSub("https://idp.example", userID))
```

What it does:

- publishes the transmitter metadata (SSF 1.0, section 7) and its JWK Set;
- lets a receiver create, read, update, replace and delete its stream, read and set its status,
  add and remove subjects, and ask for a verification event (section 8.1), with `READ`
  (`ssf.read`) and `MANAGE` (`ssf.manage`) access as the CAEP Interoperability Profile divides it;
- signs one SET per event and stream (RFC 8417) and delivers it **polled** (RFC 8936) or
  **pushed** (RFC 8935), through an outbox with retries, a backoff, `Retry-After` and dead
  letters; a paused stream keeps its events, a disabled one drops them;
- takes events of any family (`tx.Publish(ctx, event, subject)`), also under an idempotency key
  or with a `txn` of the application (`tx.PublishWith`);
- serves several issuers, one per tenant, from shared stores (`transmitter.Transmitters`).

| Endpoint, below the issuer | |
|---|---|
| `/.well-known/ssf-configuration` (before the path of the issuer) | transmitter metadata |
| `/jwks` | JWK Set |
| `/streams` | stream configuration: `POST`, `GET`, `PATCH`, `PUT`, `DELETE` |
| `/status` | stream status: `GET`, `POST` |
| `/subjects/add`, `/subjects/remove` | subjects of a stream; not there with `Settings.SubjectManagementEnabled = false` |
| `/verify` | verification request |
| `/poll/{stream_id}` | poll delivery |

The metadata and the JWK Set are public documents, and a page of another origin may read them:
they are answered with `Access-Control-Allow-Origin: *`, and a preflight request for them is
answered (CORS). OpenID Connect Discovery recommends that, and so does the draft of SSF 1.1
(section 7.2), so that a client in a browser can find a transmitter and verify a SET.
`endpoints.CORSDisabled = true` turns it off. The other endpoints need a token and never permit
a request of another origin. A CORS middleware of the application that answers preflight
requests itself can ask `endpoints.PermitsCrossOrigin(ctx, url)`; one that answers them for
every path has to leave the endpoints of the transmitter out, or it permits what they do not.

What a transmitter works with is given to `transmitter.Options`, each with a default for one
process: `StreamStore`, `StreamSubjectStore`, `OutboxStore` and `ReceiverRegistrationStore` (in memory), `SETPusher` (HTTP),
`PushEndpointPolicy` (https only; `PublicAddressesOnly` keeps it out of its own network),
`SecretStore` (the `Authorization` header a receiver wants on its pushes, kept with the stream),
`StreamEventFilter`, `Lock`, `OutboxListener`. `tx.Streams()` is the stream management without
HTTP, for a receiver and for whoever operates the transmitter (`SetStatus`, `Delete`,
`SendVerification`, `ExpireInactiveStreams`), and `tx.Outbox()` shows what waits and what was
given up.

Everything is in memory unless the options name other stores. `transmitter/sqlstore` has them
for a database, in the tables of the Java library (`EASYSSF_STREAM`, `EASYSSF_STREAM_SUBJECT`,
`EASYSSF_OUTBOX`, `EASYSSF_LOCK`, `EASYSSF_RECEIVER`), on SQLite, PostgreSQL, MySQL and MariaDB:

```go
ops := sqlcore.NewOperations(db, sqlcore.PostgreSQL)
if _, err := sqlstore.Prepare(ctx, ops, sqlstore.DefaultTablePrefix, true); err != nil { ... } // creates and migrates; false to require
stores := sqlstore.NewStores(ops, sqlstore.DefaultTablePrefix, nil)
tx, err := transmitter.New(settings, signer, stores.Options(transmitter.Options{}))
```

With them several instances are one transmitter: a stream a receiver created at one is known to
all, a SET is pushed by one of them, and what an instance that stops leaves is taken up by
another when its claim has run out. The schema has versions, kept in `EASYSSF_SCHEMA_VERSION`
next to those of a receiver in the same database; `schema.sql` and `migration/*.sql` of the
package are the files of the Java library, for an installation with a migration tool of its
own. An event is published in a transaction of the application with the context of that
transaction:

```go
dbtx, err := db.BeginTx(ctx, nil)
if err != nil {
    return err
}
defer dbtx.Rollback() // does nothing after a commit
// ... what the application stores with dbtx ...
inTransaction, committed := sqlstore.InTransaction(ctx, dbtx)
if _, err := tx.Publish(inTransaction, event, subject); err != nil {
    return err // rolled back: nothing is stored and nothing is published
}
if err := dbtx.Commit(); err != nil {
    return err
}
committed() // the SET is pushed now, and its stream looked at once more
```

With that context every statement of the stores runs in the transaction, what the publication
reads of streams and subjects included, so a pool of one connection is enough. The entry of the
outbox is there if and only if the transaction is committed, and nothing is pushed before: the
drainer works on the database the stores were made with and sees what was committed. `committed`
is called after a commit that succeeded and not after a rollback. Without it the SET is pushed
with the next tick of the drainer, but a SET that was held for a paused stream which was enabled
while the transaction was open stays held until the stream is told again, so do call it. The
transmitter is given the stores over the database, never an outbox store over a transaction:
such a store queues for an application that fills the outbox by hand, and claims nothing.

### Receivers with OAuth 2.0 access tokens

A receiver is known by a fixed token (`NewFixedTokenAuthenticator`), by a `ReceiverAuthenticator`
of the application, or by an access token its authorization server issued to its client, as the
CAEP Interoperability Profile has it. `AnyOf` puts several authenticators in a row.

```go
oauth := transmitter.DefaultOAuth2Settings()        // scopes ssf.manage and ssf.read, tokens of the client itself only

// tokens that are JWTs (RFC 9068), verified with the keys of their issuer
jwts, err := transmitter.NewIssuerAuthenticator(
    map[transmitter.OAuth2Client]string{{Issuer: "https://login.acme.example", ClientID: "ssf-client"}: "acme"},
    transmitter.JWTAccessTokenVerifiers(httpClient, oauth, nil), oauth)

// opaque tokens, and tokens that are to be refused as soon as they are revoked (RFC 7662)
introspector, err := transmitter.NewHTTPTokenIntrospector("https://login.globex.example/oauth2/introspect",
    "transmitter", clientSecret, oauth, transmitter.IntrospectorOptions{})
introspected, err := transmitter.NewIntrospectionAuthenticator("https://login.globex.example",
    map[string]string{"ssf-client": "globex"}, introspector, oauth)

endpoints, err := transmitter.NewEndpointsOf(tx, transmitter.AnyOf(jwts, introspected))
```

- **Who is a receiver** is named, with the issuer of its tokens and its client there: a good
  token of any other client, or of an issuer nobody named, is refused. The same client
  identifier at two issuers is two receivers.
- **What a token allows** follows from its scopes: `ssf.manage` everything, `ssf.read` reading
  the configuration and the status of streams and polling them (`ManageScope`, `ReadScope`). A
  good token with neither is known and gets 403.
- **The token has to be for the transmitter**: its `aud` names the issuer of the transmitter
  that is called, or one of `OAuth2Settings.Audiences`. Without that every token the client ever
  got, for whatever API, would open the transmitter.
- **Only a token of the client itself** is accepted by default (client credentials grant), and
  not one a user got for the client: `ClientCredentialsOnly`. Authorization servers do not agree
  on how a token shows that, nor on where the client is named: `ClientTokenClaims` (by default
  `sub` is the client; Keycloak has
  `preferred_username = service-account-{client_id:lowercase}` in a JWT and the same as
  `username` in an introspection response) and `ClientIDClaims` (`client_id`, then `azp`).
- **A JWT** has to be signed with an RSA or EC key of its issuer, be an access token by its
  type (`at+jwt`; `JWT` or no type for older authorization servers), name the issuer and have
  an `exp` that is not reached. The keys are at the JWK Set URI that is named for the issuer
  (the map given to `JWTAccessTokenVerifiers`), or where its metadata says (OpenID Connect
  Discovery, RFC 8414), read with the first token and again for a key that is new. An
  authorization server that cannot be reached is not asked again for ten seconds. A JWT is not
  checked with its issuer: one that was revoked is good until it expires. Another verification
  is an `AccessTokenVerifier` of the application.
- **Introspection** asks the authorization server about every token, as a client with a secret
  (`client_secret_basic`, `client_secret_post` or `client_secret_jwt`), or keeps an answer for
  `IntrospectionCacheDuration`, which is also how long a revoked token still works. A token
  that is a JWT of another issuer is not shown to it. An opaque token does not say whose it is:
  with two authorization servers to ask, each would be shown the tokens of the other, so
  introspect at one, and have the others issue JWTs.
- **A token bound to its holder** is accepted from that holder only: one bound to a client
  certificate (RFC 8705, `cnf.x5t#S256`) with that certificate in the TLS handshake, one bound
  to a key (DPoP, RFC 9449, `cnf.jkt`) with the `DPoP` scheme and a proof for the request, which
  needs a verifier in `authenticator.DPoP`, `transmitter.NewJWTDPoPProofVerifier(nil, nil, 0)`; without it a
  token bound to a key is refused. A token bound in another way is refused: by another
  confirmation method (`jwk`, `jwe`, `kid`, `jku`, `osc`), or by none of the two. What else
  `cnf` holds is left aside, the `kc-jkt-type` Keycloak adds for instance. A proof is good once, for a minute; the proofs that were
  used are kept in memory, so several instances need a `DPoPProofStore` they share. The proof
  names the URL the receiver called: behind a proxy that ends TLS, `Endpoints.ExternalURL` has
  to say that URL.
- **Authorization servers are called with TLS**, for their metadata, their keys and their
  introspection endpoint, or on a loopback address; `OAuth2Settings.InsecureURLPatterns`
  (`http://keycloak:8080/*`) names others, for development. Redirects are not followed.

### What a receiver may have

A receiver need not be registered: one that is not gets what the transmitter offers to
everybody. A `ReceiverRegistration` says what one receiver may have instead, and is the
transmitter's to keep: the receiver sees it only in what its stream configuration says.

```go
receivers := transmitter.NewInMemoryReceiverRegistrationStore()     // or stores.Receivers of transmitter/sqlstore
auditor := transmitter.NewReceiverRegistration("auditor")           // everything, to be limited
auditor.ClientID = "audit-client"                                   // the OAuth 2.0 client it is
auditor.Events = []string{"CaepCredentialChange"}
auditor.DeliveryMethods = []ssf.DeliveryMethod{ssf.Poll}
auditor.Access = transmitter.AccessRead
err := receivers.Save(ctx, settings.Issuer, auditor)

tx, err := transmitter.New(settings, signer, transmitter.Options{ReceiverRegistrations: receivers})
authenticator.Registrations = receivers                             // an AccessTokenAuthenticator
```

| Field | What it says for the receiver |
|---|---|
| `Events`, `DeliveryMethods` | the event types and delivery methods it may have, of what the transmitter has; `nil` for all, an empty list for none |
| `Audience` | the `aud` of its SETs, in place of the one the transmitter gives every receiver |
| `Access` | the most it may do, whatever its credentials allow; the zero value is no access, so start from `NewReceiverRegistration` |
| `PushEndpointPatterns` | where the transmitter may push its SETs: exact URLs, or URLs with `*` at the end (`https://receiver.example/ssf/*`), which is the path an endpoint begins with, so such a pattern has no query; a pattern no endpoint fits, with a dot segment at its end or a backslash, is refused. Checked when a stream is created or moved, and again before every push |
| `MinVerificationInterval`, `InactivityTimeout` | its own interval between verification requests and its own inactivity timeout, 0 for none; `nil` for the ones of the transmitter |
| `DefaultStreamStatus` | the status of a stream it creates: `paused` for a receiver whose stream is looked at first, which keeps what is published meanwhile, or `disabled` |
| `VerifyStreamAfterCreation` | whether its new stream gets a verification event, in place of the setting of the transmitter |
| `VerificationRegardlessOfStatus` | a verification event also for its paused or disabled stream (SSF 1.0, section 8.1.4, as Keycloak reads it); without it section 8.1.2 holds, as the conformance suite reads it |
| `ClientID` | the OAuth 2.0 client it is: an `AccessTokenAuthenticator` with `Registrations` finds it by the client of a token |
| `Attributes` | what the application keeps with it; a `PushEndpointPolicy` gets the registration |

An `AccessTokenAuthenticator` with `Registrations` gives a receiver the less of what its token
and its registration allow; with `ConfiguredClientsOnly` a client that is not registered is
known and may do nothing. `Profile` says which version of the protocol the receiver speaks, see
[Receivers of the drafts before SSF 1.0](#receivers-of-the-drafts-before-ssf-10);
`TracePropagation` lets the pushes to the receiver carry the trace context of the transmitter,
see [Tracing a transmitter](#tracing-a-transmitter).

### Receivers of the drafts before SSF 1.0

A transmitter speaks SSF 1.0. With `ssf.ProfileSSECAEP` in `Settings.Profiles` it speaks the
profile of the drafts before it as well (the SSE framework with CAEP), for the receivers that
are registered with that profile; every other receiver notices nothing of it.

```go
settings.Profiles = []ssf.Profile{ssf.ProfileSSF1_0, ssf.ProfileSSECAEP}
legacy := transmitter.NewReceiverRegistration("legacy")
legacy.Profile = ssf.ProfileSSECAEP
```

| For a receiver of the drafts | |
|---|---|
| Metadata | at `/.well-known/sse-configuration` followed by the path of the issuer (`Transmitter.SSEMetadata`): the same endpoints, without `spec_version`, `status_endpoint`, `authorization_schemes` and `default_subjects`, and with the delivery methods under the names of the drafts |
| Streams | may name the delivery method as the drafts did (`https://schemas.openid.net/secevent/risc/delivery-method/push` and `.../poll`), and gets back the name it used |
| SETs | no `sub_id` and no `txn`; the subject is in the event, the members of a complex subject side by side and a simple subject as its `user` |

A transmitter that does not speak the profile has no such metadata (404), and the names of the
drafts are refused for every receiver that is not registered with it.

### The receivers of a configuration

An application that names its receivers in its configuration reads each into a
`ReceiverSettings`: what is registered of it, and how it is known when it calls. The rules are
then the ones of the Java library, wherever the configuration comes from.

```go
partner := transmitter.NewReceiverRegistration("partner")
partner.Events = []string{"CaepSessionRevoked"}
receivers := []transmitter.ReceiverSettings{
    {Registration: transmitter.NewReceiverRegistration("ops"), AccessToken: opsToken},       // a fixed token
    {Registration: partner, ClientID: "ssf-client",                                          // a client of another
        AuthorizationServer: "https://login.partner.example"},                               // authorization server
}
err := transmitter.RegisterReceivers(ctx, registrations, settings, receivers)
fixed, err := transmitter.FixedTokenAuthenticators(receivers, false)
clients, err := transmitter.OAuth2ReceiverAuthenticators(receivers, transmitter.OAuth2ReceiversOptions{
    Settings: transmitter.DefaultOAuth2Settings(), Registrations: registrations})
endpoints, err := transmitter.NewEndpointsOf(tx, transmitter.AnyOf(append(fixed, clients...)...))
```

| A receiver with | is known |
|---|---|
| `AccessToken` | by that token, with the access of its registration |
| `AuthorizationServer` | as the client `ClientID` (its name if empty) of that authorization server: by JWTs verified with the keys at `JWKSetURI` or the ones its metadata names, or, with `Introspection`, by what its introspection endpoint says |
| neither | as a client of the authorization server the application is, or of an authenticator the application adds: its registration has its client, and `FixedTokenAuthenticators` refuses it unless told that clients are known |

What cannot be is refused before the first request, with a `*ReceiverSettingsError` that names
the receiver, the `ReceiverSetting` and, where it may be shown, the value: no access, a token
and a client at once, the same client twice, a JWK Set URI or an introspection endpoint
without TLS (unless `OAuth2Settings.InsecureURLPatterns` allows it), an issuer whose metadata
has no place, two introspection endpoints for one authorization server, or two authorization
servers to introspect at, where an opaque token of the one would be shown to the other. Its
`String` is the setting in kebab-case (`introspection.client-secret`), for the key of a
configuration. `ReceiverSettings` and `ReceiverIntrospection` print without their token and
secret.

### A transmitter from a configuration

`transmitter.Config` is the configuration of one transmitter, with the keys of the Spring Boot
starter of the Java library under `easyssf.transmitter`, and `NewFromConfig` puts together
what it describes: the settings, the key, the receivers, what authenticates them and the
endpoints.

```yaml
easyssf:
  transmitter:
    issuer: https://idp.example
    events-supported: [CaepSessionRevoked, CaepCredentialChange]
    inactivity-timeout: 720h
    signing:
      jwk-set-location: /run/secrets/ssf-keys.json      # the first private key signs, all are published
    receivers:
      ops:
        access-token: ${OPS_TOKEN}                      # a fixed token
      partner:
        issuer-uri: https://login.partner.example       # a client of another authorization server
        client-id: ssf-client
        access: read
        events: [CaepSessionRevoked]
        push-endpoint-urls: ["https://partner.example/ssf/*"]
```

```go
config := transmitter.DefaultConfig()               // bind easyssf.transmitter over it
built, err := transmitter.NewFromConfig(ctx, config, transmitter.ConfigOptions{
    Options: stores.Options(transmitter.Options{}), // the stores of transmitter/sqlstore, or none for memory
})
built.Transmitter.Start(ctx)
defer built.Transmitter.Stop(ctx)
mux.Handle("/", built.Endpoints)
```

| Key under `easyssf.transmitter` | Default | |
|---|---|---|
| `enabled` | `true` | `NewFromConfig` returns `ErrDisabled` otherwise |
| `issuer` | | the `iss` of the SETs and the URL the endpoints are below |
| `events-supported` | CAEP, RISC and SCIM | by alias or URI, or the name of a family for all its event types (`caep`, or one of `easyssf.event-families`); the `events` of a receiver are named the same way |
| `delivery-methods` | `push, poll` | |
| `profiles` | `ssf-1-0` | with `sse-caep` also the profile of the drafts, for the receivers with `profile: sse-caep` |
| `default-subjects` | `all` | or `none` |
| `subject-management-enabled` | `true` | the Add Subject and Remove Subject Endpoint |
| `match-subjects-by-origin` | `false` | a `uri` subject without a path stands for every `uri` subject under it (`URIOriginMatcher`) |
| `authorization-schemes` | `urn:ietf:rfc:6750` | |
| `max-poll-events`, `max-set-size` | `100`, `65535B` | |
| `min-verification-interval` | `1m` | `0s` for no limit |
| `verify-stream-after-creation`, `verify-stream-after-creation-delay` | `false`, `1.5s` | |
| `stream-per-delivery-method` | `false` | |
| `inactivity-timeout`, `inactivity-action` | never, `pause` | `pause`, `disable` or `delete` |
| `insecure-push-endpoint-urls` | | http URLs the transmitter pushes to, for development |
| `public-push-endpoints-only` | `false` | refuses push endpoints at loopback, private and link-local addresses |
| `receivers.<name>.access-token` | | a fixed token; without it the receiver is a client |
| `receivers.<name>.client-id`, `issuer-uri`, `jwk-set-uri` | | the client it is, and the authorization server whose client it is |
| `receivers.<name>.introspection.uri`, `client-id`, `client-secret`, `client-authentication-method`, `client-assertion-audience` | | asks that authorization server about every token (RFC 7662) |
| `receivers.<name>.access`, `events`, `delivery-methods`, `audience`, `push-endpoint-urls`, `min-verification-interval`, `inactivity-timeout`, `default-stream-status`, `verify-stream-after-creation`, `verification-regardless-of-status`, `trace-propagation` | | its registration, see [What a receiver may have](#what-a-receiver-may-have) |
| `signing.jwk-location`, `signing.jwk-set-location` | | a private JWK, or a JWK Set; without either a key is generated for the run, with a warning. A key whose `use` is not `sig` or whose `key_ops` do not have `sign` is refused, and a key with `key_ops` is published with the ones of its public part (`verify` for `sign`) |
| `oauth2.manage-scope`, `read-scope`, `client-credentials-only`, `audiences`, `client-id-claims`, `client-token-claims`, `introspection-cache-duration`, `insecure-urls` | as `DefaultOAuth2Settings` | what an access token has to be like |
| `outbox.interval`, `batch-size`, `max-attempts`, `backoff`, `claim-lease`, `per-stream-batch-size`, `delivery-concurrency`, `pending-max-age`, `delivered-retention`, `dead-letter-retention`, `parallel` | as `DefaultOutboxSettings` | how pushed SETs are drained |
| `outbox.poll.pending-max-age`, `delivered-retention`, `dead-letter-retention`, `cleanup-interval` | `168h`, `1h`, `336h`, `1m` | the SETs that wait to be fetched |
| `endpoints.max-request-size` | `256KB` | |
| `endpoints.cors.enabled` | `true` | whether the metadata and the JWK Set may be read from a page of another origin (CORS); the endpoints a receiver authenticates for never permit it |

`Config.Validate` reports every failure at once, each with its key
(`easyssf.transmitter.receivers.partner.issuer-uri: ...`), as a `*transmitter.ConfigError`; it
reads no file and changes nothing. What a configuration cannot name comes with
`ConfigOptions`: the stores and the pusher (`Options`), a `Signer` of the application,
`Authenticators` of its own, which are asked after the ones of the configuration, and the
`HTTPClient` that calls the authorization servers. A receiver without a token and without an
`issuer-uri` is a client such an authenticator knows; without one it is refused. The event
families and aliases of the application are `ssf.Settings` at `easyssf`, applied before.

Not there, as Go has nothing to bind them to:
`authorization-server.*`, `jdbc.*` (the stores are options), `metrics.*`, `observations.*`,
`administration.*`, `endpoints.enabled` and `endpoints.security.*`, and the client
registrations of Spring Security, in whose place an introspection names its
`client-authentication-method` itself.

### How a receiver knows a subject

An application publishes an event about a subject as it knows it itself, and by default every
receiver gets that subject as it is. Three options say otherwise:

```go
transmitter.Options{
    SubjectMapper:  pairwise{},                         // the sub_id of a SET, for each receiver
    EventMapper:    actor,                              // the payload of an event, for each receiver
    SubjectMatcher: transmitter.URIOriginMatcher(),     // which subjects stand for another
}
```

| | |
|---|---|
| `SubjectMapper` | `ToReceiver` gives the subject identifier a receiver gets: pairwise identifiers, another format, or none, and the stream gets no SET then. With `FromReceiver` (`SubjectFromReceiverMapper`) a subject a receiver adds or removes is taken back to the one the application publishes; one that is none of its own is answered with 404 |
| `EventMapper` | the payload of an event for a receiver; `nil` keeps the event from it. `MappingContext.ToReceiver` maps a subject inside the payload with the subject mapper, and `Then` asks one mapper after another |
| `SubjectMatcher` | names the subjects a receiver may have added or removed that stand for the subject of an event: a tenant for its users, a trust domain for its workloads. `URIOriginMatcher` lets `wimse://trust.example.com` stand for every `uri` subject under it, `AnySubjectMatcher` puts several together |

Both mappers get a `MappingContext` with the stream, the receiver, its registration and the
client it is, so that an identity provider gives a receiver the `sub` of its ID tokens.
Neither is asked for the events about a stream itself.

### Who operates a transmitter

What an application operates a transmitter with, an administration console or a job, are the
methods of `Streams()` that name no receiver (`EventStreams`, `FindEventStream`, `SetStatus`,
`Delete`, `SendVerification`, `ExpireInactiveStreams`) and `Outbox()` (`Counts`, `Entries`,
`Retry`, `Delete`). `Options.Authorizer` is asked before each of them, with the `Operation`
(`stream:status`, `outbox:retry`, ...) and what it is done to, and nothing is done or returned
for a caller it refuses:

```go
transmitter.Options{Authorizer: func(ctx context.Context, operation transmitter.Operation, of transmitter.OperationContext) error {
    if !userOf(ctx).May(string(operation), of.Issuer) {          // who calls is in the context
        return &transmitter.AccessDeniedError{Operation: operation}
    }
    return nil
}}
```

Without an authorizer everything is allowed. What a receiver does with its own stream is not
asked, nor what the transmitter does by itself; what the application does itself, a job that
tidies up, runs with `transmitter.AsSystem(ctx)`. A caller that may not look does not learn
whether a stream or an entry is there.

### How a push is authorized

A push carries the `Authorization` header its receiver named for its stream (SSF 1.0, section
6.1.1). RFC 8935 leaves anything else to the two sides, and `HTTPSETPusher.Authorizer` is where
an application does it: it is handed the request without any authorization, the stream it is
for (`PushContext`, with the registration of the receiver) and the client, and sends the push
itself.

```go
pusher := transmitter.NewHTTPSETPusher(nil)
pusher.Authorizer = func(ctx context.Context, request *http.Request, of transmitter.PushContext, client *http.Client) (*http.Response, error) {
    token, err := tokens.For(ctx, of.Receiver)              // an access token of the transmitter's own
    if err != nil {
        // the push has failed and is tried again; the entry of the outbox keeps the type of
        // an error, and the message of an *ssf.HTTPError
        return nil, &ssf.HTTPError{Message: "no access token for " + of.Receiver, Cause: err}
    }
    request.Header.Set("Authorization", "Bearer "+token)
    return client.Do(request)                               // or another client, or a second request with a nonce
}
```

### Tracing a transmitter

`Options.Observations` lets a tracer follow an event from where the application publishes it
(`Publish`), over the SET that is queued for each stream (`Queued`), to the push that delivers
it (`Push`), which may happen later and on another node. The interface knows no tracing
library: an implementation for OpenTelemetry starts a span in each method and runs the
function it is handed with a context that carries it. What links a push to its publication is
a small map the tracer hands over when the SET is queued, `traceparent` for most, which the
transmitter keeps with the SET in its outbox, in the same place the Java library does.

A receiver is told nothing of a trace unless its registration says so
(`TracePropagation`, `receivers.<name>.trace-propagation`): then the request of a push carries
the headers `Send` hands out. `NoopObservations` is the default and what an implementation
embeds.

What is kept with an entry of the outbox for a push that failed is the type of the error, as
the message of an HTTP client may name the push endpoint with its query; of a push a receiver
refused, the error code if it is one that is known (`ssf.KnownErrorCode`), `invalid_request`
otherwise, and not the description. The same goes for what a `SecretStore` or an
`OutboxDeliveryHandler` of yours returns: a handler says what went wrong with its result. A
push endpoint with user information is refused when a stream names it, and so are an issuer of
the transmitter and an issuer or a URL of an authorization server with it.

### Health, polls and identifiers

- `Transmitter.Health().Failure(ctx)` says why the outbox cannot be reached, `nil` if it can,
  for the health check of an application: a transmitter whose outbox is a database queues and
  delivers nothing while that database is away. The answer is kept for ten seconds, so that a
  health endpoint that is asked every second does not ask the database every time
  (`NewOutboxHealth` for another age).
- `Options.Polls` is a `PollResponder` that answers the poll requests of receivers in place of
  the `PollService`: to hold a request until there is something to deliver (long polling, RFC
  8936, section 2.2, which the library does not do), or to count what receivers fetch.
- `Options.NewID` makes the `jti` of a SET and `Options.NewTransactionID` the `txn` of the SETs
  of one event, a request or trace identifier of the application for instance; `""` sends
  none.

### Metrics of a transmitter

`Options.Metrics` is told what the transmitter does, to count and time it; `NoopMetrics`, the
default, records nothing, and an implementation embeds it to record only some of it.

| `transmitter.Metrics` | Told | Meter of the Java library |
|---|---|---|
| `EventQueued` | a SET was made for a stream, by receiver, delivery and event type | `easyssf.transmitter.events` |
| `EventSuppressed` | a stream did not get an event: `stream_disabled`, `event_not_requested`, `subject`, `filter`, `duplicate`, `too_large` | `easyssf.transmitter.events.suppressed` |
| `Pushed` | a push and how long the receiver took: `delivered`, `refused`, `deferred`, `retry`, or nothing sent: `orphaned`, `not_allowed` | `easyssf.transmitter.push` |
| `DeadLettered` | a SET was given up, pushed or polled, with its cause | `easyssf.transmitter.dead.letters` |
| `Polled` | a poll was answered: SETs served, acknowledged and rejected | `easyssf.transmitter.poll.*` |
| `VerificationRequested`, `VerificationRefused` | a verification event was queued; a request came too soon (429) | `easyssf.transmitter.verifications`, `.refused` |
| `TransmitterStarted`, `TransmitterStopped` | with the outbox, for a gauge over `OutboxStore.CountByStatus` | `easyssf.transmitter.outbox.entries` |

The issuer of the transmitter and the name of the receiver are arguments of each, so the
number of series grows with the number of receivers. An implementation for OpenTelemetry or
Prometheus is the application's: the interface is small, and it is called from the goroutines
that publish, push and answer requests, so it must not block.

Limits, on purpose for now: one stream per receiver, or one per delivery method
(`Settings.StreamPerDeliveryMethod`); poll requests are answered at once, also with
`returnImmediately: false`; pushes go to https URLs only unless `Settings.InsecurePushEndpointPatterns`
names others, for development; a failed push is tried again by the clock, so SETs may arrive out
of order after a failure.

## Examples

[`receiver-examples/`](receiver-examples) holds the ports of the Spring Boot examples: a resource server that rejects
the access tokens of revoked sessions (`-poll` polls instead of receiving pushes), an OIDC client
that ends local sessions
when Keycloak reports a revoked session or changed credentials, and a SCIM provisioning
application that mirrors SCIM `Users` from SCIM Events, with a demo service provider of its own.
The two Keycloak applications run against [`receiver-examples/keycloak`](receiver-examples/keycloak), the Docker
Compose setup with the `ssf-demo` realm shared with the Java and Rust repositories.

[`transmitter-examples/`](transmitter-examples) holds the ports of the Spring Boot examples of
the transmitter: an application that is a transmitter of a configuration and nothing else, with
its streams and its outbox in a SQLite file; an application with a transmitter for each of its
tenants, added and removed while it runs; and a relay, which is a receiver of the first and
passes its events on to the services behind it as a transmitter of its own. They run without
Docker.

## Conformance

The receiver is tested against the OpenID conformance suite's SSF and CAEP receiver test plans,
with push and poll delivery. [`conformance/`](conformance) is a module of its own: the receiver
under test that plays the stream operations a test module expects, the suite started in Docker by
testcontainers-go, and the four plan tests. They are skipped unless asked for, as a plan takes
minutes:

```sh
cd conformance && EASYSSF_CONFORMANCE_TESTS=true go test -run Plan -timeout 60m -v .
```

See [`conformance/README.md`](conformance/README.md) for the plans, the suite image
(`release-v5.3.5`, pinned by digest, the same as in the Java, .NET and Rust repositories) and
manual runs against a suite of your own.

## Not included (yet)

- A transmitter for production: package `transmitter` is a first cut, see
  [A transmitter](#a-transmitter) for what it leaves out.
- An OpenTelemetry or Prometheus implementation of `Metrics`; it is a small interface, implement
  it over your meter.
- Session integrations for gorilla/sessions or scs; `SessionTerminator` and `SubjectMatchesWithin` are
  what one needs, see `receiver-examples/oidc-client/sessions.go`.

## Build

```sh
go test -race ./...                                   # everything, in-process, no network, no Docker
EASYSSF_DATABASE_TESTS=true EASYSSF_POSTGRES_URL=... EASYSSF_MYSQL_URL=... EASYSSF_MARIADB_URL=... go test ./receiver/sqlstore
go vet ./... && gofmt -l . && make lint    # golangci-lint and govulncheck
go run ./receiver-examples/resource-server              # against the Keycloak of receiver-examples/keycloak
```
