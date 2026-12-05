# Changelog

All notable changes to this project will be documented in this file. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the version follows the Java library.

## [Unreleased]

## [0.8.0] - 2026-12-05

A release of maintenance, at parity with easyssf 0.8.0 for Java: the dependencies are current,
the protocol behaviour, the API, the settings and the database tables are those of 0.7.0.

### Changed

- The module requires go-jose 4.1.9 (was 4.1.6). That version deprecates `jose.ParseSigned` in
  favour of `ParseSignedCompact` and `ParseSignedJSON`; the receiver parsed SETs with
  `ParseSignedCompact` already, the examples now do so for the ID token and the access token.
- The database drivers the SQL stores are tested with are pgx 5.13.0 (was 5.9.2), the MySQL driver
  1.10.2 (was 1.9.3) and modernc.org/sqlite 1.63.0 (was 1.39.0). `receiver/sqlstore` imports none
  of them, but the module's `go.mod` requires them: an application that uses one of these drivers
  gets at least this version.

### Fixed

- `TestRegistrarTellsItsListenersOnceTheStreamIsRegistered` no longer fails on a fast machine: it
  asked whether the registrar runs after a registration that had completed already. The test
  changed, the registrar did not.

## [0.7.0] - 2026-10-30

A release of hardening, at parity with easyssf 0.7.0 for Java. A host name like
`127.attacker.example` no longer passes for loopback, the poll endpoint is held to the URI policy
before every request that carries the access token, and responses from the transmitter fail above
a configurable maximum, 4 MiB by default. A polled SET must be listed under its own `jti`, and
every stream configuration the transmitter returns has its issuer checked, not only a created
one. Stopping and starting a poller, a registrar or the whole receiver again no longer leaves a
goroutine, a stale registration or a stream at the transmitter behind. Go 1.26 is the minimum.

### Security

- The acknowledgements `Poller.Stop` sends with a last request went to the poll endpoint without
  the URI policy check of the other poll requests, so a poll endpoint that the stream had moved
  to plain `http` meanwhile would have received the access token. The check now sits in the one
  method every poll request passes.
- A response body larger than the maximum was cut off at 4 MiB and failed later as invalid JSON;
  it now fails the call with `receiver.ErrResponseTooLarge`, from the `Content-Length` where the
  transmitter sends one, and is not tried again. The maximum is configurable as
  `easyssf.receiver.http.max-response-size` (`"4MB"`, the units of Spring's `DataSize`), as in the
  Java library.

### Added

- `receiver.DefaultMaxResponseSize`, `receiver.ErrResponseTooLarge`, `receiver.ByteSize` (binds
  from `"4MB"`), `Config.HTTP.MaxResponseSize` and a `MaxResponseSize` next to the `Timeout` of
  `MetadataResolver`, `HTTPJWKSetSource`, `StreamClient`, `PollerOptions` and
  `ClientCredentialsOptions`.
- `StreamRegistrar.StopTimeout` (`receiver.DefaultStreamStopTimeout`, 5 seconds): how long `Stop`
  waits for a registration in flight, and no longer than its context allows. It waited without
  limit before.
- `ssftest.TestTransmitter.SetSeveralStreamsAllowed`, as in the Java library.
- The README describes stream management with several instances, and that
  `stream.delete-on-shutdown` is for a single one.
- `receiver.ErrRegistrationSuperseded`: what `StreamRegistrar.Register` returns when a later
  `Start` or `Stop` overtook the registration, or its context ended, so that the stream it
  registered was not published; `errors.Is` tells it from a failure at the transmitter.

### Changed

- The poller checks that a SET of a poll response is listed under its own `jti` (RFC 8936,
  section 2.3: the member name in `sets` is the `jti` of the SET). A SET listed under another
  name is not handled and is reported under that name as `invalid_request`, so that the
  acknowledgement never clears a different SET at the transmitter. The Java library does the
  same now.
- `StreamClient` checks the issuer of every stream configuration the transmitter returns, not
  only of a created one: `Stream`, `Streams`, `UpdateStream` and `ReplaceStream` return an
  `IssuerMismatchError` as `CreateStream` did, as the SETs of a stream with another issuer would
  not verify. `StreamRegistrar` deletes a stream it created with the wrong issuer, also on a
  direct `Register`, and leaves an existing one alone; it fails without retrying either way.
- `Poller.Stop` logs a warning when the polling goroutine is still handling a SET after five
  seconds; it ends once the handlers return.
- The error of a metadata resolution that failed keeps the errors of each location, for
  `errors.Is` and `errors.As`; the message reads `could not resolve SSF transmitter metadata:
  <url>: <error>; ...`.
- Go 1.26 is the minimum. The `conformance` module required it since 0.6.0 while the main module
  said 1.25; the Go 1.25 leg of CI only passed because the toolchain of the conformance module was
  downloaded on the fly, which `actions/setup-go` v6 and later forbid (`GOTOOLCHAIN=local`). Both
  modules and CI now agree on 1.26.
- The README says to decode the configuration strictly (`KnownFields`, `DisallowUnknownFields`,
  `ErrorUnused`): `Config.Validate` cannot see a misspelt key the decoder dropped.

### Fixed

- `receiver.IsLoopback`, which lets a transmitter use `http` without `allow-insecure-http`, took
  every host name that starts with `127.` for a loopback address: `http://127.attacker.example`
  passed as an issuer, an endpoint of the metadata or a poll endpoint of the stream, and the
  receiver's token and the keys it trusts could have gone over plain http to a host resolved by
  DNS. The host is now parsed as an IP address (`net/netip`): `127.0.0.0/8`, `::1` and the
  IPv4-mapped forms of those are loopback, as are `localhost` and the names under it; a name is
  not. The Java and Rust libraries have the same check; .NET and Python parse the address already.
- `Transmitter.Start` added a listener to the stream registrar, to wake the poller after the
  registration, on every call: a receiver stopped and started again, or started again after the
  context of its first start ended, woke the poller once per start and kept a closure per start.
  The listener is added once.
- `StreamRegistrar.Start` and `Poller.Start`, called right after the context of the earlier start
  was cancelled, found the earlier goroutine still on its way out and did nothing; it then
  cleared the state on its way out, and nothing registered or polled any more. Both now start
  the new goroutine when the earlier context is done, whether or not its goroutine ended yet;
  the earlier goroutine leaves the new state alone. `Receiver.Start` after a cancelled context
  therefore restarts the receiver reliably. A registration that a later `Start` or `Stop`
  superseded, or whose context ended, publishes nothing, neither the stream it registered nor
  the failure it ran into, so that it cannot overwrite the stream or the state of the later
  start; the check is made under the lock the lifecycle moves under.
- A stream that a superseded registration created was left behind at the transmitter. With
  `DeleteOnShutdown` it is deleted now; if the registrar was started again meanwhile, it is left
  to the new registration, which adopts it if it finds it and deletes it once it publishes
  another one, and `Stop` deletes what is left. A stream whose deletion is under way is not
  adopted. `Stop` deletes only a stream published since the last `Stop`, not again the one an
  earlier `Stop` deleted, and `Start` waits for a `Stop` under way, its deletes included. As in
  the Java library.
- The conformance tests start again on GitHub's current Ubuntu runners: their MongoDB is 9.0.4 now,
  pinned by digest. MongoDB 8.0 and newer exit at startup on a Linux kernel from 6.19 up to 7.0.13,
  and before 9.0.4 they took Ubuntu's 7.0 kernels for 7.0.0 (SERVER-121912, SERVER-131779), so the
  suite found no database and the nightly run failed since the runner image of 2026-10-18.

## [0.6.0] - 2026-10-15

The first release: the complete port, at feature parity with easyssf 0.6.0 for Java and
passing the four receiver test plans of the OpenID conformance suite.

### Added

- `ssf`: the vocabulary of SSF 1.0 ported from `easyssf-core` of the Java library: `EventToken`,
  `Subject` and `SubjectIdentifier` with the subject builders (`IssSub`, `Email`, `Opaque`,
  `Complex`, ...), `DeliveryMethod`, `StreamConfiguration`, `StreamStatus`,
  `TransmitterMetadata`; `ssf/eventtypes` with the event type URIs and the alias registry.
- `ssf/caep`, `ssf/risc`, `ssf/scim`: the typed events of CAEP 1.0, RISC 1.0 and SCIM Events
  (RFC 9967) with their kinds and operations, the common and event-specific claims
  (`credential_type`, `current_level`, `reason`, `new-value`, `data`, `attributes`, ...) and the
  `scim` subject (`uri`, `id`, `externalId`, resource type).
- `receiver`: `JWTVerifier` on go-jose with the JWK Set cache `HTTPJWKSetSource` and its
  rate-limited refresh, `IssuerRoutingVerifier`, `MetadataResolver` with `URIPolicy` and the two
  well-known locations, `JTIDedupStore` with the lease and claim renewal and
  `InMemoryJTIDedupStore`, `Processor` with critical subject members, claim renewal and panic
  recovery, `PushHandler` as `http.Handler` and by issuer, `Context`, `Handler`, `HandlerFunc`,
  `ForEvent`, `TokenRevocationStore` with `InMemoryTokenRevocationStore`,
  `TokenRevocationHandler` and `RevocationMiddleware`, `Metrics` with `NoopMetrics`.
- `receiver`: stream management (SSF 1.0, section 8.1): `StreamClient` for the configuration,
  status, subject and verification endpoints with a token refresh on 401, `ReceiverStream`,
  `StreamRegistrar` that reuses, updates or creates the stream in the background with retries
  and deletes it on shutdown when asked, `StreamVerification` with `InvalidState`; `StreamError`
  and `IssuerMismatchError`.
- `receiver`: poll delivery (RFC 8936): `Poller` with short and long polling, acknowledgements
  and error reports riding on the next request, `Retry-After` and the rate limit fallback, a
  flush on stop and a wake-up when the stream is registered; `PendingAck`, `PollAckStore` and
  `InMemoryPollAckStore`; `TokenProvider` with `NoToken`, `FixedToken` and
  `ClientCredentialsTokenProvider` (client credentials grant, basic or post authentication, a
  cache with a safety window) and `TokenInvalidator`.
- `receiver`: session termination: `SessionTerminator` over the subject of the event,
  `SessionTerminationHandler`, and `SubjectMatches` / `SubjectMatchesWith` that match the subject
  of an event with the claims of a logged-in user, including `scim` subjects by configurable
  attribute-claim pairs; `WithSessionTerminator` and `easyssf.receiver.session-termination`.
- `receiver`: the typed handlers `CaepHandler`, `RiscHandler` and `ScimHandler` with the
  embeddable `Noop...` implementations, the `Caep`, `Risc` and `Scim` adapters and the
  `Dispatch...Event` functions.
- `receiver`: `Config`, the options of the Spring Boot starter and the .NET port in kebab-case
  with `json`, `yaml` and `mapstructure` tags, `DefaultConfig` and `Validate` reporting every
  failure at once, including `data` and `session-termination`; `Receiver`, which assembles the
  transmitters with their verifier, token provider, stream client, registrar and poller, the
  processor, the push handler and the stores from it, with functional options; `Transmitter`
  with `Start`/`Stop`; `Health` with the status and detail of every transmitter; `Metrics`
  gained `PollCompleted` and `PendingAcksChanged`.
- `receiver/sqlstore`: the three stores on `database/sql` in the tables shared with Java, .NET
  and Rust (`JTIDedupStore`, `TokenRevocationStore`, `PollAckStore`), `Operations` with the
  `SQLite`, `PostgreSQL` and `MySQL` dialects (placeholders rewritten for PostgreSQL), the
  schema check and creation with the upgrades of older releases, `Cleanup`, and `Stores` built
  from `easyssf.receiver.data`; `schema.sql` and `migration/*.sql` are the files of the Java
  library byte for byte.
- `receiver`: `URIPolicy.CheckRedirect`: a redirect of any call to the transmitter is followed
  only within the origin of the request (`SameOrigin`: scheme, host and effective port) and
  only where the policy allows the scheme, whatever the
  `http.Client`'s own `CheckRedirect`; an https endpoint cannot send the receiver and its
  credentials to http or elsewhere. The poll endpoint of a registered stream, `oauth2.token-uri`
  and `poll.endpoint-url` are checked against the policy like the other endpoints.
- `ssf/eventtypes`: `CheckAlias`, the check of `RegisterAlias` without the registration.
  `Config.Validate` uses it and changes nothing any more; `receiver.New` registers the aliases
  once the whole configuration passed.
- `receiver`: `Poller`, `StreamRegistrar` and `Receiver` clear their running state when the
  context of `Start` is cancelled, so that `IsRunning` is accurate and `Start` works again;
  `Stop` still sends the acknowledgements owed and deletes the streams configured for it.
- `receiver`: `Authorizer`, what every call to the transmitter goes through: `BearerToken` over
  a `TokenProvider`, `StaticHeaders`, `EndpointHeaders` by `Endpoint` (`EndpointOf(ctx)`),
  `AuthorizerFunc` and `Authorizers` to chain them; `NewStreamClient` and `NewPoller` take one
  (every `TokenProvider` of the library is one); `MetadataResolver` and `HTTPJWKSetSource`
  accept one too; `easyssf.receiver.headers` sends fixed headers with every call.
- `receiver`: `RetryOptions` and `easyssf.receiver.http.retry`: management, metadata and JWK
  Set calls that fail with a connection error or 408, 429, 500, 502, 503 or 504 are tried
  again with exponential backoff, honouring `Retry-After`; two retries by default.
- `ssf`: `NewSET`, a builder for the claims of a SET (`JTI`, `IssuedAt`, `Audience`, `Subject`,
  `Txn`, `Event` resolving aliases, `Claim`), `NewJTI`; `ssf/signing` with `Signer` over RSA,
  ECDSA and Ed25519 keys, `Sign` (typ `secevent+jwt`), `SignTyped`, `PublicJWK` and `JWKSet`;
  `caep.NewPayload` for the common claims of a CAEP event; `TestTransmitter.Signer`.
- `ssftest`: `TestTransmitter` with the signing key, the JWK Set, the metadata at both
  locations, the token endpoint, the stream management, status, subject and verification
  endpoints and the poll endpoint with long polling, `QueueSet`, `AcknowledgedSets`,
  `ReportedErrors`, `Streams`, `ExpireAccessTokens`, `SetAvailable`, `ClientFor` for several
  transmitters, `Eventually` and `During`.
- `examples/resource-server`, `examples/oidc-client` and `examples/scim-provisioning`: the ports
  of the Spring Boot examples, and `examples/keycloak`, the Docker Compose setup with the
  `ssf-demo` realm of the Java repository.
- `conformance`, a module of its own: the OpenID conformance suite started with testcontainers-go
  (`Suite`, `APIClient`), the receiver under test that plays the scenarios (`Run`, `Runner`,
  `Handler`, `cmd/cts`), the plans with the expected outcome of every module (`RunPlan`), the
  suite configurations, TLS material and `run-plan.sh` of the Java harness, and the nightly
  `Conformance` workflow.
- golangci-lint with `.golangci.yml` and govulncheck, run by `make lint` and CI; CI tests on
  the minimum Go of `go.mod` and the latest stable release.
- Tests ported from the Java and Rust suites: the verifier, the dedup store, the processor, the
  push handler, stream management and verification, the poller and its rate limiting, the
  transmitters, the configured receiver, session termination and the subject matcher, the typed
  handlers, the stores on SQLite (PostgreSQL and MySQL with `EASYSSF_DATABASE_TESTS=true`) and
  two receiver instances on one database.

[Unreleased]: https://github.com/easyssf/easyssf-go/compare/v0.8.0...HEAD
[0.8.0]: https://github.com/easyssf/easyssf-go/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/easyssf/easyssf-go/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/easyssf/easyssf-go/releases/tag/v0.6.0
