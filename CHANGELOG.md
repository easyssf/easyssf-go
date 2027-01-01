# Changelog

All notable changes to this project will be documented in this file. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the version follows the Java library.

## [Unreleased]

A release that follows easyssf 0.10.0 for Java in what it changed for receivers; the transmitter
the Java library gained is not here yet. The stores on MySQL and MariaDB compare identifiers
exactly from now on, **which needs a migration of existing tables**, and the schema of the
stores has versions. What a receiver asks of a stream is a type of its own, events have a common
type and builders, an event type is mapped to what it does, a receiver can say how old a SET
may be and what else it demands of one, and a client assertion can name its certificate, for
Microsoft Entra ID. SETs with text that is not Unicode,
with U+0000 in their `jti` or with an event without a type are rejected, and a poller reports
the SETs whose `jti` no store keeps instead of fetching them for good.

### Security

- **MySQL and MariaDB can treat distinct event IDs as duplicates.** Their default collations
  match `order-A` and `order-a`, so the receiver acknowledged the second SET without running its
  handlers, and a revocation could apply to another session. The stores of `receiver/sqlstore`
  now check how identifiers are compared and that Unicode is kept when the tables are prepared
  (`RequireExactIdentifiers`), on any database, and refuse a table that takes two for one with
  the statements that change it (`*IdentifierError`). The stores are now tested on MariaDB as
  well.
- URLs that the other side provides are no longer named in messages and logs. A transmitter may
  put a token into the URL of its poll endpoint, and that URL was written to the log and to
  whatever shows `Poller.LastPollError`, the health of an application for instance.
  - The messages about a failed poll, a failed stream management request, a response that is too
    large, a redirect that is not followed, an endpoint that is refused and the JWK Set say what
    failed and not where: "Poll request failed with status 503". The line about the stream that
    is used has no delivery endpoint.
  - A URL from the configuration of the application, the issuer, the metadata locations derived
    from it and the token endpoint, is still named, without query, fragment and user information
    (`ssf.URLForMessage`, `ssf.TextForMessage`).
  - What somebody else says is not quoted. The error of an `http.Client`, which quotes the URL
    of the request, of a parser, a store, a handler or a token provider of the application is
    named by its type where a message is logged or kept, `Poller.LastPollError` and
    `StreamRegistrar.LastError` included (`ssf.ReasonOf`); the error is still the cause, for
    `errors.Is` and `errors.As`. An error of easyssf says what its message says, which is why
    `PollError`, `StreamError` and `TransmitterUnavailableError` no longer end with the text of
    their cause but with its type, when the library made them. One that an application makes,
    with `receiver.Unavailable` in a `TokenProvider` of its own for instance, has the words of
    the application and is named by its type as well. An `http.RoundTripper` that has something
    to say returns an `*ssf.HTTPError`, whose message is shown.
  - Of an error response of the transmitter the error code is taken if it is one of RFC 8935,
    RFC 6749 or RFC 6750, or one of the transmitter of easyssf (`ssf.KnownErrorCode`), and not
    the description; the issuer a transmitter returns for a stream, or names in its metadata,
    is not quoted either (`IssuerMismatchError.Stream` has it).
  - The issuer of a transmitter, its endpoints and the push endpoint of a stream are refused
    with user information (`https://user:password@host/`): `URIPolicy.CheckIssuer` and
    `CheckEndpoint`, `easyssf.receiver.push.delivery-endpoint-url`,
    `ssf.ParseStreamDelivery`, and `StreamRequestBuilder.Delivery` for a delivery made with
    `ssf.NewStreamDelivery`. `ssf.PushDelivery`, `ssf.PushRequest` and
    `StreamDelivery.WithEndpointURL` return no error and leave such an endpoint out.
    `ssf.StreamRequestFrom` reads one as not named, as what a peer sent is read leniently. An
    issuer names a transmitter, a push is authorized with the `authorization_header` of the
    stream and a poll with an access token: nothing of SSF needs a password in a URL, and RFC
    9110, section 4.2.4 deprecates it.
  - A transmitter does the same: what it keeps with an entry of the outbox for a push that
    failed is the type of the error and, of a push a receiver refused, the error code if it is
    one that is known, not the description (`PushResult.Description` of `HTTPSETPusher` is
    empty). What a `SecretStore`, an `OutboxDeliveryHandler` or a `PushAuthorizer` returns is
    named by its type; the JWK Set URL of an authorization server is not named, nor the issuer
    its metadata claims; an issuer of the transmitter or of an authorization server, a URL of
    an authorization server and a push endpoint with user information are refused. Why a key
    is no JWK is said without the words of the parser for a text that is no JSON, and without
    the values of the private members otherwise.
- `StreamConfiguration.Satisfies` compares the `authorization_header` of a push delivery in
  constant time, as the push endpoint does with the header of a request. The receiver asks it
  whether the stream a transmitter returned is the one it wants, with the header it expects.
  Found in the JavaScript port.

### Breaking changes

- `TransmitterHealth.JWKSURI` (`jwksUri`) is gone: the JWK Set location is a URL of the
  transmitter, which the health does not name. `ssf.URLErrorForMessage`, `ssf.WithoutSecretsOf`
  and `ssf.WithoutURLSecrets` never were in a release.
- Where an application lists event types, the event types a stream asks for
  (`ssf.NewStreamRequestBuilder`, `easyssf.receiver.stream.events-requested`) or a transmitter
  supports, a name that is no event type is refused: not an absolute URI, no alias and not the
  name of an event family. It was passed on as it is, so a misspelled alias was requested of
  the transmitter as an event type that is no URI. `eventtypes.ResolveAll` returns an error
  that names it, which `Config.Validate` reports; an alias is found in any case, and
  `Config.Validate` knows the aliases of `easyssf.receiver.event-aliases` there before they
  are registered, and refuses a name that an alias of the configuration and a registered one
  which differ in their case only resolve to two event types: the stream request left it out.
  `eventtypes.IsAmbiguousName` tells such a name from one that is not known, and `ResolveAll`
  says which of the two it is. `ssf.PushRequest`
  and `ssf.PollRequest`, which return no error, leave such a name out. What a transmitter sends
  is not read that way. For the same reason an alias is registered for an absolute URI only
  (`eventtypes.RegisterAlias`, `easyssf.event-aliases`): a text with a colon that is no URI was
  taken, and the alias then stood for it in such a list.
- **Existing MySQL and MariaDB installations** need a migration that rebuilds the tables of the
  receiver, so that identifiers are compared exactly. With `data.initialize-schema: always`
  `Stores.PrepareTables` applies it on startup, as migration 2 of the schema, which takes as long
  as the tables are large and fails on rows that are the same once compared exactly. Otherwise,
  and to choose the moment, run `schema-mysql.sql` or `schema-mariadb.sql` of `receiver/sqlstore`
  (`sqlstore.MySQLSchemaSQL`, `MariaDBSchemaSQL`) with your table prefix before startup; the
  error of a refused table names the statements. For a manual installation run the same script
  after `schema.sql`.
- **The schema of the database stores has versions.** Where the receiver may change the tables
  (`initialize-schema` `embedded` on SQLite, or `always`) `Stores.PrepareTables` creates a table
  `EASYSSF_SCHEMA_VERSION` (with your table prefix), creates all three tables of the stores, also
  the one of a store the application does not use, and applies numbered migrations:
  `V1__baseline.sql` is the schema of 0.9.0 and `V2__exact_identifiers` the change above. Tables
  of an earlier release are brought to the baseline first. With `never` nothing changes, unless
  the version table says the tables are behind: then `PrepareTables` fails. An installation with
  its own migration tool runs the numbered scripts from `V2` on; `V1` creates what it has. The
  table and the scripts are the ones of the Java library.
- **Revocations from 0.9.0 and earlier** may no longer match if the issuer or the id is longer
  than 255 UTF-16 code units or holds U+0000: such text is kept as its SHA-256 now, see Fixed.
  Reapply affected revocations before accepting traffic.
- In `receiver/sqlstore`: `Migrations` and `Migration`, the scripts as files, are
  `MigrationScripts` and `MigrationScript`, and `Migrations(prefix, product)` returns the
  numbered migrations. `PrepareTable` of the package and of the stores fails on a table that
  compares identifiers inexactly. `DialectFor("mariadb")` returns the new `MariaDB` dialect.
  `Operations` must not be copied. `MaxDescriptionLength` counts UTF-16 code units, as the Java
  library does, where it counted characters.
- **What a receiver asks of a stream is a type of its own, `ssf.StreamRequest`.** Until now
  `ssf.StreamConfiguration` was both the request of a receiver and the answer of a transmitter.
  For code that manages streams itself, a receiver built from a `Config` is not affected:
  - `StreamClient.CreateStream` and `ReplaceStream` take a `*ssf.StreamRequest`, as does
    `NewStreamRegistrarForManagedStream`: `ssf.PushRequest(...)` and `ssf.PollRequest(...)` in
    place of `ssf.PushStream(...)` and `ssf.PollStream(...)`, with the same arguments. The
    registrar panics on a request without a delivery, by which it finds the stream.
  - `StreamClient.UpdateStream` takes a `*ssf.StreamRequest` as well:
    `ssf.NewStreamRequestBuilder().Description("...").MustBuild()` in place of
    `ssf.Claims{"description": "..."}`.
  - A member a transmitter defines for itself, which went into the claims of a
    `StreamConfiguration` until now, is said with `StreamRequestBuilder.Property(name, value)` or
    `request.WithProperty(name, value)`, and an option of the delivery with
    `StreamDelivery.WithProperty(name, value)`. They are sent as they are with a create, an
    update and a replace. `StreamConfiguration.Satisfies` compares them, so the registrar updates
    a stream whose transmitter has another value, or returns none, for one that is asked for.

  Go has no overloads to keep the signatures of 0.9.0 next to the new ones, as the Java library
  does for a release. `ssf.PushStream` and `ssf.PollStream` still build a `StreamConfiguration`;
  they are deprecated and go in a release after this one, as does `ssf.SpecVersion1_0` in favour
  of `ssf.Version1_0`.
- A user event (`CaepCredentialChange` by default) that names a session ends that session by
  itself, and then the sessions of the user if it names one: a `SessionTerminator` is called
  twice for such an event, where it was called once, with the subject without its session. Until
  now the session stayed open where the event named no user, or where the receiver did not find
  the user in it.
- `caep.Payload` is `caep.Builder`, and its `InitiatingEntity` takes an `ssf.InitiatingEntity`: a
  string literal compiles as before, a string variable needs a conversion.
- The SETs of a poll response are processed in the order of the response, where they were
  processed in the order of their `jti`.

### Added

- **Receiver registrations**: what a transmitter knows of one of its receivers apart from its
  streams, `SsfReceiverRegistration` of the Java library. A `ReceiverRegistration` says which
  event types and delivery methods a receiver may have of what the transmitter has, the
  audience of its SETs, the most it may do (`Access`), where the transmitter may push for it
  (`PushEndpointPatterns`), an interval between verification requests and an inactivity
  timeout of its own, the status its new stream has (`DefaultStreamStatus`), whether that
  stream is verified, and whether a verification event goes to its stream whatever the status
  (`VerificationRegardlessOfStatus`; SSF 1.0, section 8.1.4 against 8.1.2). They are kept in a
  `ReceiverRegistrationStore`, given to `Options.ReceiverRegistrations`: in memory, or in the
  table `EASYSSF_RECEIVER` with `sqlstore.ReceiverRegistrationStore` (`Stores.Receivers`), as
  the JSON the Java library writes. An `AccessTokenAuthenticator` with `Registrations` gives a
  receiver the less of what its token and its registration allow, finds it by the client of a
  token, and with `ConfiguredClientsOnly` lets only registered clients do anything.
  `Transmitter.ReceiverRegistration` reads the one of a receiver. A receiver that is not
  registered gets what every receiver gets, as before.
- `transmitter.OutboxHealth` (`Transmitter.Health()`) tells whether the outbox of a transmitter
  can be reached, for the health check of an application, and keeps its answer for ten seconds;
  `SsfOutboxHealth` of the Java library. `Options.Polls` puts a `PollResponder` of the
  application behind the poll endpoint, in place of the `PollService` or in front of it
  (`SsfPollService`), and `Options.NewID` and `Options.NewTransactionID` make the `jti` of a
  SET and the `txn` of an event as the application says (`SsfSetFactory`).
- **Tracing a transmitter**: `Options.Observations` lets a tracer follow an event from its
  publication over the SETs that are queued for it to their pushes (`Publish`, `Queued`,
  `Push`, `Send`); `SsfTransmitterObservations` of the Java library, without an implementation
  for a tracing library. What links a push to its publication is kept with the SET in the
  outbox, in the `trace` member of its metadata as the Java library writes it. The pushes to a
  receiver carry the trace context where its registration says so
  (`ReceiverRegistration.TracePropagation`, `receivers.<name>.trace-propagation`), and nowhere
  else.
- **How a push is authorized**: `HTTPSETPusher.Authorizer` is a `PushAuthorizer`, which is
  handed the whole exchange of a push, the request without authorization, a `PushContext` with
  the stream and the registration of its receiver, and the client, and returns the answer the
  push is judged by: for an access token of the transmitter's own, a proof with a nonce, or a
  client certificate per receiver. `HeaderPushAuthorizer` is the default. It replaces
  `HTTPSETPusher.Authorize`, which could set headers only. `SsfPushAuthorizer` of the Java
  library.
- A SET is no longer given up when the registration of its receiver cannot be read right before
  its push, as the store is away for a moment: the push is tried again.
  `OutboxSETDeliveryOptions.PushEndpointRefusal` and `PushDeliveryHandler.PushEndpointRefusal`
  return an error for that next to the refusal.
- **Who operates a transmitter**: `Options.Authorizer` is asked before the operations of
  whoever operates a transmitter, the methods of `StreamService` that name no receiver and
  `OutboxAdministration`, with the `Operation` (`stream:read`, `stream:status`,
  `stream:delete`, `stream:verify`, `stream:expire`, `outbox:read`, `outbox:retry`,
  `outbox:delete`) and an `OperationContext` with the issuer and, where there is one, the
  receiver and the stream. A caller it refuses (`*AccessDeniedError`) gets nothing done and
  nothing returned; `AsSystem(ctx)` is for what the application does itself. Everything is
  allowed without one, as before. `SsfTransmitterAuthorizer` of the Java library.
- **How a receiver knows a subject**: `Options.SubjectMapper` gives every receiver the subject
  of a SET as it knows it (`ToReceiver`), pairwise identifiers for instance, and takes a
  subject a receiver adds or removes back to the one the application publishes
  (`SubjectFromReceiverMapper.FromReceiver`); `Options.EventMapper` says what the payload of an
  event is for a receiver, with `MappingContext.ToReceiver` for a subject inside it; and
  `Options.SubjectMatcher` names the subjects that stand for the subject of an event, with
  `URIOriginMatcher` (`easyssf.transmitter.match-subjects-by-origin`) and `AnySubjectMatcher`.
  A receiver a mapper returns nothing for gets no SET. `SsfSubjectMapper`, `SsfEventMapper`
  and `SsfSubjectMatcher` of the Java library.
- `transmitter/sqlstore`: schema version 3 of the transmitter, `V3__outbox_settled_index`, an
  index on `(KIND, STATUS, SETTLED_AT)` of the outbox for the entries a drainer removes with
  every tick once they were settled long enough ago; without it a database read every
  delivered entry of the kind to find them. `Migrate` applies it. The statement for the
  streams another node delivers to says that it means the entries that wait, so that it does
  not look at the delivered ones either. As in `easyssf-transmitter-jdbc`.
- `transmitter/sqlstore`: schema version 4 of the transmitter, `V4__outbox_issuer_index`, an
  index on `(KIND, ISSUER_KEY, STATUS, NEXT_ATTEMPT_AT)` of the outbox. A transmitter among
  several in one database, one per tenant for instance, counts and claims the entries of its
  own issuer, and no index had the issuer, so every entry of the kind was read for it. `Migrate`
  applies it. As in `easyssf-transmitter-jdbc`.
- **A page of another origin may read the metadata and the JWK Set** of a transmitter (CORS):
  they are public documents, answered with `Access-Control-Allow-Origin: *`, and a preflight
  request for them is answered, so that a client in a browser can find a transmitter and verify
  a SET. OpenID Connect Discovery recommends that, and so does the draft of SSF 1.1 (section
  7.2). `Endpoints.CORSDisabled` and `easyssf.transmitter.endpoints.cors.enabled: false` turn it
  off, and `Endpoints.PermitsCrossOrigin` tells whatever answers preflight requests itself.
  Stream management and poll delivery need a token and never permit a request of another
  origin.
- `NewKeySignerFromJWK` and `NewKeySignerFromJWKSet` refuse to sign with a key that says it is
  for something else: one whose `use` is not `sig` (RFC 7517, section 4.2), and one whose
  `key_ops` do not have `sign` (section 4.3). The first private key of a JWK Set is the one
  that signs, and is refused and not passed over. A key that says what it is for is published
  with the `key_ops` of its public part: one that signs as one that verifies, as a receiver
  that goes by them, Web Crypto for instance, does not verify with a key that says `sign`, and
  one none of whose operations are left, a key to derive keys with, with an empty list, as a
  key without `key_ops` is one for anything. Until now a published key had no `key_ops` at
  all.
- `transmitter.DefaultOutboxBackoff` has nine attempts where it had eight: one more than it
  has delays, so that the last delay, a day, is waited as well before a SET is given up.
- A push endpoint whose path ends with a dot segment (`/ssf/.`) or has a backslash that is
  percent-encoded (`%5c`) fits no pattern of `ReceiverRegistration.PushEndpointPatterns` or
  `Settings.InsecurePushEndpointPatterns`: a server may read it as another place than it
  looks like. A pattern with such a path is refused where it is configured, as it was accepted
  and then fitted nothing, and so is one with a query before its `*`
  (`https://receiver.example/push?tenant=*`): a pattern that ends with `*` is compared with the
  path of an endpoint, which has no query. A pattern that ends with a dot before its star still
  stands for names such as `.well-known`.
- `ssf.ParseStreamDelivery` asks for the `endpoint_url` of a push delivery also where the
  method has the name the drafts had for it.
- **Receivers of the drafts before SSF 1.0**: a transmitter with `ssf.ProfileSSECAEP` in
  `Settings.Profiles` (`easyssf.transmitter.profiles: ssf-1-0, sse-caep`) speaks the profile of
  the drafts as well, for the receivers that are registered with it
  (`ReceiverRegistration.Profile`, `receivers.<name>.profile: sse-caep`). It publishes the
  metadata of the drafts at `/.well-known/sse-configuration` (`Transmitter.SSEMetadata`,
  `SSEWellKnownPath`), lets such a receiver name its delivery method as the drafts did, and
  makes its SETs in their shape: no `sub_id` and no `txn`, the subject in the event. A receiver
  of SSF 1.0 notices nothing of it, and `ValidateReceivers` refuses a receiver of a profile the
  transmitter does not speak. `SsfProfile.SSE_CAEP` of the Java transmitter.
- **Metrics of a transmitter**: `transmitter.Metrics`, given with `Options.Metrics`, is told
  of every SET that is queued and of every stream that gets none, with the reason
  (`SuppressReason`), of every push with its outcome and duration (`PushMetric`), of the SETs
  that are given up, of polls with what they fetch and settle, and of verifications that are
  queued or refused; `SsfTransmitterMetrics` of the Java library. `NoopMetrics` is the default
  and what an implementation embeds. There is no implementation for a metrics library here, as
  for the receiver.
- `transmitter-examples/`: the ports of the Spring Boot examples of the transmitter that Go has
  a counterpart for. `example-transmitter` is a transmitter of a configuration with its streams
  and its outbox in a SQLite file, `example-multi-tenant-transmitter` has a transmitter for each
  tenant, added and removed while it runs, and `example-relay` is a receiver and a transmitter
  in one, which passes on what it hears under the idempotency key of the SET it received.
  `example-wise-transmitter` is a trust domain authority that publishes the events of the
  OpenID WISE profile, a draft easyssf has no constants for: it names the family and the 26
  event types of the draft in its configuration and builds the events member by member, with
  a workload or a trust domain as the `uri` subject and one `txn` for the events of one
  occurrence.
- **A transmitter from a configuration**: `transmitter.Config` has the keys of the Spring Boot
  starter of the Java library under `easyssf.transmitter`: the settings of the transmitter, its
  `receivers`, `signing`, `oauth2`, `outbox` and `endpoints`. `DefaultConfig`
  has the defaults to bind over, `Config.Validate` reports every failure at once with its key
  as a `*transmitter.ConfigError`, and `NewFromConfig` puts together the transmitter, its
  receivers, what authenticates them and the endpoints (`Configured`), with what a
  configuration cannot name in `ConfigOptions`. `NewKeySignerFromJWK` and
  `NewKeySignerFromJWKSet` sign with a key as a file holds it. Not bound, as Go has nothing
  for them: `authorization-server.*`, `jdbc.*`,
  `metrics.*`, `observations.*`, `administration.*` and the client registrations of Spring
  Security; an introspection names its `client-authentication-method` itself.
- `ssf.Duration` and `ssf.ByteSize` are what the configurations of a receiver and of a
  transmitter bind durations and sizes with; `receiver.Duration` and `receiver.ByteSize` are
  the same types under the names they had.
- **The receivers of a configuration**: `ReceiverSettings` is a receiver as a configuration
  names it, what is registered of it and how it is known: by a fixed access token, as a client
  of the authorization server the application is, or as a client of another authorization
  server (`AuthorizationServer`, with `JWKSetURI` or `Introspection`); `SsfReceiverSettings`
  and `SsfOAuth2Receivers` of the Java library. `RegisterReceivers` registers them
  (`ValidateReceivers` only checks them), `FixedTokenAuthenticators` knows the ones with a
  token, and `OAuth2ReceiverAuthenticators` puts together what knows the clients of other
  authorization servers, one authenticator for the JWTs that are verified here and one for
  the authorization server that is asked. What a configuration may not say is refused when
  they are put together and not with the first token, with a `*ReceiverSettingsError` that
  names the receiver and the `ReceiverSetting`.
- **OAuth 2.0 access tokens for the receivers of a transmitter**, the `auth.oauth2` package of
  the Java library in package `transmitter`. `AccessTokenAuthenticator` is a
  `ReceiverAuthenticator` for receivers that are clients of an authorization server: access
  follows from the scopes (`ssf.manage`, `ssf.read`), the token has to be for the transmitter
  (`aud`), and by default it has to be one the client got for itself. `NewIssuerAuthenticator`
  knows receivers by tokens that are JWTs (RFC 9068), verified by an `AccessTokenVerifier` per
  issuer; `JWTAccessTokenVerifier` is the one of the library, with the keys at a JWK Set URI or
  where the metadata of the issuer says (`AuthorizationServerJWKSetURI`: OpenID Connect
  Discovery and RFC 8414). `NewIntrospectionAuthenticator` asks the authorization server
  about every token (RFC 7662) through a `TokenIntrospector`; `HTTPTokenIntrospector`
  authenticates with `client_secret_basic`, `client_secret_post` or `client_secret_jwt`, and
  answers are kept for `OAuth2Settings.IntrospectionCacheDuration`. A token that is bound to
  its holder is accepted from that holder only: to a client certificate (RFC 8705) with that
  certificate, to a key (DPoP, RFC 9449) with a proof that `JWTDPoPProofVerifier` verifies and
  a `DPoPProofStore` remembers, in memory by default. A token bound in another way is refused:
  by another confirmation method of RFC 7800 (`jwk`, `jwe`, `kid`, `jku`, `osc`), or by none of
  the two; a member of `cnf` that is no confirmation method is left aside, as Keycloak names
  what the thumbprint is for next to it (`"kc-jkt-type": "DPoP"`). `OAuth2Settings` has what holds for all
  of them; authorization servers are called with TLS, on a loopback address, or where
  `InsecureURLPatterns` allows it for development. Where the Java library has an abstract
  class with two subclasses, there is one authenticator over an `AccessTokenSource`
  (`IssuerTokens`, `IntrospectedTokens`). `SsfOAuth2Receivers`, which makes the authenticators
  from the receivers of a configuration, is not ported yet.

- The `conformance` module has the transmitter plans of the OpenID conformance suite next to the
  receiver plans: `TransmitterUnderTest`, package `transmitter` with what the suite needs
  (a state without streams for every module, pushes that trust the certificate of the suite,
  and the CAEP events the suite waits for, published when a verification is requested),
  `RunTransmitterPlan` and four plan tests, `openid-ssf-transmitter-test-plan` and
  `openid-ssf-transmitter-caep-test-plan`, each polled and pushed. The nightly workflow runs
  them.

- `transmitter/sqlstore` has the stores of a transmitter for a database, in the tables of
  `easyssf-transmitter-jdbc` of the Java library, on SQLite, PostgreSQL, MySQL and MariaDB:
  `StreamStore`, `StreamSubjectStore`, `OutboxStore` and `Lock`, or all four with `NewStores`,
  whose `Options` puts them into the options of a transmitter. With them several instances are
  one transmitter, and streams and the SETs that wait outlive each of them. The schema has
  versions: `Prepare` creates the tables and applies the numbered migrations (`Migrate`), or
  requires them to be there and at the schema of the release (`MissingTables`, `Mismatch`);
  the versions are kept in `EASYSSF_SCHEMA_VERSION` under the component of the transmitter,
  next to those of a receiver. `schema.sql` and `migration/*.sql` are the files of the Java
  library byte for byte, without its variants for Oracle Database and SQL Server. Rows are
  found by the SHA-256 keys the Java library makes, the one of a subject included
  (`SubjectKey`), so that applications of both can share the tables. An event is published in
  a transaction of the application with the context of `sqlstore.InTransaction(ctx, tx)`:
  every statement of the stores runs in that transaction then (`sqlcore.InTransaction`), so
  that a pool of one connection is enough, the entry of the outbox is there if and only if the
  transaction is committed, and nothing is pushed before. The function that comes with the
  context is called after the commit: the SET is pushed, and its stream is looked at once
  more, as a stream that was enabled in between did not see a SET that is held for it
  (`transmitter.InTransaction`, and `transmitter.AfterCommit` for a `SETDelivery` of an
  application). An `OutboxStore` over an `*sql.Tx` queues and claims nothing, and neither does
  a drainer that is run with the context of a transaction, so nothing is pushed that may be
  rolled back.

- **A minimal transmitter, a first cut**: package `transmitter`, a port of the core of
  `easyssf-transmitter` of the Java library. `transmitter.New(settings, signer, options)` is
  one issuer: it publishes its metadata and JWK Set, lets receivers manage their stream (SSF
  1.0, section 8.1: create, read, update, replace, delete, status, subjects, verification),
  and `Publish` gets an event to every stream it is for as a signed SET, pushed (RFC 8935) or
  polled (RFC 8936) through an outbox with retries, a backoff, `Retry-After` and dead letters.
  `Endpoints` is the `http.Handler` for all of it, with a `ReceiverAuthenticator` that says who
  is calling and with what access (`READ`, `MANAGE`); `Transmitters` holds one transmitter per
  tenant over shared stores. Events are published once under an idempotency key
  (`PublishWith`), a paused stream keeps its events and a disabled one drops them, a stream
  whose receiver went quiet expires (`Settings.InactivityTimeout`), and a receiver may have a
  pushed and a polled stream (`Settings.StreamPerDeliveryMethod`). The endpoints to add and to
  remove a subject are `/subjects/add` and `/subjects/remove`, without the colon the examples
  of the specification have, which some clients and proxies send percent-encoded; with
  `Settings.SubjectManagementEnabled = false` a transmitter does without them: its metadata
  names neither and they answer 404, whatever is sent. `Options.VerificationListener` is told of a verification a
  receiver asked for. Everything is kept in memory
  unless the options name other stores: `StreamStore`, `StreamSubjectStore`, `OutboxStore`,
  `SecretStore` and `Lock` are the interfaces of the Java library. The API may still change.

- `sqlstore.Migrator` applies numbered schema migrations and notes them in a version table, by
  component (`receiver`, `transmitter`, `common`): each once, in order, with one of several
  nodes that start together doing the work. `sqlstore.Migrate(ctx, ops, prefix)` applies the
  ones of the receiver, `Mismatch` says whether the tables are behind, `Migrations` lists them.
  `MigrationsFromScripts`, `ScriptVariant` and `PrefixStatement` read such migrations from
  scripts named as Flyway names them (`V2__what_it_does.sql`, `V2__what_it_does.mysql.sql` for
  one database), and `sqlstore.Key` makes the key of a row as a SHA-256 in hex, the same as
  `SsfJdbcKeys` of the Java library.
- `sqlstore.ComparesIdentifiersExactly`, `RequireExactIdentifiers` and
  `ExactIdentifierStatements`, the `MariaDB` dialect, and `Operations.DatabaseProductName`,
  which asks the server: go-sql-driver/mysql connects to both, and MariaDB does not know the
  collation of MySQL.
- `sqlstore.StoreStatements` has a field for every SQL statement of the stores, 17 of them, with
  the statement the stores ran as its default; `NewStoresWithStatements` and the
  `New...StoreWithStatements` constructors take it, for an installation that needs one changed.
- `ssf.StreamRequest`, `ssf.StreamDelivery` and `ssf.NewStreamConfigurationBuilder`, for both
  sides of the stream management API (SSF 1.0, section 8.1.1): a receiver builds a request, a
  transmitter reads one strictly with `ssf.ParseStreamRequest`, whose `*StreamRequestError`
  names the member it refuses, and completes it to a configuration with the builder.
  `StreamConfiguration` gained `Delivery`, `Request`, `MinVerificationInterval`,
  `InactivityTimeout` and `Satisfies`. The `Authorization` header of a push delivery is left out
  of `String()`.
- `ssf.Event` is what the events of all families have in common, type and payload, with
  `ssf.EventAlias` and `ssf.InitiatorOf`. `caep.Event`, `risc.Event` and `scim.Event` implement
  it, and there are two new ones: `ssf.StreamEvent` for the verification and the stream updated
  event, and `ssf.GenericEvent` for event types easyssf has no model of. `Initiator()` gives the
  `initiating_entity` of an event as `ssf.InitiatingEntity`.
- `Context.Events()` gives the events of a SET as the types of their families, and
  `receiver.EventsOf[*caep.Event](event)` those of one; `receiver.ForEvents(func(ctx, event
  *caep.Event, set *receiver.Context) error)` makes a handler that is called for each event of a
  type. A handler for a type the receiver makes no events of, a type of the application that
  implements `ssf.Event` for instance, would never be called: `receiver.New` refuses a receiver
  with one, and `receiver.CheckHandler` tells for a handler that is given to a `Processor`.
- **Builders for events**, for code that publishes them: `caep.NewEvent(eventType)`,
  `risc.NewEvent(eventType)` and `scim.NewEvent(eventType, subject)` have a method for each
  claim the event reads and `Claim(name, value)` for any other. `Event()` refuses an event type
  of another family, where `Of` answers nil. `ssf.NewSET(...).AddEvent(event)` takes what they
  build, and `ssf.ToEventTimestamp` writes an `event_timestamp`.
- `easyssf.receiver.event-actions` maps an event type to what the receiver does on it: the name
  of an action of the application, an `EventAction` given with `WithEventAction`, or `log` or
  `ignore`, and for the local sessions `terminate-session`, `logout-user` or
  `require-authentication`. The key is at the top level of the configuration and not under
  `session-termination`, as in the Java starter: an action is not about sessions, and a
  receiver of events about workloads or devices has none, and `log` and `ignore` work in every
  receiver. The actions on
  sessions and their two defaults need session termination to be on; an action for
  sessions is not applied where there are none, which a warning says when the receiver starts,
  unless the entry is one of the two defaults. Other handlers see the event whatever it is
  mapped to. `require-authentication`
  takes the login out of a session and keeps the session, with a `SessionTerminator` that is an
  `AuthenticationRequirer`; one that is not ends the session. It replaces the two lists
  `session-event-types` and `user-event-types` of `session-termination`, which are deprecated,
  still work and are removed in 0.11.0: a list that is set replaces the events mapped to its
  action. An event type of
  `session-event-types` that logs the user out, by `user-event-types` or by its default, keeps
  doing that; `event-actions` is what makes it end one session. An event type mapped to an
  action nobody has fails `receiver.New`. In code: `NewSessionTerminationHandlerWith` and
  `SessionTerminationOptions`, with the event types that ask for a new login and those that are
  only logged, `EventActionHandler` and `EventActionFunc`.
- `receiver.SETPolicy` is what a receiver demands of a SET beyond what makes it a valid SET of
  its transmitter, by event type, event family or transmitter: `VerifierOptions.Policies` are
  asked about every SET a `JWTVerifier` has verified, and a SET one of them refuses, with
  `Rejected` and one of the error codes of RFC 8935, section 2.4, is answered like one that is
  not valid. `ErrorCode` has `AccessDenied` and `AuthenticationFailed` for that as well.
  `SETMaxAgePolicy` is the one for the age of a SET (`iat`): for all events, by family, by what
  the URIs of the event types of an application start with, and by event type, built with
  `NewSETMaxAgePolicyBuilder`, whose `MaxAgeOf(name, maxAge)` reads the names a configuration
  has for them. In the configuration: `easyssf.receiver.set-validation.max-age` and
  `set-validation.event-max-age.<event, family or namespace>`, per transmitter; a name that is
  none of these fails the validation, so that a limit is never one for nothing; what URIs start
  with begins with a scheme, so `foo/` is refused as well, also by `NamespaceMaxAge`. `receiver.New`
  gives the age limits of the configuration and the policies of `WithSETPolicy` to the verifier
  each transmitter has in the end, also one a customizer puts in: a `JWTVerifier` gets them in
  its options, any other verifier around it (`ApplySETPolicies`). Nothing is refused by default:
  RFC 8417 does not limit the age of a SET, and a transmitter delivers one again with the `iat`
  it had. Where the Java verifier is given a policy it lacks and two age limits are compared for
  that, the Go one is given the policies once, after the customizers.
- **Families of event types can be registered.** `eventtypes.Family` names the event types of
  a specification, or of an application, by what their URIs begin with: `SSF`, `CAEP`, `RISC`
  and `SCIM` are its constants, and `eventtypes.RegisterFamily(name, namespace)` adds one,
  which is then found like the others (`FamilyOf`, `FamilyNamed`, `Families()`) and named where
  a configuration names a family (`set-validation.event-max-age.<name>`). That is how the event
  types of a profile that is still a draft are named together, the Workload Identity Shared
  Events profile (OpenID WISE) for instance, whose namespace may still change and which
  easyssf therefore has no constant for: `eventtypes.RegisterFamily("wise",
  "https://schemas.openid.net/secevent/wise/event-type/")`, with `eventtypes.RegisterAlias` for
  the event types an application uses. A name or a namespace that another family has is
  refused, and a name is a family or an alias of an event type and never both, whatever its
  case: a family called `caepsessionrevoked` would otherwise take the age limit of
  `CaepSessionRevoked`. An event type is of the family with the longest namespace it is in.
  `CheckFamily` is the check without the registration, `Family.IsBuiltIn` tells a constant from
  a registered family, and `FamilyNames` are the names for a message.
  A family names its event types with `Family.RegisterEventTypes("workload-disabled", ...)`,
  each by what follows the namespace in its URI. Each gets the alias the event types of the
  specifications have, the name of the family and its own in Pascal case
  (`WiseWorkloadDisabled`, see `Family.AliasOf`; `Family.EventType` is its URI), so no URI is
  written twice; a name that makes no absolute URI is refused, and nothing is registered for
  it. And the name of a family stands for all its event types where several are listed: the
  event types a stream asks for (`ssf.NewStreamRequestBuilder().EventsRequested("wise")`,
  `easyssf.receiver.stream.events-requested`) and, on the transmitter, the ones it supports
  (`Settings.EventsSupported`, `events-supported`) and a receiver may get
  (`ReceiverRegistration.Events`, `receivers.<name>.events`). `eventtypes.ResolveAll` does
  that; `caep` is every CAEP event type easyssf has a constant for. A family nobody named event
  types of would be a list of nothing: it is an error of `Build`, of `Config.Validate` of both
  sides, of `Settings.Validate` and of `ReceiverRegistration.Validate`, and `ssf.PushRequest`
  and `ssf.PollRequest`, which return no error, ask for none of it. What a peer sends is not
  read that way.
- `ssf.NewGenericEventBuilder(eventType)` builds an event of a type easyssf has no model of,
  member by member, with a method for each of the members CAEP 1.0, section 2 has for all its
  events and other profiles take over: `EventTimestamp(time.Time)`, which is written in
  seconds, `InitiatingEntity`, and `ReasonAdmin` and `ReasonUser` by language, which add to a
  copy of a map a caller gave with `Member`. Until now such an event was a map an application
  filled. `SsfGenericEvent.builder` of the Java library.
- `ssf.Settings` is what an application settles once for all of easyssf in it, for its receiver
  and its transmitter alike: so far `EventFamilies` and `EventAliases`, bound from
  `easyssf.event-families` and `easyssf.event-aliases`. A family is an `ssf.EventFamily` with
  `namespace` and `event-types`, or the namespace alone as a string. `Apply` registers the families, then
  the aliases, and a `*ssf.SettingsError` names the setting and the entry that was refused
  (`Setting`, `Name`, `Value`), so that an application can say it with the key of its
  configuration. `SsfSettings` of the Java library.
- `eventtypes.ResolveName` finds the event type a configuration names: a URI, an alias, or an
  alias in another case, as an environment variable or a loader that lowers keys has it, and
  says when a name is no event type. The keys of `easyssf.receiver.event-actions` and of
  `set-validation.event-max-age` are read with it: `caepsessionrevoked: ignore` takes the
  default away and goes before an entry that writes the alias as it is, and a key of
  `event-actions` that is no event type fails `Config.Validate`. The aliases of `event-aliases`
  count, though they are registered only once the receiver is built.
- `receiver.StorableIssuerChecker`, which a `JTIDedupStore` or a `PollAckStore` implements that
  cannot keep every issuer: `receiver.New` asks it for the issuer of every transmitter and fails
  with the setting of the one it refuses, see Fixed. Only a store that is used is asked: the one
  for acknowledgements for a transmitter that is polled, the one for processed SETs unless
  de-duplication is off.
- `private_key_jwt` for an authorization server that finds the key of the client by its
  certificate, Microsoft Entra ID for instance: with
  `ClientCredentialsOptions.ClientAssertionCertificate` the client assertion names the
  certificate in its `x5t#S256` header, the SHA-256 thumbprint of its DER encoding (RFC 7515,
  section 4.1.8), next to the `kid` if one is set. A certificate that is not the one of the
  private key is refused. In the configuration: `oauth2.private-key-jwt.certificate`, the
  certificate in PEM format as a location or as content (`LoadCertificate`,
  `ParseCertificatePEM`); with `algorithm: PS256` that is what Entra documents for its
  certificate credentials. Not yet tried against an Entra tenant.
- `eventtypes.Family` (SSF, CAEP, RISC, SCIM, and the registered ones, see above) with `FamilyOf`, `OfFamily`
  and `Deliverable`, the event types a stream can deliver, in the order of their specifications.
- `ssf.NewTransmitterMetadataBuilder` writes the metadata of a transmitter, with a method for
  each member of SSF 1.0, section 7.1; `ssf.ParseTransmitterMetadata` and the lenient
  `ssf.TransmitterMetadataFrom` read it. `ssf.Version` names the versions of the specification,
  `Version1_0` and the implementer's drafts, and `TransmitterMetadata.Version()` reads the
  `spec_version` as one of them. `ssf.Profile` names the version of the protocol two sides
  speak, `ProfileSSF1_0` and `ProfileSSECAEP` for the drafts before it.
- `ssf.ParseEventToken` reads a SET from its claims and refuses claims without `iss`, `jti`,
  `iat` or an event; it verifies nothing.
- `ssf.StreamState`, the three values of a stream status in SSF 1.0, section 8.1.2,
  `ssf.StreamStatusFrom`, and `State()`, `IsEnabled()`, `IsPaused()`, `IsDisabled()` and
  `Claims()` on `ssf.StreamStatus`.
- The names of the delivery methods as constants in `ssf`: `SETMediaType`, `SETJWTType`, the
  members of a poll request and response (`PollAck`, `PollSets`, ...) and the error codes of RFC
  8935 (`ErrorCodeInvalidRequest`, ...); the constants of `receiver` have the same values.
  `DeliveryMethod.LegacyURI()` and `ssf.DeliveryMethodFromURI` know the names the drafts had for
  push and poll, and `StreamDelivery.IsPush()` and `IsPoll()` recognise them: the poll endpoint
  of a stream with a legacy name was not found before.
- `ssf.IsUnicodeJSON` tells whether a JSON document escapes a surrogate without its pair, which
  `encoding/json` reads as U+FFFD without a word; `ssf.Storable` makes text fit for a database.
  `ssf.IsLoopback` is the loopback check of the receiver's `URIPolicy`, for a transmitter as
  well.
- In `ssftest`: `TestTransmitter.RequirePrivateKeyJWTCertificates` authenticates a client like a
  server that finds its key by the certificate named in `x5t#S256`; `SignSETJSON` signs the
  claims of a SET given as JSON text as they are, for a SET no JSON writer produces; `JTIOf`
  reads the `jti` of a SET as it stands in its payload. The transmitter keeps a `jti` with a
  surrogate that has no pair as it was queued and returns it that way.

- `ssf.KnownErrorCode` says whether what the other side put where an error code belongs is one
  easyssf knows, and `ssf.PollRequestMembers`, `ssf.PollResponseMembers` and `ssf.ErrorMembers`
  group the members of the delivery protocol by the message they belong to (RFC 8936, sections
  2.2 and 2.3; RFC 8935, section 2.3). `ssf.ErrorCodeInvalidState` is the code the receiver
  refuses a verification event with whose state it did not ask with; `receiver.InvalidState` is
  the same value. `ssf.HTTPError`, `ssf.ReasonOf`, `ssf.RequestFailed` and `ssf.HasUserInfo`
  are what both sides say a failed call and a refused URL with, see Security.

### Changed

- A polled SET that is listed under an empty key is reported by the poller itself and not
  through the `PollAckStore`, as one with a key a database does not keep is: Oracle Database,
  which the Java library keeps the same tables on, takes an empty string for NULL, and the SET
  came again with every poll there.
- The aliases of event types are configured at `easyssf.event-aliases`, with `ssf.Settings`,
  next to `easyssf.event-families` and no longer below `easyssf.receiver`. Aliases are kept
  once for a process, so the ones of a receiver were the ones of a transmitter in the same
  application already, and one setting now says so for both. `Config.EventAliases`
  (`easyssf.receiver.event-aliases`) is deprecated, still works, and is removed in 0.11.0; an
  alias may be at both with the same URI.
- What the database stores of a receiver and of a transmitter share is in a package of its own,
  `sqlcore`: `Operations`, `Dialect` and the four dialects, `Error`, `Row`, the `Migrator` and
  what reads migrations from scripts, `Key` and `KeyOfText`. `receiver/sqlstore` hands these on
  under the names it had (`sqlstore.Operations`, `sqlstore.PostgreSQL`, `sqlstore.NewMigrator`,
  ...), as aliases: code that uses them compiles as before. `sqlcore.SQLState` is new, for a
  store that has to tell a deadlock from another failure.
- The examples moved from `examples/` to `receiver-examples/`, to leave room for the examples of
  a transmitter: `go run ./receiver-examples/resource-server`, and the Keycloak setup is in
  `receiver-examples/keycloak`. `receiver-examples/oidc-client` maps its events with
  `event-actions` and its session store can take the login out of a session.
- The client assertion of `private_key_jwt` has the claim `nbf`, the time it was issued at; the
  `typ` header `JWT` was there before. Both are optional in RFC 7523 and listed by Microsoft
  Entra ID. An authorization server that validates `nbf` and whose clock is behind the
  receiver's by more than it tolerates refuses the assertion as not yet valid, where it took it
  before.
- A SET that holds text that is not Unicode, an escaped surrogate without its pair such as
  `"\uD800"` (RFC 8259, section 8.2), in its header or anywhere in its claims, is rejected as
  `invalid_request` by `JWTVerifier`, see Fixed. It was accepted before, with U+FFFD in place of
  the surrogate.
- A SET whose `jti` holds the character U+0000 is rejected as `invalid_request` by
  `JWTVerifier`, see Fixed. It is Unicode and JSON writes it as `\u0000` (RFC 8259, section 7),
  so this is a limit of the receiver like the 255 characters of a `jti`, not a rule of a
  specification.
- A SET with an event whose name in `events` is empty or blank is rejected as `invalid_request`
  by `JWTVerifier` (RFC 8417, section 2.2: the name of an event is a URI). It was accepted
  before, and the event without a type was handed to the handlers next to the real ones.
- The Keycloak of the examples is 26.8.4 (was 26.8.2-3).

### Fixed

- `sqlstore.TokenRevocationStore` kept the older of two revocations of the same session or
  subject that two instances recorded at the same moment: the instance with the more recent
  time found no row, the other one wrote its row, and the first then took that row for a more
  recent revocation and left it. A token issued between the two times was not rejected. The
  store now asks for a more recent row where it means one (`StoreStatements.RevocationExtend`
  and `RevocationUpdate` have other parameters, and there is `RevocationSelectRow`), and goes
  through update and insert again when another instance got in between, ten times at most. A
  revocation is also never kept for less long than it was: an instance that began earlier
  could shorten what a later one had written.
- A polled SET whose `jti` is longer than 255 characters was delivered again for good with the
  database stores: the SET is rejected, but the report of the rejection could not be kept in the
  acknowledgement table, whose column for the `jti` has that length, so the transmitter was never
  told. The same held for a SET listed under another key than its `jti`, which is reported under
  that key, as long as the transmitter likes. The poller now keeps such a report in memory until
  a request carried it, whatever the acknowledgement store, for at most 100 SETs and a `jti` of
  up to 8192 characters; these reports count for `MaxAckBatch` like the others, go first, and
  are sent by the flush on stop. A SET beyond those bounds is not reported and not settled: it
  is logged with a warning, and a long poll waits the interval before it asks for it again. Log
  messages and error descriptions show the first 64 characters of such a `jti`.
- A polled SET whose `jti` is not Unicode, an escaped surrogate without its pair, could never be
  acknowledged: `encoding/json` read the `jti` as U+FFFD, the acknowledgement went back under
  that, which is another `jti` for the transmitter, and the SET came again with every poll. Such
  a SET is rejected now, see Changed, and the poller reads the `jti` of a poll response as it
  stands, reports the SET under it, escaped in the request as it came, and keeps the report in
  memory like the one of a `jti` that is too long.
- A SET whose `jti` holds U+0000 was delivered again for good with the stores on PostgreSQL,
  which keeps that character in no text column: the SET could not be recorded as processed, so
  it was never acknowledged. It is rejected now, see Changed, and the poller keeps the report in
  memory like the one of a `jti` that is too long.
- `sqlstore.TokenRevocationStore` failed on the id of a session or a subject longer than 255
  characters, the length of its column, and on PostgreSQL on one with U+0000: the revocation did
  not take effect, the handler failed and the SET was delivered again for good. Such an id, and
  such an issuer, is now kept as its SHA-256, as the Java library keeps it, and revoked like any
  other. The column `KIND` says what a row keeps that way (`SESSION/ID`, `SESSION/ISS`,
  `SESSION/ISS+ID`, the same for `SUBJECT`), so a literal id can never match the hash of
  another. See Breaking changes above.
- A polled SET listed under another key than its `jti` was delivered again for good with the
  stores on PostgreSQL if that `jti` holds U+0000: the report of the rejection quotes the `jti`
  in its description, which the acknowledgement table could not keep. The poller now replaces
  U+0000 and what is not Unicode by U+FFFD in the description of every report, and so does
  `sqlstore.PollAckStore`, which also cuts a description at 1024 UTF-16 code units without half
  a character and checks that its column can hold Unicode when the table is prepared.
- The reports the poller keeps in memory, see above, are kept under the key the acknowledgement
  store uses, the transmitter or the endpoint, and wait for it: a poller without
  `PollerOptions.Transmitter` whose endpoint changes, as a stream that was created anew at
  another transmitter does it, does not report the SETs of the first endpoint to the second. The
  bound of 100 holds for all keys together: when it is reached, a report for the endpoint polled
  now takes the place of the oldest one that waits for another.
- `InMemoryJTIDedupStore` kept a SET under `EventToken.IdempotencyKey()`, the issuer and the
  `jti` joined with `::`, which is the same text for the issuer `https://a` with the `jti`
  `b::c` and the issuer `https://a::b` with the `jti` `c`: with both as transmitters of one
  receiver the second SET was skipped as a duplicate. The store keeps the two apart now, as the
  database store does. The key itself is unchanged; a handler that takes SETs of several
  transmitters whose issuers it does not choose keys by `Issuer()` and `JTI()`.
- A poller no longer fetches a backlog again and again while no SET of it can be handled. After a
  response with `moreAvailable` the next request was sent although none of the SETs had been
  acknowledged or reported, so the transmitter returned the same ones (RFC 8936, section 2.4)
  and the handlers that failed were called again, up to 100 times in one poll. More is now only
  asked for after a request that settled at least one SET, as the Java poller does; the rest
  comes with the next poll.
- `Poller.Stop` does not send the pending acknowledgements while the transmitter asked to wait
  with `Retry-After`. They stay in the `PollAckStore` and are sent with the next poll.
- `sqlstore.JTIDedupStore` and `sqlstore.PollAckStore` refuse an issuer, or a poll endpoint a
  poller is known by, of more than 255 characters with a message that says so and does not quote
  it, as a poll endpoint may hold a secret in its query. The column keeps 255: PostgreSQL
  refused the row with an error of its own, MySQL and MariaDB kept the start of it only where
  they are not strict about that, which is the issuer of another row, and SQLite kept all of it,
  in a row the other libraries that share the table cannot write. Such a transmitter cannot use
  these stores, and `receiver.New` says so for its issuer. A character outside of the Basic
  Multilingual Plane counts as one on PostgreSQL, MySQL and MariaDB, as they count it, and as
  two on any other database, as the Java library counts it. `sqlstore.RequireStorableIssuer` is
  the check itself, `MaxIdentifierLength` the limit.

## [0.9.0] - 2026-12-20

A release for receivers with several transmitters, and for authorization servers that take no
client secret, at parity with easyssf 0.9.0 for Java. The events of a transmitter only take
effect on the sessions and access tokens of the issuers it is responsible for: **a transmitter
that is not the issuer of the tokens and sessions has to be given that issuer with
`subject-issuers`, its events are ignored otherwise, and `SessionTerminator.TerminateSessions`
takes the issuers as an argument.** Every transmitter can have a push endpoint of its own. The
receiver authenticates at the token endpoint with `private_key_jwt`, with a client assertion of
its platform or with its TLS client certificate. SETs may be signed with more algorithms than
`RS256` by default, a poll response has to be one (RFC 8936, section 2.3), and the fixes of the
code reviews of the Java receiver that apply here are in: the acknowledgements a poller sends
when it stops, verification requests that were never answered, and an `Authorization` header
that could reach the log.

### Security

- The events of a transmitter only take effect on the sessions and access tokens of the issuers it
  is responsible for: its own, the `iss` of its SETs, and the ones the receiver is told besides.
  The signature of a SET proves who sent it, not that the sender is responsible for the subject,
  and before a transmitter was trusted for every subject it named. Where an application has
  several transmitters, the identity providers of its tenants for instance, the one of a tenant
  could end the sessions and revoke the tokens of the users of another: with an `iss_sub`
  identifier that names the other issuer, or with an identifier that names none (`email`,
  `phone_number`, `opaque`, `scim`, a session without issuer), which matched the sessions of the
  users of every issuer.
  - `SessionTerminationHandler` and `TokenRevocationHandler` ignore an event whose subject names
    an issuer the transmitter is not responsible for, with a warning.
  - Subjects that name no issuer are matched within the issuers of the transmitter:
    `SubjectMatchesWithin` only matches claims whose `iss` is one of them.
  - **Breaking:** `SessionTerminator.TerminateSessions` and `SessionTerminatorFunc` take the
    issuers as a third argument, `TerminateSessions(ctx, subject, issuers)`; pass them to
    `receiver.SubjectMatchesWithin`. The Java library added a default method instead, which
    keeps an implementation that ignores the issuers compiling; Go has none, and an
    implementation that ignores them matches subjects without issuer across issuers.
  - **Changed behaviour:** a transmitter that is not the issuer of the tokens and sessions, an SSF
    service next to the identity provider for instance, has to be given that issuer:
    `easyssf.receiver.subject-issuers` (`easyssf.receiver.transmitters.<name>.subject-issuers`),
    `Transmitter.SubjectIssuers` or `ProcessorOptions.SubjectIssuers`. Its events were applied
    without before and are ignored otherwise. A session of a login that does not tell its issuer,
    without an `iss` claim, is not matched within issuers.
  - New API: `Context.SubjectIssuers()`, `Context.IsSubjectIssuer`,
    `NewContextWithSubjectIssuers`, `ProcessorOptions.SubjectIssuers`,
    `Transmitter.SubjectIssuers`, `TransmitterConfig.SubjectIssuers` and `SubjectMatchesWithin`.
- The `transmitter` tag of `Metrics.SetReceived` took the `iss` of a rejected SET as it was, which
  is not verified at that point: whoever could reach the push endpoint could create a meter per
  request with made-up issuers. A rejected SET now counts for the transmitter `""` unless its
  `iss` is a transmitter of the receiver. A `Verifier` tells with the new optional interface
  `KnowsIssuer`, which `JWTVerifier` and `IssuerRoutingVerifier` implement; a verifier of one's own
  that wraps one of them should pass it on, or all rejected SETs count for no transmitter.
- The `Authorization` header of the push endpoint could end up in the log and in the health
  details (`streamRegistrationError`): the message of a `StreamError` carried the response body of
  the transmitter, and a transmitter that echoes the rejected stream configuration returns the
  `authorization_header` with it. The message now ends with the error code and description of an
  error document only (`err`, `error`, `description`, `error_description`), with the header
  replaced where a description quotes it.

### Added

- The receiver can authenticate at the token endpoint with a JWT signed with its private key,
  `private_key_jwt` (OpenID Connect Core 1.0, section 9; RFC 7523):
  `receiver.NewPrivateKeyJWTTokenProvider` for an RSA or EC key, with
  `ClientCredentialsOptions.ClientAssertionAlgorithm` and `ClientAssertionAudience`. In the
  configuration: `easyssf.receiver.oauth2.client-authentication-method = private-key-jwt` and
  `easyssf.receiver.oauth2.private-key-jwt.*` (`private-key`, `key-id`, `algorithm`, `audience`).
  The key is a PEM file or the PEM content (`receiver.LoadPrivateKey`,
  `receiver.ParsePrivateKeyPEM`); there is no `private-key-password` as in the Java starter,
  encrypted keys are not supported, as Go's standard library does not decrypt PKCS #8.
- The receiver can authenticate with a JWT it is given instead of one it signs (RFC 7523, section
  2.2), for platforms that issue a token for the workload, such as the projected service account
  token of a Kubernetes pod: `receiver.ClientAssertionProvider`, the interface to obtain the
  assertion, `receiver.NewFileClientAssertionProvider`, which reads it from a file for every token
  request, and `receiver.NewClientAssertionTokenProvider`, where the client id is optional. In the
  configuration: `client-authentication-method = client-assertion` with
  `easyssf.receiver.oauth2.client-assertion.file` or `receiver.WithClientAssertionProvider`.
- The receiver can authenticate with its TLS client certificate, OAuth 2.0 Mutual-TLS Client
  Authentication (RFC 8705, `tls_client_auth` and `self_signed_tls_client_auth`):
  `receiver.NewTLSClientAuthTokenProvider`, which sends `client_id` and no secret, and
  `client-authentication-method = tls-client-auth`, which needs no `client-secret`. The
  certificate is the one of the `*http.Client` given with `WithHTTPClient`, which also calls the
  transmitter, so certificate-bound access tokens (RFC 8705, section 3) work at the stream
  management and poll endpoints. There is no `easyssf.receiver.http.ssl.bundle` as in the Java
  starter: Go has no counterpart of Spring's SSL bundles.
- `OAuth2Config.AuthenticationMethod()` and the constants `ClientSecretBasic`, `ClientSecretPost`,
  `PrivateKeyJWT`, `ClientAssertion` and `TLSClientAuth`; the method names are accepted with `-`
  or `_`.
- A push endpoint per transmitter, next to the one for all of them.
  `easyssf.receiver.push.endpoints = per-transmitter` gives every transmitter that delivers by
  push an endpoint at the endpoint path followed by its name, `/ssf/push/default` and
  `/ssf/push/<name>`; `both` keeps the shared endpoint as well, and `shared`, the default, changes
  nothing. `Receiver.PushEndpoints()` is the `http.Handler` that serves what the setting asks for,
  `Receiver.PushHandlerFor(name)` the endpoint of one transmitter. The endpoint of a transmitter
  checks the `expected-auth-header` of that transmitter before it reads the body, which the
  shared endpoint of a receiver with several transmitters cannot, and rejects a valid SET of
  another transmitter of the receiver with `invalid_issuer`. A name that is not the one of a
  transmitter that pushes is answered with `404`. In the handler: `PushHandler.AuthenticateFor`,
  `HandleFor` and `ForTransmitter`.
- `PushHandler.Authenticate` checks the `Authorization` header of a push request before its body
  is read. `PushHandler.ServeHTTP` calls it first, so a caller without the expected header no
  longer makes it read a body of up to 256 KiB. With several transmitters the expected header
  depends on the issuer of the SET and the body is still read first.
- `StreamVerification.PendingStateLifetime` (`DefaultPendingStateLifetime`, 5 minutes) and
  `MaxPendingVerificationStates`: how long, and for how many at a time, the answer to a
  verification request is waited for, see Fixed.
- `PollerOptions.AllowEmptyResponse` and `easyssf.receiver.poll.allow-empty-response`, see
  Changed.
- `receiver.DefaultAcceptedAlgorithms`, `receiver.MaxJTILength`, `receiver.FlushTime`,
  `VerifierOptions.Log`, `ClientCredentialsOptions.Log` and `InMemoryTokenRevocationStore.Size`.
- `ssftest`: `TestTransmitter.PushAuthorizationHeader(streamID)` returns the `Authorization`
  header the receiver set for a stream, which the stream configurations the test transmitter
  returns do not contain; `PublishJWKs` publishes keys of any type; `RequirePrivateKeyJWT`,
  `RequireClientAssertion` with `SignClientAssertion`, and `RequireClientCertificate` make the
  token endpoint authenticate a client without a secret, `RequireClientSecret` restores the
  default and `ClientAuthenticationFailures()` tells why a client was refused. For mutual TLS,
  `NewTLSIdentity` makes self-signed certificates and `TestTransmitter.StartTLS` serves the
  transmitter over TLS on a loopback port, with `TLSServer.Client(identity)` for the receiver;
  the access token is then bound to the certificate (RFC 8705, sections 2 and 3). With them the
  receiver is tested from the token request to an acknowledged SET with the three methods.

### Changed

- The default of the JWS algorithms accepted for SETs is `RS256`, `RS384`, `RS512`, `PS256`,
  `PS384`, `PS512`, `ES384` and `ES512` (was `RS256` only): the CAEP Interoperability Profile no
  longer asks for `RS256` and 2048-bit keys, so a transmitter may sign with another algorithm. The
  keys still come from the JWK Set of the transmitter only. Set
  `easyssf.receiver.set-validation.accepted-algorithms = [RS256]`
  (`VerifierOptions.AcceptedAlgorithms`) for the former behaviour. The minimum RSA key size stays
  at 2048 bits.
- Algorithms on 256-bit elliptic curves, which draft-jones-jose-update-alg-recommendations
  deprecates for JOSE, are logged with a warning where they are used: `ES256` or `EdDSA` in the
  accepted algorithms for SETs, which still have to be configured, and a client assertion
  (`private_key_jwt`) signed with a key of the curve P-256.
- A SET whose `jti` is longer than 255 characters is rejected as `invalid_request`
  (`receiver.MaxJTILength`). The stores of `receiver/sqlstore` keep the `jti` in a column of that
  length, so such a SET could neither be remembered nor acknowledged and was delivered again for
  good.
- A poll response has to be one: a JSON object with a `sets` member that is a JSON object, empty
  if there are no SETs (RFC 8936, section 2.3), see Fixed. An answer with status `200` and an
  empty body, another document, no `sets` or a `sets` that is an array or a string fails the poll
  like a failed request, where it was taken for "no SETs" before. For a transmitter that answers
  a poll without SETs with an empty body or without `sets`, against the RFC, set
  `easyssf.receiver.poll.allow-empty-response = true` (`PollerOptions.AllowEmptyResponse`); the
  first such answer is logged with a warning. A `sets` that is not a JSON object fails the poll in
  any case.
- A stream the receiver manages with push delivery and an `Authorization` header
  (`easyssf.receiver.push.expected-auth-header`) is updated at the transmitter on every start,
  unless the transmitter returns that very header in the stream configuration, see Fixed.
  Transmitters keep the header to themselves as a rule, so expect one `PATCH` of the stream per
  start where the stream was only looked up before.
- A `401` from the stream management or poll endpoint is answered with a second request only when
  the `Authorizer` of the transmitter authorizes the request differently after `Invalidate`. A
  configured access token was sent twice before, to be refused twice.
- A user event of `TokenRevocationHandler` (`easyssf.receiver.revocation.user-event-types`) whose
  subject only names a session revokes that session, where it revoked nothing before; with a
  user in the subject it revokes all tokens of the user as before.
- A SET of a poll response that cannot be processed for a reason nobody expected, a store that
  fails for instance, shows in `Poller.LastPollError()` (`pollError` of the health) although the
  poll succeeded; it is left unacknowledged and the SETs that came with it are processed, as
  before.
- `InMemoryTokenRevocationStore` removes expired revocations at most once a minute, or once per
  `ttl` if that is shorter, see Fixed. They are no longer answered from the moment they expire,
  as before, and do not count for a revocation of the same subject that follows.
- The token request of a client with a secret is unchanged; `client_secret_basic` already
  form-urlencoded client id and secret (RFC 6749, section 2.3.1), and
  `easyssf.receiver.oauth2.token-uri` already had to pass the URI policy, which the Java library
  does as of 0.9.0.
- The conformance tests run `release-v5.3.5` of the OpenID conformance suite (was
  `release-v5.3.2`), pinned by digest in `conformance/settings.go`, the same as in the Java
  repository. The SSF receiver tests of the suite did not change between the two releases.

### Fixed

- A poll endpoint that answers with something else than a poll response no longer looks healthy.
  A `200` with `{"sets": []}`, with `{}` or without a body counted as a poll that found no SETs:
  the time of the last successful poll moved on, the health stayed healthy and the metrics
  counted a success, while the transmitter delivered nothing. Such an answer now fails the poll
  with a message that names RFC 8936, shows in `Poller.LastPollError()` and counts as a failure.
  The acknowledgements the request carried stay pending and are sent again, as nothing tells that
  the transmitter took them.
- `Poller.Stop` sends all pending acknowledgements, not only the first batch. A request carries
  at most `MaxAckBatch` of them, 1000 by default, and the flush on stop made one request, so with
  more pending the rest was lost with an in-memory store and the transmitter delivered those SETs
  again. The poller now sends batch after batch, for `receiver.FlushTime` (5 seconds) at most and
  no longer than the context of `Stop` allows, which also bounds every request, and stops when a
  request fails or leaves as many pending as before.
- With long polling, a SET that could not be handled (a failing handler, another instance at work
  on it) made the poller send the next request at once, again and again, as the transmitter
  returns such a SET immediately. The poller now waits the interval unless a SET was acknowledged
  or reported.
- A changed `easyssf.receiver.push.expected-auth-header` did not reach an existing stream: the
  registrar reused a stream with the desired delivery and events without sending the header, the
  transmitter went on sending the former one and every push was answered with `401`.
- A verification SET that was delivered again, after a handler failed on it or as a duplicate, was
  rejected with `invalid_state` when another verification was pending or
  `RejectUnrequestedState` was set: its state was used up by the first delivery. An answered
  state is now accepted again for the lifetime of a verification request.
- A verification request that was never answered made `StreamVerification` reject every later
  verification event with another `state` as `invalid_state`, until the application was
  restarted. With several instances that is the rule rather than the exception, as the answer may
  be pushed to another instance than the one that asked. A request is now forgotten after 5
  minutes, and at most 100 are waited for at a time.
- `InMemoryTokenRevocationStore` no longer goes through all revocations with every new one, which
  made a burst of revocations take quadratic time, seconds for some ten thousand.

Not ported, as the Go receiver did not have the fault: SETs rejected with `invalid_key` while the
JWK Set cannot be retrieved (`HTTPJWKSetSource` reports the outage for every SET), the timeout
that ended with the head of a response (the deadline of a call covers its body), and a `Stop`
that fails with the acknowledgement store (the stores return errors, which the flush drops).
Spring Session, the session index of the starter and Spring Boot 4.2 have no counterpart here.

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

[Unreleased]: https://github.com/easyssf/easyssf-go/compare/v0.9.0...HEAD
[0.9.0]: https://github.com/easyssf/easyssf-go/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/easyssf/easyssf-go/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/easyssf/easyssf-go/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/easyssf/easyssf-go/releases/tag/v0.6.0
