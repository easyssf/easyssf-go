# Examples

An application that is an SSF transmitter and nothing else; an application with a transmitter
for each of its tenants; an application that is a receiver and a transmitter, which passes
on what it hears to the services behind it; and a transmitter for the events of a profile that
is still a draft, OpenID WISE. They are the Go port of the
[Spring Boot examples](https://github.com/easyssf/easyssf/tree/main/easyssf-transmitter-spring-boot-examples)
of the Java transmitter. No Docker, no Keycloak: Go programs on one machine. Not published:
they live in the main module for `go run`, nothing imports them.

| | Port | |
|---|---|---|
| [`example-transmitter/`](example-transmitter) | 9003 | The place to start: `transmitter.NewFromConfig` with a configuration, one receiver and a database. Stands on its own, see [Just a transmitter](#just-a-transmitter). |
| [`example-multi-tenant-transmitter/`](example-multi-tenant-transmitter) | 9002 | One application, a transmitter for each tenant, added and removed while it runs. Stands on its own, see [Several tenants](#several-tenants). |
| [`example-relay/`](example-relay) | 9004 | A receiver and a transmitter in one: it hears from `example-transmitter` and tells the services behind it. See [Receiver and transmitter in one](#receiver-and-transmitter-in-one). |
| [`example-wise-transmitter/`](example-wise-transmitter) | 9005 | A trust domain authority that publishes the events of the OpenID WISE profile, a draft easyssf has no constants for. Stands on its own, see [Events of a draft profile](#events-of-a-draft-profile). |

Not ported: `example-authorization-server` and `example-oauth2-client` of the Java examples.
They show a Spring Authorization Server that is a transmitter for its own clients, and Go has
no authorization server to put in its place; a transmitter whose receivers are clients of
*another* authorization server is configuration, see
[Receivers with OAuth 2.0 access tokens](../README.md#receivers-with-oauth-20-access-tokens).

## Just a transmitter

`example-transmitter` is what `transmitter.NewFromConfig` makes of a configuration: an issuer,
the events it supports and one receiver under `easyssf.transmitter` in
[`config.json`](example-transmitter/config.json), and two routes in
[`main.go`](example-transmitter/main.go), which stand for whatever in an application knows that
something happened to a user and calls `Transmitter.Publish`. Streams and SETs that were not
delivered are kept in a SQLite file in the temporary directory, with the stores of
`transmitter/sqlstore`.

```sh
go run ./transmitter-examples/example-transmitter
```

A receiver finds the transmitter, creates a stream it will poll, and fetches what happens:

```sh
T=http://localhost:9003
curl -s $T/.well-known/ssf-configuration | jq '{issuer, configuration_endpoint, delivery_methods_supported}'

# the receiver "demo" of the configuration, with its token
STREAM=$(curl -s -X POST $T/streams -H 'Authorization: Bearer demo-token' -H 'Content-Type: application/json' \
  -d '{"delivery":{"method":"urn:ietf:rfc:8936"},"events_requested":["https://schemas.openid.net/secevent/caep/event-type/session-revoked"]}')
POLL=$(echo "$STREAM" | jq -r .delivery.endpoint_url)

# something happens to a user
curl -s -X POST $T/users/alice/revoke-sessions | jq

# the receiver fetches the SET and looks into it
SETS=$(curl -s -X POST "$POLL" -H 'Authorization: Bearer demo-token' -H 'Content-Type: application/json' -d '{}')
echo "$SETS" | jq -r '.sets[]' | cut -d. -f2 \
  | jq -R 'gsub("-";"+") | gsub("_";"/") | (. + "==="[0:((4 - (length % 4)) % 4)]) | @base64d | fromjson'

# and acknowledges it
JTI=$(echo "$SETS" | jq -r '.sets | keys[0]')
curl -s -X POST "$POLL" -H 'Authorization: Bearer demo-token' -H 'Content-Type: application/json' \
  -d "{\"ack\":[\"$JTI\"]}" | jq

# what the outbox holds
curl -s $T/health | jq
```

Stop the application and start it again: the stream is still there
(`curl -s $T/streams -H 'Authorization: Bearer demo-token' | jq`), and so is a SET that was not
fetched yet; `-db ""` keeps everything in memory instead. For a stream that is pushed to, give
`delivery` the method `urn:ietf:rfc:8935` and an `endpoint_url`. A transmitter pushes over https
only; this example lets it push to any `http` URL (`insecure-push-endpoint-urls: http://*`),
which is for trying things out. A push that failed is tried again after 2 s, 10 s and a minute,
as `outbox` says. The key is generated when the application starts, with a warning: a
transmitter that is to keep its key names it with `signing.jwk-location` or
`signing.jwk-set-location`.

The configuration is JSON because the standard library reads it; `transmitter.Config` has the
tags for YAML and for viper and koanf as well. `${NAME:default}` in the file is the example's
own, a few lines in `main.go`.

## Several tenants

`example-multi-tenant-transmitter` is one application whose tenants are each a transmitter: an
issuer below a path of its own, a signing key of its own, receivers of its own. The tenants are
no configuration. They are kept in the
[`TenantDirectory`](example-multi-tenant-transmitter/tenants.go), which is the two things
`transmitter.NewEndpoints` asks with the issuer of a request:

- `transmitter.Resolver`: which transmitter is that? A tenant is served from the moment it is
  in the directory, and no longer when it is gone. No route is added for it.
- `transmitter.ReceiverAuthenticator`: which receiver **of that tenant** is calling? The token
  of a receiver of one tenant is no token at another.

The transmitters share their stores, their outbox and their pusher; each of these is asked with
the issuer, so the tenants do not meet in them.

```sh
go run ./transmitter-examples/example-multi-tenant-transmitter
```

It starts with the tenants `acme` and `globex`, whose receivers have the tokens `acme-token` and
`globex-token`.

```sh
B=localhost:9002

# every tenant is a transmitter of its own
curl -s $B/.well-known/ssf-configuration/tenants/acme | jq '{issuer, jwks_uri, configuration_endpoint}'
curl -s $B/.well-known/ssf-configuration/tenants/globex | jq .issuer

# the receiver of acme creates its stream; at globex its token is refused
STREAM=$(curl -s $B/tenants/acme/streams -H 'Authorization: Bearer acme-token' \
    -H 'Content-Type: application/json' -d '{"delivery":{"method":"urn:ietf:rfc:8936"}}' | jq -r .stream_id)
curl -s -o /dev/null -w '%{http_code}\n' $B/tenants/globex/streams -H 'Authorization: Bearer acme-token'   # 401

# something happens to a user of acme: the receivers of acme learn of it, signed with the key of acme
curl -s -X POST $B/admin/tenants/acme/users/alice/revoke-sessions | jq .
curl -s $B/tenants/acme/poll/$STREAM -H 'Authorization: Bearer acme-token' \
    -H 'Content-Type: application/json' -d '{}' \
    | jq '.sets[] | split(".")[1] | gsub("-";"+") | gsub("_";"/") | (. + "==="[0:((4 - (length % 4)) % 4)]) | @base64d | fromjson'

# a tenant is added while the application runs, and is a transmitter at once
curl -s -X POST $B/admin/tenants/initech | jq .          # shows the token of its receiver, once
curl -s $B/.well-known/ssf-configuration/tenants/initech | jq .issuer

# and removed: its streams go with it, its endpoints are gone
curl -s -X DELETE $B/admin/tenants/initech
curl -s -o /dev/null -w '%{http_code}\n' $B/.well-known/ssf-configuration/tenants/initech           # 404
```

`/admin/tenants` is open to everybody and the first two tokens can be guessed, because this is
a demo. An application would keep the tenants in a database, look them up there in `Resolve`
(and cache them, it is called for every request), and authenticate the receivers of a tenant
with what that tenant has for them, OAuth 2.0 clients for example.

## Receiver and transmitter in one

`example-relay` is an application between a transmitter and the services behind it. Towards the
transmitter it is a receiver with one stream there; towards its services it is a transmitter
with an issuer of its own, and they are its receivers:

```
 example-transmitter ── SETs, pushed ──▶ example-relay ── SETs, pushed or polled ──▶ services
    iss: :9003                      receiver and transmitter     iss: :9004
```

That is for services the first transmitter does not know, cannot reach, or is not to be asked
for a stream each: the application has the one stream there, and decides what the services
behind it hear. Each half has its configuration in [`main.go`](example-relay/main.go), a
`receiver.Config` for upstream and a `transmitter.Config` for downstream, and the one piece of
SSF code is `relay`, a `receiver.Handler` that publishes every event of a verified SET again:

```go
sets, err := tx.PublishWith(ctx, event, subject.Raw(), transmitter.Publication{IdempotencyKey: received.IdempotencyKey()})
```

A service gets a new SET: issued and signed by the application, with a `jti` of its own, about
the subject the first transmitter named. An application whose services know users in another
way maps the subject in the handler.

```sh
go run ./transmitter-examples/example-transmitter     # upstream
go run ./transmitter-examples/example-relay           # second terminal: "Created SSF stream …"
```

A service behind the application, played with `curl`, creates a stream at the application and
polls it:

```sh
R=http://localhost:9004
STREAM=$(curl -s -X POST $R/streams -H 'Authorization: Bearer example-resource-server-token' -H 'Content-Type: application/json' \
  -d '{"delivery":{"method":"urn:ietf:rfc:8936"},"events_requested":["https://schemas.openid.net/secevent/caep/event-type/session-revoked"]}')
POLL=$(echo "$STREAM" | jq -r .delivery.endpoint_url)

# something happens upstream
curl -s -X POST http://localhost:9003/users/alice/revoke-sessions | jq
```

```
relay   Received SET e5f9e2f4-… delivery=push events=[CaepSessionRevoked]
relay   An event is passed on event=CaepSessionRevoked received=e5f9e2f4-… sets=[eea1893a…]
```

```sh
curl -s -X POST "$POLL" -H 'Authorization: Bearer example-resource-server-token' -H 'Content-Type: application/json' -d '{}' \
  | jq -r '.sets[]' | cut -d. -f2 | jq -R 'gsub("-";"+") | gsub("_";"/") | (. + "==="[0:((4 - (length % 4)) % 4)]) | @base64d | fromjson'
```

The SET has `"iss": "http://localhost:9004"` and the `sub_id` of the transmitter upstream. A
service that is a Go application is a receiver with `receiver.New` and
`transmitter-issuer: http://localhost:9004`, like the resource server of
[the receiver examples](../receiver-examples).

Where the Java example logs users in and ends their sessions as well, this one only passes
events on: the login of a user is what [`receiver-examples/oidc-client`](../receiver-examples/oidc-client)
shows. `UPSTREAM_ISSUER` and `UPSTREAM_TOKEN` put it behind another transmitter that knows it
by a token.

What to know before copying it:

- **A SET that is delivered twice is passed on once.** A handler is called again when another
  handler failed for the SET. The relay publishes under the idempotency key of the SET it
  received, so the transmitter makes the same SET of it both times, with the same `jti`, and a
  service gets it once.
- **The event is passed on when the SET is handled, and kept in memory.** The example has no
  database: with the stores of `receiver/sqlstore` and `transmitter/sqlstore`, the outbox of the
  transmitter survives a restart.
- **Trust moves.** A service believes the application, not the first transmitter: the
  application can say anything about anybody. That is the point of putting it there, and the
  reason to give each service a token of its own.

## Events of a draft profile

The Workload Identity Shared Events profile (OpenID WISE) is a draft, so easyssf has no
constants for its event types: their names and their namespace may still change.
`example-wise-transmitter` shows that an application needs none.

- [`config.json`](example-wise-transmitter/config.json) names the family and the 26 event types
  of the draft at `easyssf.event-families`, which `ssf.Settings` binds and applies before the
  transmitter is made. Every event type has an alias from that, `WiseWorkloadDisabled`, and
  `events-supported: [wise]` is all of them.
- [`wise.go`](example-wise-transmitter/wise.go) says of each event type whether it is about a
  workload or about a trust domain, and which members its payload has to have.
- [`main.go`](example-wise-transmitter/main.go) publishes them, built member by member with
  `ssf.NewGenericEventBuilder`.

How the transmitter is set up for what the profile asks of one:

| The profile | In the example |
|---|---|
| The subject is a top-level `sub_id` in the `uri` format: a workload by its Workload Identifier, `wimse://trust.example.com/workload/payment-service` (`spiffe://...` for SPIFFE) | `ssf.URI(...)` |
| An event about a trust domain as a whole has its origin as the subject, `wimse://trust.example.com` | the same, without a path; for the events about a federation it is the trust domain of the partner |
| Events of one occurrence share a `txn` | `tx.PublishWith(..., transmitter.Publication{TransactionID: txn})`: a workload that is disabled and its credential that is revoked with it |
| Every event has an `event_timestamp`, in seconds | `ssf.NewGenericEventBuilder(...).EventTimestamp(time.Now())`, after the members of a request, which cannot replace it |
| A transmitter verifies that a receiver may have the events of a subject | `default-subjects: none`: a stream gets the events of the subjects its receiver added, and nothing before |
| | `match-subjects-by-origin: true`: a receiver that added the trust domain follows every workload under it |

```sh
go run ./transmitter-examples/example-wise-transmitter
```

A relying party creates a stream, follows the trust domain, and fetches what happens:

```sh
T=http://localhost:9005
AUTH='Authorization: Bearer demo-token'

# without events_requested the stream asks for every event type of the profile
STREAM=$(curl -s -X POST $T/streams -H "$AUTH" -H 'Content-Type: application/json' \
  -d '{"delivery":{"method":"urn:ietf:rfc:8936"}}')
ID=$(echo "$STREAM" | jq -r .stream_id); POLL=$(echo "$STREAM" | jq -r .delivery.endpoint_url)

# nothing yet: the relying party follows no subject
curl -s -X POST "$T/workloads/payment-service/disable?reason=compromise" | jq .sets

# it follows the trust domain, and with it every workload of the trust domain
curl -s -X POST $T/subjects/add -H "$AUTH" -H 'Content-Type: application/json' \
  -d "{\"stream_id\":\"$ID\",\"subject\":{\"format\":\"uri\",\"uri\":\"wimse://trust.example.com\"}}"

# a workload is disabled and its credential revoked with it: two SETs with one txn
curl -s -X POST "$T/workloads/payment-service/disable?reason=compromise" | jq

# any other event of the profile, by its name; one about the trust domain needs no workload
curl -s -X POST "$T/events/workload-degraded?workload=payment-service" -H 'Content-Type: application/json' \
  -d '{"trust_level":"restricted","previous_trust_level":"full","reason":"anomaly_detected"}' | jq
curl -s -X POST $T/events/trust-anchor-rotated -H 'Content-Type: application/json' \
  -d '{"anchor_type":"jwks","trust_domain":"trust.example.com","new_key_id":"kid:signing-2025-q1"}' | jq

# the relying party fetches the SETs and looks into them
curl -s -X POST "$POLL" -H "$AUTH" -H 'Content-Type: application/json' -d '{}' \
  | jq -r '.sets[]' | cut -d. -f2 \
  | jq -R 'gsub("-";"+") | gsub("_";"/") | (. + "==="[0:((4 - (length % 4)) % 4)]) | @base64d | fromjson | {txn, sub_id, events}'
```

[`example-wise-transmitter.http`](example-wise-transmitter/example-wise-transmitter.http) has a
request for each of the 26 event types, with the payloads of the examples in the profile, for
the HTTP client of IntelliJ IDEA; it is the file of the Java example.

A receiver names the family the same way and holds the SETs to an age, as the profile has a
receiver refuse events that are unreasonably old:

```yaml
easyssf:
  event-families:
    wise:
      namespace: https://schemas.openid.net/secevent/wise/event-type/
      event-types: [workload-disabled, credential-revoked]
  receiver:
    stream:
      events-requested: [wise]
    set-validation:
      event-max-age:
        wise: 5m
```

Its handlers get the events as `*ssf.GenericEvent`, by their type and with their payload as a
map.

What the example leaves out: it has one receiver with a token and delivers any subject that
receiver adds, and it keeps everything in memory. An authority decides which relying party may
follow which workload, with a receiver registration for each and a `StreamEventFilter`, see
[the transmitter](../README.md#a-transmitter).

## Without TLS

All applications use `http://localhost`. SSF requires https; easyssf makes the one exception a
developer needs: a transmitter whose issuer is an `http` URL of a loopback address, and a
receiver that accepts such a transmitter (`allow-insecure-http`). A transmitter still pushes
over https only: the examples name the `http` URLs they push to with
`insecure-push-endpoint-urls`. For anything but `localhost` all of this needs https.
