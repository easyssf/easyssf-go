// Package transmitter is a minimal SSF transmitter (OpenID Shared Signals Framework 1.0): an
// application publishes security events, receivers manage their stream (section 8.1) and get
// the events as signed SETs (RFC 8417), polled (RFC 8936) or pushed (RFC 8935). A port of
// easyssf-transmitter of easyssf for Java.
//
// It is a first cut: what a transmitter needs to be something a receiver can be tested
// against and to try the types of package ssf from the producing side. Streams and the SETs
// that wait for delivery are kept in memory unless the Options name other stores.
//
//	settings := transmitter.NewSettings("https://idp.example")
//	settings.EventsSupported = []string{"CaepSessionRevoked", "CaepCredentialChange"}
//	signer, err := transmitter.GenerateKeySigner() // a key of the application in production
//	tx, err := transmitter.New(settings, signer, transmitter.Options{})
//	tx.Start(ctx)
//	defer tx.Stop(ctx)
//
//	receivers, err := transmitter.NewFixedTokenAuthenticator("receiver", accessToken, transmitter.AccessManage)
//	endpoints, err := transmitter.NewEndpointsOf(tx, receivers)
//	http.Handle("/", endpoints) // an http.Handler: the metadata, the JWK Set, stream management, poll
//
//	// when a session ends
//	event, err := caep.NewEvent("CaepSessionRevoked").Event()
//	jtis, err := tx.Publish(ctx, event, ssf.IssSub("https://idp.example", userID))
//
// The parts:
//
//   - Settings: issuer, supported events, delivery methods, default subjects, audience: what
//     differs between tenants.
//   - Transmitter: one issuer, its metadata and keys, and Publish. Transmitters holds several,
//     one per tenant.
//   - StreamService: the stream management API without HTTP, for receivers and for whoever
//     operates the transmitter.
//   - Dispatcher: gets an event to the streams it is for, as a signed SET for each.
//   - SETDelivery, OutboxSETDelivery: sees that a signed SET reaches its receiver; the default
//     writes it into the OutboxStore, pushes from there with an OutboxDrainer and a SETPusher,
//     and hands it out to a receiver that polls with the PollService.
//   - Endpoints: maps HTTP requests onto the transmitters, with a ReceiverAuthenticator that
//     says who is calling and what it may do.
//   - StreamStore, StreamSubjectStore, OutboxStore, SecretStore, Lock: where a transmitter
//     keeps what it knows, in memory and for one process by default.
//
// Package transmitter/sqlstore has the stores for a database, in the tables of the Java
// library. What is left out for now: receivers that authenticate with OAuth 2.0 access tokens
// or DPoP, registrations that say what a receiver may have, the profile of the
// drafts before SSF 1.0, metrics, and poll requests that are held (long polling).
package transmitter
