package receiver

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/easyssf/easyssf-go/internal/wtf8"
	"github.com/easyssf/easyssf-go/ssf"
)

// Poll delivery (RFC 8936): the poller and the acknowledgements it owes the transmitter; a port
// of poll.rs of the Rust port and of org.easyssf.receiver.poll.

// PendingAck is what the poller owes the transmitter for a SET it fetched (RFC 8936, section
// 2.2): an acknowledgement that the SET was received and handled, or an error that it was
// rejected, which goes into the setErrs member of the next poll request.
type PendingAck struct {
	// JTI is the identifier of the SET.
	JTI string
	// Error is the error code of a rejected SET (invalid_request, ...), "" for an
	// acknowledgement.
	Error ErrorCode
	// Description describes the error.
	Description string
}

// Ack is the acknowledgement of a handled SET.
func Ack(jti string) PendingAck { return PendingAck{JTI: jti} }

// AckError is the report of a rejected SET.
func AckError(jti string, code ErrorCode, description string) PendingAck {
	return PendingAck{JTI: jti, Error: code, Description: description}
}

// IsError reports whether this reports an error rather than acknowledging the SET.
func (a PendingAck) IsError() bool { return a.Error != "" }

// PollAckStore keeps the acknowledgements and error reports the poller owes a transmitter until
// a poll request has carried them (RFC 8936, section 2.4: they ride on the next request). The
// InMemoryPollAckStore loses them when the application stops, so a SET handled but not yet
// acknowledged is delivered again after a restart and skipped as a duplicate. A durable
// implementation, such as the store of receiver/sqlstore, acknowledges it with the first poll
// after the restart instead.
//
// Entries are kept per transmitter, identified by its issuer, because a jti is only unique per
// issuer and a store may serve several transmitters.
type PollAckStore interface {
	// Record records an acknowledgement or error report. Recording the same jti again does
	// nothing.
	Record(ctx context.Context, issuer string, ack PendingAck) error
	// Pending lists the acknowledgements and error reports waiting for the transmitter, oldest
	// first, at most limit.
	Pending(ctx context.Context, issuer string, limit int) ([]PendingAck, error)
	// Remove removes entries the transmitter has received.
	Remove(ctx context.Context, issuer string, jtis []string) error
	// Size is the number of entries waiting for the transmitter.
	Size(ctx context.Context, issuer string) (int, error)
}

// InMemoryPollAckStore is a PollAckStore that keeps the pending acknowledgements in memory, in
// the order they were recorded. Lost when the application stops; the default of the poller.
type InMemoryPollAckStore struct {
	mu      sync.Mutex
	pending map[string][]PendingAck
}

// NewInMemoryPollAckStore is an empty store.
func NewInMemoryPollAckStore() *InMemoryPollAckStore {
	return &InMemoryPollAckStore{pending: map[string][]PendingAck{}}
}

// Record implements PollAckStore.
func (s *InMemoryPollAckStore) Record(_ context.Context, issuer string, ack PendingAck) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, existing := range s.pending[issuer] {
		if existing.JTI == ack.JTI {
			return nil
		}
	}
	s.pending[issuer] = append(s.pending[issuer], ack)
	return nil
}

// Pending implements PollAckStore.
func (s *InMemoryPollAckStore) Pending(_ context.Context, issuer string, limit int) ([]PendingAck, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	acks := s.pending[issuer]
	if limit >= 0 && len(acks) > limit {
		acks = acks[:limit]
	}
	return append([]PendingAck(nil), acks...), nil
}

// Remove implements PollAckStore.
func (s *InMemoryPollAckStore) Remove(_ context.Context, issuer string, jtis []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	removed := map[string]bool{}
	for _, jti := range jtis {
		removed[jti] = true
	}
	kept := s.pending[issuer][:0]
	for _, ack := range s.pending[issuer] {
		if !removed[ack.JTI] {
			kept = append(kept, ack)
		}
	}
	s.pending[issuer] = kept
	return nil
}

// Size implements PollAckStore.
func (s *InMemoryPollAckStore) Size(_ context.Context, issuer string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.pending[issuer]), nil
}

// PollEndpoint supplies the poll endpoint, nil as long as it is not known: the stream is still
// being registered.
type PollEndpoint func() *url.URL

// FixedPollEndpoint is a PollEndpoint that is known in advance.
func FixedPollEndpoint(u *url.URL) PollEndpoint { return func() *url.URL { return u } }

// PollerOptions say how a Poller polls. Read when the poller works, so configure them before
// Start. Start from DefaultPollerOptions.
type PollerOptions struct {
	// AckStore keeps the acknowledgements until a poll request carried them; an
	// InMemoryPollAckStore by default.
	AckStore PollAckStore
	// Policy checks the poll endpoint of the stream and decides which redirects are followed;
	// the strict one (https, or http on loopback) by default.
	Policy URIPolicy
	// MaxAckBatch is the most acknowledgements and error reports one request carries, the rest
	// goes with the next one; 1000 by default.
	MaxAckBatch int
	// Metrics records the polls. Nothing by default.
	Metrics Metrics
	// Interval is the time between two polls, 30 seconds by default. With long polling, the
	// pause after a failed request or after a transmitter answered an empty long poll at once.
	Interval time.Duration
	// InitialDelay is how long Start waits before the first poll, nothing by default.
	InitialDelay time.Duration
	// EndpointRetry is how soon the poller looks again while the poll endpoint of the stream is
	// not known yet, one second by default; never longer than the interval.
	EndpointRetry time.Duration
	// LongPollingHold switches to long polling (RFC 8936, section 2.5) when positive: the first
	// request of a poll asks the transmitter to hold it until SETs are available
	// (returnImmediately: false), and a running poller sends the next request as soon as a
	// response was handled. The value is how long the transmitter holds a request, part of the
	// agreement with it (section 2.2); the request waits that long plus LongPollMargin for the
	// response. Zero, the default, is short polling.
	LongPollingHold time.Duration
	// AllowEmptyResponse says whether an empty body and a JSON object without sets count as a
	// poll response without SETs. A poll response is a JSON object with a sets member, which is
	// an empty JSON object if there are no SETs (RFC 8936, section 2.3); any other answer fails
	// the poll, which this relaxes for a transmitter that answers a poll without SETs that way,
	// against the RFC. A sets member that is not a JSON object fails the poll all the same.
	// false by default.
	AllowEmptyResponse bool
	// FlushOnStop says whether Stop sends the pending acknowledgements with last requests, so
	// that the transmitter does not deliver the SETs again after a restart; true by default.
	FlushOnStop bool
	// MaxEvents is the maximum number of SETs fetched with one request, 100 by default.
	MaxEvents int
	// Transmitter is the issuer of the transmitter that is polled, for the metrics and as the
	// key of its acknowledgements in the AckStore; the poll endpoint if "".
	Transmitter string
	// RateLimitFallback is how long to pause polling after a 429 Too Many Requests without a
	// Retry-After header; zero, the default, polls again at the regular interval.
	RateLimitFallback time.Duration
	// MaxPause is the longest pause a Retry-After header or the rate limit fallback can cause,
	// 5 minutes by default.
	MaxPause time.Duration
	// Timeout is how long a request that is answered immediately waits for the response;
	// DefaultHTTPTimeout if zero.
	Timeout time.Duration
	// MaxResponseSize is the largest poll response read, in bytes; DefaultMaxResponseSize if
	// zero. MaxEvents SETs must fit.
	MaxResponseSize int64
	// Clock is the clock the pauses the transmitter asks for are measured by.
	Clock Clock
	// Log is where the poller logs; discarded if nil.
	Log *slog.Logger
}

// DefaultPollerOptions are the defaults: short polling every 30 seconds, 100 SETs and 1000
// acknowledgements per request, a flush on stop, pauses of at most 5 minutes.
func DefaultPollerOptions() PollerOptions {
	return PollerOptions{
		MaxAckBatch:   1000,
		Interval:      30 * time.Second,
		EndpointRetry: time.Second,
		FlushOnStop:   true,
		MaxEvents:     100,
		MaxPause:      5 * time.Minute,
		Clock:         SystemClock,
	}
}

// PollError says that a poll request failed. Its message does not name the poll endpoint, which
// is a URL of the transmitter and may hold a token, and says of the cause what may be said of
// it: the message of an error of easyssf, and the type of any other.
type PollError struct {
	Message string
	Cause   error
	// own says that the poller made the error, see reasonOf
	own bool
}

func (e *PollError) Error() string {
	if e.Cause != nil && !e.own {
		return e.Message + ": " + e.Cause.Error()
	}
	return e.Message
}

// pollFailed is a PollError in the words of the poller, with what may be said of its cause.
func pollFailed(cause error, format string, args ...any) error {
	return &PollError{Message: withReason(fmt.Sprintf(format, args...), cause), Cause: cause, own: true}
}

// Unwrap is the cause.
func (e *PollError) Unwrap() error { return e.Cause }

const (
	maxRequestsPerPoll = 100
	// LongPollMargin is how much longer than the hold time of the transmitter a long poll waits
	// for the response.
	LongPollMargin = 10 * time.Second
	// a long poll that comes back empty faster than this was not held: the transmitter does not
	// support long polling, and the poller waits the interval before the next request
	minHold = time.Second
	// FlushTime is how long Poller.Stop goes on sending pending acknowledgements, batch after
	// batch, and the most one of these requests waits for its response; the context of Stop may
	// end it earlier.
	FlushTime = 5 * time.Second
)

const (
	// maxUnstoredAcks is how many acknowledgements and error reports the poller keeps itself,
	// for SETs whose jti a store does not keep, see Poller.record. A transmitter that sends such
	// identifiers is broken or hostile, so what is kept is bounded, for all the transmitters or
	// endpoints the poller has polled together.
	maxUnstoredAcks = 100
	// maxReportedJTILength is the longest jti that is sent back to the transmitter, in
	// characters. A SET with a longer one is not reported.
	maxReportedJTILength = 8192
)

// unstoredAck is an acknowledgement the poller keeps itself, under the key the store would keep
// it under, the transmitter or the endpoint.
type unstoredAck struct {
	key string
	ack PendingAck
}

type pollResult struct {
	// fetched is the number of SETs the transmitter returned
	fetched int
	// settled is the number of them that were acknowledged or reported as invalid, so that the
	// transmitter does not deliver them again
	settled int
	// failures say what kept a SET from being processed that is not one of the expected reasons
	failures        []string
	skipped         bool
	endpointUnknown bool
}

// Poller fetches SETs from the poll endpoint of the transmitter (RFC 8936).
//
// A SET is acknowledged once it was handled. An invalid SET is reported as an error to the
// transmitter. A SET that could not be handled is neither acknowledged nor reported, the
// transmitter delivers it again with a later poll. Acknowledgements and error reports ride on
// the next poll request (section 2.4) and wait in the PollAckStore until that request succeeded.
//
// By default the poller polls at a fixed interval and asks the transmitter to answer right away
// (returnImmediately: true, short polling). With long polling (PollerOptions.LongPollingHold) it
// keeps one request outstanding instead. A backlog is fetched with immediate requests in both
// modes.
//
// Until the poll endpoint of the stream is known, typically because the StreamRegistrar is
// still registering the stream when the poller starts, the poller looks again every
// EndpointRetry rather than waiting the interval. WakeUp ends the pause between two polls
// altogether; Transmitter.Start arranges for it when the stream is registered, so that the first
// poll follows the registration at once.
type Poller struct {
	client     *http.Client
	authorizer Authorizer
	endpoint   PollEndpoint
	processor  *Processor
	options    PollerOptions
	log        *slog.Logger

	polling sync.Mutex // held while a poll runs

	mu                   sync.Mutex
	pausedUntil          time.Time
	lastPollAt           time.Time
	lastSuccessfulPollAt time.Time
	lastPollError        string
	cancel               context.CancelFunc
	done                 chan struct{}
	ended                <-chan struct{} // the Done of the context the goroutine runs with
	wake                 chan struct{}
	emptyResponseSeen    atomic.Bool

	unstoredMu sync.Mutex
	// what waits for a transmitter and is not in the store, oldest first, see record
	unstored []unstoredAck
}

// NewPoller is a poller that fetches from endpoint (which supplies nil as long as the endpoint
// is not known), calls the transmitter with client (http.DefaultClient if nil), authorizes the
// requests with authorizer (a TokenProvider, BearerToken, StaticHeaders, ...; none if nil) and
// processes the SETs with processor. It panics if an option is out of range: interval, max
// events, max ack batch, max pause and endpoint retry must be positive.
func NewPoller(client *http.Client, authorizer Authorizer, endpoint PollEndpoint, processor *Processor, options PollerOptions) *Poller {
	if options.Interval <= 0 || options.MaxEvents <= 0 || options.MaxAckBatch <= 0 || options.MaxPause <= 0 || options.EndpointRetry <= 0 {
		panic("receiver: PollerOptions interval, max events, max ack batch, max pause and endpoint retry must be positive")
	}
	if options.LongPollingHold < 0 {
		panic("receiver: PollerOptions.LongPollingHold must not be negative")
	}
	if options.AckStore == nil {
		options.AckStore = NewInMemoryPollAckStore()
	}
	if options.Metrics == nil {
		options.Metrics = NoopMetrics{}
	}
	if options.Clock == nil {
		options.Clock = SystemClock
	}
	if authorizer == nil {
		authorizer = NoAuthorization{}
	}
	return &Poller{client: orDefault(client), authorizer: authorizer, endpoint: endpoint, processor: processor, options: options,
		log: orDiscard(options.Log), wake: make(chan struct{}, 1)}
}

// Options say how the poller polls.
func (p *Poller) Options() PollerOptions { return p.options }

// IsLongPolling reports whether the poller long polls.
func (p *Poller) IsLongPolling() bool { return p.options.LongPollingHold > 0 }

// Start starts polling the transmitter in a goroutine of its own: periodically, or with one
// request always outstanding when long polling, until ctx is cancelled or Stop is called.
// Without it, SETs are only fetched by calling PollNow. Calling it again while running has no
// effect; once ctx was cancelled, Start starts it again, also while the goroutine of the
// earlier Start is still on its way out.
func (p *Poller) Start(ctx context.Context) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cancel != nil && !closed(p.ended) {
		return
	}
	ctx, p.cancel = context.WithCancel(ctx)
	p.done = make(chan struct{})
	p.ended = ctx.Done()
	go p.run(ctx, p.done)
}

// Stop stops polling: ends the polling goroutine, cancelling an outstanding long poll, and
// sends the pending acknowledgements (with ctx), in as many requests as their number takes and
// for FlushTime at most, unless FlushOnStop says otherwise. The acknowledgements are sent also
// when the goroutine ended before, because the context of Start was cancelled. A store or a
// transmitter that fails does not keep the poller from stopping.
func (p *Poller) Stop(ctx context.Context) {
	p.mu.Lock()
	cancel, done := p.cancel, p.done
	p.cancel, p.done, p.ended = nil, nil, nil
	p.mu.Unlock()
	if cancel != nil {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			// a handler is still running; the goroutine ends once it returns, as its context
			// is cancelled
			p.log.Warn("The polling goroutine is still handling a SET; it ends after the handlers return")
		}
	}
	if p.options.FlushOnStop {
		p.flushAcks(ctx)
	}
}

// IsRunning reports whether the polling goroutine runs.
func (p *Poller) IsRunning() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.cancel != nil
}

// WakeUp ends the pause between two polls, so that the next poll runs now, on the poller's
// goroutine and with its error handling. Does nothing while the poller is not running; PollNow
// polls on the caller's goroutine regardless.
func (p *Poller) WakeUp() {
	if !p.IsRunning() {
		return
	}
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

// LastPollAt is when the transmitter was last polled, zero if it was not polled yet.
func (p *Poller) LastPollAt() time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.lastPollAt
}

// LastSuccessfulPollAt is when the transmitter was last polled successfully, zero if never.
func (p *Poller) LastSuccessfulPollAt() time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.lastSuccessfulPollAt
}

// LastPollError is why the last poll failed or, if it succeeded, why a SET it fetched could not
// be processed for a reason nobody expected, a failing store for instance; "" if neither or no
// poll was made yet.
func (p *Poller) LastPollError() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.lastPollError
}

// PausedUntil is until when the transmitter asked not to be polled, zero if it did not.
func (p *Poller) PausedUntil() time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pausedUntil.After(p.options.Clock()) {
		return p.pausedUntil
	}
	return time.Time{}
}

// PendingAckCount is the number of acknowledgements and error reports waiting for the next poll
// request.
func (p *Poller) PendingAckCount(ctx context.Context) int {
	key := p.ackKey()
	if key == "" {
		return 0
	}
	size, err := p.pendingAckCount(ctx, key)
	if err != nil {
		return 0
	}
	return size
}

func (p *Poller) pendingAckCount(ctx context.Context, key string) (int, error) {
	size, err := p.options.AckStore.Size(ctx, key)
	return size + len(p.unstoredAcks(key, maxUnstoredAcks)), err
}

// record keeps an acknowledgement or error report for the next poll request. One whose jti a
// database may not keep is not given to the store, see storable: a SET that is neither
// acknowledged nor reported is delivered again for good. The poller keeps it itself until a
// request carried it, under the key the store would keep it under, so that it reaches the
// transmitter the SET came from and no other one, should the endpoint change. A restart loses
// it: the transmitter delivers the SET once more, and it is reported then. As a rule these are
// error reports, the verifier rejects such a SET; the key of a SET in the response, under which
// a SET with another jti is reported, is whatever the transmitter sent.
//
// The description of an error is text for a person and may quote what the transmitter sent, the
// jti of a SET listed under another one for instance: what a database does not keep is replaced
// in it, so that the report can be stored.
//
// settled is false if the jti is longer than maxReportedJTILength or maxUnstoredAcks are waiting
// already for this key: the transmitter is not told and delivers the SET again. An error is the
// one of the store.
func (p *Poller) record(ctx context.Context, key string, ack PendingAck) (settled bool, err error) {
	ack.Description = wtf8.Storable(ack.Description)
	jti := ack.JTI
	if storable(jti) {
		if err := p.options.AckStore.Record(ctx, key, ack); err != nil {
			return false, err
		}
		return true, nil
	}
	if length := utf8.RuneCountInString(jti); length > maxReportedJTILength {
		p.log.Warn("Not reporting polled SET to the transmitter, which will deliver it again: its jti is too long",
			"jti", abbreviate(jti), "characters", length, "limit", maxReportedJTILength)
		return false, nil
	}
	p.unstoredMu.Lock()
	defer p.unstoredMu.Unlock()
	for i, waiting := range p.unstored {
		if waiting.key == key && waiting.ack.JTI == jti {
			p.unstored[i].ack = ack
			return true, nil
		}
	}
	if len(p.unstored) >= maxUnstoredAcks {
		// the bound holds for all keys together. What waits for another key makes room, the
		// oldest first: with an endpoint that changes it may wait for a transmitter that is not
		// polled any more
		other := -1
		for i, waiting := range p.unstored {
			if waiting.key != key {
				other = i
				break
			}
		}
		if other < 0 {
			p.log.Warn("Not reporting polled SET to the transmitter, which will deliver it again: too many SETs with a jti the store does not keep wait to be reported",
				"jti", abbreviate(jti), "limit", maxUnstoredAcks)
			return false, nil
		}
		dropped := p.unstored[other]
		p.unstored = append(p.unstored[:other], p.unstored[other+1:]...)
		// the keys are not named: a key may be the poll endpoint of a transmitter
		p.log.Warn("Not reporting polled SET to the transmitter it came from, which is not the one polled now and will deliver it again: too many SETs with a jti the store does not keep wait to be reported",
			"jti", abbreviate(dropped.ack.JTI), "limit", maxUnstoredAcks)
	}
	p.unstored = append(p.unstored, unstoredAck{key: key, ack: ack})
	return true, nil
}

// storable tells whether an acknowledgement store can be expected to keep a jti: not one longer
// than MaxJTILength, the length of the column of the sqlstore, not one that is not Unicode, a
// surrogate without its pair (RFC 8259, section 8.2), which a database refuses or replaces, and
// not one with U+0000, which is Unicode but which PostgreSQL does not take in a text column.
// Oracle Database takes an empty string for NULL, which the column of the jti does not allow:
// the Java library runs on it, with the same tables, so an empty one is not stored either.
func storable(jti string) bool {
	return jti != "" && utf8.ValidString(jti) && utf8.RuneCountInString(jti) <= MaxJTILength && !strings.Contains(jti, "\x00")
}

// unstoredAcks is what the poller keeps itself for a key, oldest first.
func (p *Poller) unstoredAcks(key string, limit int) []PendingAck {
	p.unstoredMu.Lock()
	defer p.unstoredMu.Unlock()
	var acks []PendingAck
	for _, waiting := range p.unstored {
		if len(acks) >= limit {
			break
		}
		if waiting.key == key {
			acks = append(acks, waiting.ack)
		}
	}
	return acks
}

// removeUnstoredAcks forgets what a request carried, unless it was recorded anew meanwhile.
func (p *Poller) removeUnstoredAcks(key string, sent []PendingAck) {
	p.unstoredMu.Lock()
	defer p.unstoredMu.Unlock()
	kept := p.unstored[:0]
	for _, waiting := range p.unstored {
		carried := false
		for _, ack := range sent {
			if waiting.key == key && waiting.ack == ack {
				carried = true
				break
			}
		}
		if !carried {
			kept = append(kept, waiting)
		}
	}
	p.unstored = kept
}

// abbreviate is a jti for a log message or an error description: the transmitter decides how
// long it is, and whether it is text.
func abbreviate(jti string) string {
	jti = wtf8.Storable(jti)
	length := utf8.RuneCountInString(jti)
	if length <= MaxJTILength {
		return jti
	}
	return fmt.Sprintf("%s... (%d characters)", string([]rune(jti)[:64]), length)
}

// PollNow fetches and processes the SETs that are available at the transmitter and acknowledges
// them, with the request answered immediately whether or not long polling is on. One poll runs
// at a time: a call while another is in progress returns right away.
//
// It returns the number of SETs fetched, 0 as well if the poll endpoint is not known yet, the
// transmitter asked to slow down or a poll is in progress.
func (p *Poller) PollNow(ctx context.Context) (int, error) {
	if !p.polling.TryLock() {
		p.log.Debug("Not polling, a poll is in progress")
		return 0, nil
	}
	defer p.polling.Unlock()
	result, err := p.poll(ctx, false)
	return result.fetched, err
}

func (p *Poller) run(ctx context.Context, done chan struct{}) {
	defer close(done)
	// the goroutine clears its own state when the context of Start ends, so that IsRunning
	// tells the truth and Start works again; not when Stop took the state already
	defer func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.done == done {
			p.cancel, p.done, p.ended = nil, nil, nil
		}
	}()
	options := p.options
	if options.InitialDelay > 0 {
		select {
		case <-time.After(options.InitialDelay):
		case <-ctx.Done():
			return
		}
	}
	for ctx.Err() == nil {
		// a wake-up during a poll is not kept: a registration that completes meanwhile is
		// picked up by the endpoint retry
		select {
		case <-p.wake:
		default:
		}
		started := time.Now()
		result, err := p.pollLocked(ctx)
		if ctx.Err() != nil {
			return
		}
		pause := options.Interval
		switch {
		case err != nil:
			p.log.Warn("Could not poll the SSF transmitter", "error", reasonOf(err))
		case result.endpointUnknown:
			// the stream is still being registered: look again soon
			pause = min(options.EndpointRetry, options.Interval)
		case result.skipped:
			pause = p.pauseWhileSkipped()
		case p.IsLongPolling():
			// a SET that was neither acknowledged nor reported, as a handler failed on it, is
			// returned at once by the next request: without a pause the transmitter and the
			// handler would be called back to back until the handler recovers
			held := result.settled > 0 || time.Since(started) >= minHold
			if held {
				pause = 0
			}
		}
		if pause > 0 {
			select {
			case <-time.After(pause):
			case <-p.wake:
			case <-ctx.Done():
				return
			}
		}
	}
}

func (p *Poller) pollLocked(ctx context.Context) (pollResult, error) {
	if !p.polling.TryLock() {
		return pollResult{skipped: true}, nil
	}
	defer p.polling.Unlock()
	return p.poll(ctx, p.IsLongPolling())
}

func (p *Poller) pauseWhileSkipped() time.Duration {
	if until := p.PausedUntil(); !until.IsZero() {
		if untilResume := until.Sub(p.options.Clock()); untilResume > p.options.Interval {
			return untilResume
		}
	}
	return p.options.Interval
}

func (p *Poller) poll(ctx context.Context, hold bool) (pollResult, error) {
	endpoint := p.endpoint()
	if endpoint == nil {
		p.log.Debug("Not polling, the poll endpoint of the SSF stream is not known yet")
		return pollResult{skipped: true, endpointUnknown: true}, nil
	}
	if until := p.PausedUntil(); !until.IsZero() {
		p.log.Debug("Not polling, the SSF transmitter asked to wait", "until", until)
		return pollResult{skipped: true}, nil
	}
	p.mu.Lock()
	p.lastPollAt = p.options.Clock()
	p.mu.Unlock()
	key := p.ackKeyFor(endpoint)
	result, err := p.pollRequests(ctx, endpoint, key, hold)
	p.mu.Lock()
	defer p.mu.Unlock()
	if err != nil {
		// shown by health checks: what the poller says itself, and the type of anything else. A
		// store of the application is asked under a key that may be the poll endpoint, and may
		// name that key in what it returns
		p.lastPollError = reasonOf(err)
	} else {
		p.lastSuccessfulPollAt = p.options.Clock()
		// the poll itself succeeded; a SET that could not be processed for a reason nobody
		// expected still shows, in the health details for instance
		p.lastPollError = ""
		if len(result.failures) > 0 {
			p.lastPollError = result.failures[0]
		}
	}
	return result, err
}

func (p *Poller) pollRequests(ctx context.Context, endpoint *url.URL, key string, hold bool) (pollResult, error) {
	var result pollResult
	// processAll returns how many SETs of the response were settled
	processAll := func(response *pollResponse) int {
		sets := response.sets
		settledBefore := result.settled
		for _, set := range sets {
			settled, failure := p.process(ctx, key, set.jti, set.encoded)
			if settled {
				result.settled++
			}
			if failure != "" {
				result.failures = append(result.failures, failure)
			}
		}
		result.fetched += len(sets)
		return result.settled - settledBefore
	}
	moreAvailable := true
	for request := 0; moreAvailable && request < maxRequestsPerPoll; request++ {
		// only the first request of a poll is held, a backlog is fetched right away
		response, err := p.request(ctx, endpoint, key, p.options.MaxEvents, !(hold && request == 0))
		if err != nil {
			return pollResult{}, err
		}
		settled := processAll(response)
		more := response.moreAvailable
		// more is only asked for after progress: SETs that were neither acknowledged nor
		// reported come back with the next request (RFC 8936, section 2.4), which would fetch
		// the same ones and call the handlers that failed on them again, request after request
		moreAvailable = more && settled > 0
	}
	if size, err := p.pendingAckCount(ctx, key); !hold && err == nil && size > 0 {
		// acknowledge right away instead of with the next poll; a long poll sends its next
		// request at once anyway
		response, err := p.request(ctx, endpoint, key, 0, true)
		if err != nil {
			return pollResult{}, err
		}
		processAll(response)
	}
	return result, nil
}

// process processes one polled SET. settled says whether the SET was acknowledged or reported
// as invalid, so that the transmitter does not deliver it again; failure, if not "", what kept
// it from being processed that is not one of the expected reasons, a store that fails for
// instance: such a SET is not acknowledged, and the SETs that came with it are processed all
// the same.
func (p *Poller) process(ctx context.Context, key, jti, encodedSET string) (settled bool, failure string) {
	var ack *PendingAck
	var err error
	// RFC 8936, section 2.3: the member name of a SET in sets is its jti, and the receiver
	// acknowledges by that name. A SET filed under another jti is not handled: an
	// acknowledgement by the name would clear a different SET at the transmitter
	if actual := unverifiedJTI(encodedSET); actual != "" && actual != jti {
		err = Rejected(InvalidRequest, "The SET is listed under the jti %s but carries the jti %s", abbreviate(jti), abbreviate(actual))
	} else {
		_, err = p.processor.Process(ctx, encodedSET, ssf.Poll)
	}
	switch {
	case err == nil:
		a := Ack(jti)
		ack = &a
	case RejectionOf(err) != nil:
		rejected := RejectionOf(err)
		p.log.Warn("Rejecting polled SET", "jti", abbreviate(jti), "code", string(rejected.Code), "description", rejected.Description)
		a := AckError(jti, rejected.Code, rejected.Description)
		ack = &a
	case errors.Is(err, ErrInProgress):
		// another instance is on it, the transmitter delivers the SET again
		p.log.Debug("Not acknowledging polled SET, another instance is handling it", "jti", abbreviate(jti))
	default:
		// not acknowledged, the transmitter delivers the SET again
		// by its type unless easyssf said it: a store of the application is asked under a key
		// that may be the poll endpoint, and may name it in what it returns
		p.log.Warn("Could not process polled SET", "jti", abbreviate(jti), "error", reasonOf(err))
		var handling *HandlingError
		if !errors.As(err, &handling) && !IsTransmitterUnavailable(err) {
			// a handler that failed was logged and is expected to recover; a store that fails
			// is not
			failure = fmt.Sprintf("Could not process SET %s: %s", abbreviate(jti), reasonOf(err))
		}
	}
	if ack == nil {
		return false, failure
	}
	settled, err = p.record(ctx, key, *ack)
	if err != nil {
		// what the store of acknowledgements returns is no word of the processor
		p.log.Warn("Could not record the acknowledgement of the polled SET", "jti", abbreviate(jti), "error", reasonOf(err))
		return false, fmt.Sprintf("Could not record the acknowledgement of SET %s: %s", abbreviate(jti), reasonOf(err))
	}
	p.reportPending(ctx, key)
	return settled, ""
}

func (p *Poller) reportPending(ctx context.Context, key string) {
	if size, err := p.pendingAckCount(ctx, key); err == nil {
		p.options.Metrics.PendingAcksChanged(p.options.Transmitter, size)
	}
}

// request sends one poll request with the pending acknowledgements and returns the parsed
// response body. Every poll request goes through it, the one that flushes the acknowledgements
// on Stop included, so the endpoint is checked here.
func (p *Poller) request(ctx context.Context, endpoint *url.URL, key string, maxEvents int, returnImmediately bool) (*pollResponse, error) {
	options := p.options
	// the endpoint of a registered stream comes from the transmitter and may change: checked
	// like a configured one, the receiver's token must not go to http
	if err := options.Policy.CheckEndpoint(endpoint, "the poll endpoint of the SSF stream"); err != nil {
		// what the policy says, which never names the URL: said by the poller, so that it is
		// what the log and the health show
		return nil, &PollError{Message: err.Error(), Cause: err, own: true}
	}
	// what the poller keeps itself first, as a restart loses it; both count for the batch
	unstored := p.unstoredAcks(key, options.MaxAckBatch)
	var pending []PendingAck
	if len(unstored) < options.MaxAckBatch {
		var err error
		pending, err = options.AckStore.Pending(ctx, key, options.MaxAckBatch-len(unstored))
		if err != nil {
			return nil, pollFailed(err, "Could not read the pending acknowledgements")
		}
	}
	jsonBody := pollRequestBody(maxEvents, returnImmediately, append(append([]PendingAck{}, unstored...), pending...))
	timeout := options.Timeout
	if !returnImmediately && options.LongPollingHold > 0 {
		timeout = options.LongPollingHold + LongPollMargin
	}
	started := time.Now()
	// not retried: the poller has its interval, and a 429 or 503 pauses it below
	response, err := exchange(WithEndpoint(ctx, EndpointPoll), p.client, p.authorizer, p.options.Policy, RetryOptions{}, timeout, options.MaxResponseSize, http.MethodPost, endpoint, jsonBody)
	if err != nil {
		options.Metrics.PollCompleted(options.Transmitter, time.Since(started), false)
		// without the endpoint, which is a URL of the transmitter and may hold a token. A token
		// provider of the application is named by the type of its error, the one of easyssf
		// says what went wrong at the token endpoint
		return nil, pollFailed(err, "Poll request failed")
	}
	if !response.successful() {
		options.Metrics.PollCompleted(options.Transmitter, time.Since(started), false)
		p.pauseIfAsked(response)
		return nil, pollFailed(nil, "Poll request failed with status %d", response.status)
	}
	parsed, err := p.pollResponse(response.body)
	if err != nil {
		options.Metrics.PollCompleted(options.Transmitter, time.Since(started), false)
		return nil, pollFailed(err, "Poll request failed")
	}
	// only a poll response tells that the transmitter took the acknowledgements: after any other
	// answer they stay pending and are sent again, which does no harm
	p.removeUnstoredAcks(key, unstored)
	if len(pending) > 0 {
		jtis := make([]string, 0, len(pending))
		for _, ack := range pending {
			jtis = append(jtis, ack.JTI)
		}
		if err := options.AckStore.Remove(ctx, key, jtis); err != nil {
			p.log.Warn("Could not remove the delivered acknowledgements", "error", reasonOf(err))
		}
	}
	if len(pending)+len(unstored) > 0 {
		p.reportPending(ctx, key)
	}
	options.Metrics.PollCompleted(options.Transmitter, time.Since(started), true)
	return parsed, nil
}

// pollResponse parses the body of a poll response. RFC 8936, section 2.3: the response to a poll
// request is a JSON document with the member sets, a JSON object that is empty if there are no
// SETs. Anything else is not the answer of a poll endpoint: taken for "no SETs" it would let a
// transmitter that does not deliver look like one that has nothing to deliver. An empty body and
// a JSON object without sets are taken for that only where AllowEmptyResponse says so.
func (p *Poller) pollResponse(body []byte) (*pollResponse, error) {
	response, err := p.pollResponseClaims(body)
	if err != nil {
		return nil, err
	}
	more, _ := response["moreAvailable"].(bool)
	return &pollResponse{sets: setsOf(body), moreAvailable: more}, nil
}

func (p *Poller) pollResponseClaims(body []byte) (ssf.Claims, error) {
	empty := len(strings.TrimSpace(string(body))) == 0
	var response ssf.Claims
	if !empty {
		response, _ = ssf.ParseClaims(body)
		if response == nil {
			return nil, said(nil, "the response is not a JSON object (RFC 8936, section 2.3)")
		}
	}
	sets, hasSets := response["sets"]
	if empty || !hasSets {
		if !p.options.AllowEmptyResponse {
			if empty {
				return nil, said(nil, "the response has no body (RFC 8936, section 2.3)")
			}
			return nil, said(nil, "the response has no 'sets' member (RFC 8936, section 2.3)")
		}
		if p.emptyResponseSeen.CompareAndSwap(false, true) {
			what := "without a 'sets' member"
			if empty {
				what = "without a body"
			}
			p.log.Warn("The poll endpoint answered "+what+", which is taken for a response without SETs as configured. "+
				"RFC 8936, section 2.3 requires an empty 'sets' object; this is logged once", "transmitter", p.options.Transmitter)
		}
		if empty {
			return ssf.Claims{}, nil
		}
		return response, nil
	}
	if _, ok := sets.(map[string]any); !ok {
		return nil, said(nil, "the 'sets' member of the response is not a JSON object (RFC 8936, section 2.3)")
	}
	return response, nil
}

// flushAcks sends the pending acknowledgements with requests that ask for no SETs, best effort:
// a request carries a batch (MaxAckBatch), so there are as many as it takes, until one fails,
// one leaves as many pending as there were, FlushTime is over or ctx ends; the time that is left
// is also the most a request waits for its response. None is sent while the transmitter asked
// to wait (PausedUntil). What is left is sent with the next poll,
// by a store that outlives the process, or delivered again by the transmitter.
func (p *Poller) flushAcks(ctx context.Context) {
	endpoint := p.endpoint()
	if endpoint == nil {
		return
	}
	key := p.ackKeyFor(endpoint)
	ctx, cancel := context.WithTimeout(ctx, FlushTime)
	defer cancel()
	pending, err := p.pendingAckCount(ctx, key)
	if err != nil || pending == 0 {
		return
	}
	if !p.polling.TryLock() {
		return
	}
	defer p.polling.Unlock()
	// a transmitter that asked to wait (Retry-After) is not sent a request for stopping either
	if until := p.PausedUntil(); !until.IsZero() {
		p.log.Debug("Not acknowledging the pending SETs before stopping, the SSF transmitter asked to wait; they are sent with the next poll", "until", until, "pending", pending)
		return
	}
	for pending > 0 && ctx.Err() == nil {
		if _, err := p.request(ctx, endpoint, key, 0, true); err != nil {
			p.log.Debug("Could not acknowledge the pending SETs before stopping, they are sent with the next poll", "error", reasonOf(err))
			return
		}
		left, err := p.pendingAckCount(ctx, key)
		if err != nil || left >= pending {
			break
		}
		pending = left
	}
	if pending > 0 {
		p.log.Debug("Stopping with pending acknowledgements, they are sent with the next poll", "pending", pending)
		return
	}
	p.log.Debug("Acknowledged the pending SETs before stopping")
}

func (p *Poller) ackKey() string {
	if p.options.Transmitter != "" {
		return p.options.Transmitter
	}
	if endpoint := p.endpoint(); endpoint != nil {
		return endpoint.String()
	}
	return ""
}

func (p *Poller) ackKeyFor(endpoint *url.URL) string {
	if p.options.Transmitter != "" {
		return p.options.Transmitter
	}
	return endpoint.String()
}

// pauseIfAsked honours a Retry-After header in seconds on 429 and 503 (RFC 9110, section
// 10.2.3), and the rate limit fallback on a 429 without one; a date instead of seconds is
// treated like no header.
func (p *Poller) pauseIfAsked(response *httpResponse) {
	options := p.options
	var pause time.Duration
	if response.status == http.StatusTooManyRequests || response.status == http.StatusServiceUnavailable {
		if seconds, err := strconv.ParseInt(strings.TrimSpace(response.header.Get("Retry-After")), 10, 64); err == nil && seconds >= 0 {
			pause = time.Duration(seconds) * time.Second
		}
	}
	if pause == 0 && response.status == http.StatusTooManyRequests {
		pause = options.RateLimitFallback
	}
	if pause <= 0 {
		return
	}
	if pause > options.MaxPause {
		pause = options.MaxPause
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.pausedUntil = options.Clock().Add(pause)
}

type polledSET struct{ jti, encoded string }

// pollResponse is what a poll response says (RFC 8936, section 2.3).
type pollResponse struct {
	sets          []polledSET
	moreAvailable bool
}

// setsOf are the SETs of a poll response in the order of the document, each under the name it is
// listed by, which is its jti as the transmitter wrote it: one that is not Unicode, an escaped
// surrogate without its pair (RFC 8259, section 8.2), is kept that way (see the package wtf8)
// and goes back in the acknowledgement as it came. Read as U+FFFD it would be another jti, and
// the SET would come again with every poll.
func setsOf(body []byte) []polledSET {
	members, _ := wtf8.ObjectMembers(body)
	var result []polledSET
	for i := len(members) - 1; i >= 0; i-- {
		if members[i].Name != "sets" {
			continue
		}
		sets, _ := wtf8.ObjectMembers(members[i].Value)
		seen := map[string]int{}
		for _, set := range sets {
			encoded, isString := wtf8.Unquote(bytes.TrimSpace(set.Value))
			if !isString {
				// not a SET, and rejected as that
				encoded = string(set.Value)
			}
			if at, twice := seen[set.Name]; twice {
				// the last one counts, as for a JSON parser
				result[at].encoded = encoded
				continue
			}
			seen[set.Name] = len(result)
			result = append(result, polledSET{jti: set.Name, encoded: encoded})
		}
		break
	}
	return result
}

// pollRequestBody is the body of a poll request (RFC 8936, section 2.2). Written by hand so that
// a jti with a surrogate that has no pair goes back as it came, escaped; encoding/json would
// write U+FFFD, another jti.
func pollRequestBody(maxEvents int, returnImmediately bool, pending []PendingAck) []byte {
	body := []byte(`{"maxEvents":`)
	body = strconv.AppendInt(body, int64(maxEvents), 10)
	body = append(body, `,"returnImmediately":`...)
	body = strconv.AppendBool(body, returnImmediately)
	var acks, errs []byte
	for _, ack := range pending {
		if !ack.IsError() {
			if acks != nil {
				acks = append(acks, ',')
			}
			acks = wtf8.AppendQuote(acks, ack.JTI)
			continue
		}
		if errs != nil {
			errs = append(errs, ',')
		}
		errs = wtf8.AppendQuote(errs, ack.JTI)
		errs = append(errs, `:{"err":`...)
		errs = wtf8.AppendQuote(errs, string(ack.Error))
		if ack.Description != "" {
			errs = append(errs, `,"description":`...)
			errs = wtf8.AppendQuote(errs, ack.Description)
		}
		errs = append(errs, '}')
	}
	if acks != nil {
		body = append(append(append(body, `,"ack":[`...), acks...), ']')
	}
	if errs != nil {
		body = append(append(append(body, `,"setErrs":{`...), errs...), '}')
	}
	return append(body, '}')
}
