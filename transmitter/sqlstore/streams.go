package sqlstore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/easyssf/easyssf-go/sqlcore"
	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/transmitter"
)

// StreamStore is a transmitter.StreamStore in a database table (JdbcSsfStreamStore in Java).
// The configuration and the request of a stream are kept as JSON, its status, its times and
// its generation in columns of their own. The request has what stands for the Authorization
// header of a push, see transmitter.SecretStore: with the default that is the header itself,
// in clear text.
type StreamStore struct {
	ops *sqlcore.Operations
	sql statements
}

// NewStreamStore keeps the streams in the table with the prefix.
func NewStreamStore(ops *sqlcore.Operations, prefix string) *StreamStore {
	return &StreamStore{ops: ops, sql: newStatements(ops, prefix)}
}

func seconds(at time.Time) any {
	if at.IsZero() {
		return nil
	}
	return at.Unix()
}

func secondsOf(row sqlcore.Row, index int) time.Time {
	if at, ok := row.Int64(index); ok && !row.IsNull(index) {
		return time.Unix(at, 0).UTC()
	}
	return time.Time{}
}

func streamOf(row sqlcore.Row) (*transmitter.EventStream, error) {
	streamID := row.String(0)
	configuration, err := ssf.ParseClaims([]byte(row.String(4)))
	if err != nil {
		return nil, &sqlcore.Error{Message: fmt.Sprintf("Stream %s is not stored as JSON", streamID), Cause: err}
	}
	request, err := ssf.ParseClaims([]byte(row.String(5)))
	if err != nil {
		return nil, &sqlcore.Error{Message: fmt.Sprintf("Stream %s is not stored as JSON", streamID), Cause: err}
	}
	metadata := transmitter.StreamMetadata{CreatedAt: secondsOf(row, 7), UpdatedAt: secondsOf(row, 8), LastActivityAt: secondsOf(row, 9),
		Attributes: map[string]string{}}
	if metadata.UpdatedAt.IsZero() {
		metadata.UpdatedAt = metadata.CreatedAt
	}
	if metadata.LastActivityAt.IsZero() {
		metadata.LastActivityAt = metadata.CreatedAt
	}
	// a stream of before the column was there has none: the first
	metadata.Generation, _ = row.Int64(10)
	if stored := row.String(6); stored != "" {
		var attributes map[string]any
		if err := json.Unmarshal([]byte(stored), &attributes); err != nil {
			return nil, &sqlcore.Error{Message: fmt.Sprintf("Stream %s is not stored as JSON", streamID), Cause: err}
		}
		for name, value := range attributes {
			if text, ok := value.(string); ok {
				metadata.Attributes[name] = text
			} else {
				metadata.Attributes[name] = fmt.Sprint(value)
			}
		}
	}
	stream := &transmitter.EventStream{Receiver: row.String(1), Configuration: ssf.NewStreamConfiguration(configuration),
		Request: ssf.StreamRequestFrom(request), Metadata: metadata,
		// SSF 1.0, section 8.1.2: a stream is enabled unless something else is said
		Status: ssf.StreamStatus{StreamID: streamID, Status: ssf.StateEnabled.String()}}
	if status := row.String(2); status != "" {
		stream.Status = ssf.StreamStatus{StreamID: streamID, Status: status, Reason: row.String(3)}
	}
	return stream, nil
}

func (s *StreamStore) query(ctx context.Context, statement string, args ...any) ([]*transmitter.EventStream, error) {
	rows, err := s.ops.Query(ctx, statement, -1, args...)
	if err != nil {
		return nil, err
	}
	streams := make([]*transmitter.EventStream, 0, len(rows))
	for _, row := range rows {
		stream, err := streamOf(row)
		if err != nil {
			return nil, err
		}
		streams = append(streams, stream)
	}
	return streams, nil
}

// Find implements transmitter.StreamStore.
func (s *StreamStore) Find(ctx context.Context, issuer, streamID string) (*transmitter.EventStream, error) {
	streams, err := s.query(ctx, s.sql.streamSelect(), sqlcore.Key(issuer), streamID)
	if err != nil {
		return nil, err
	}
	for _, stream := range streams {
		// the collation of the column may take another spelling for the same identifier
		if stream.StreamID() == streamID {
			return stream, nil
		}
	}
	return nil, nil
}

// FindByReceiver implements transmitter.StreamStore.
func (s *StreamStore) FindByReceiver(ctx context.Context, issuer, receiver string) ([]*transmitter.EventStream, error) {
	return s.query(ctx, s.sql.streamSelectByReceiver(), sqlcore.Key(issuer), sqlcore.Key(receiver))
}

// FindAll implements transmitter.StreamStore.
func (s *StreamStore) FindAll(ctx context.Context, issuer string) ([]*transmitter.EventStream, error) {
	return s.query(ctx, s.sql.streamSelectAll(), sqlcore.Key(issuer))
}

// Save implements transmitter.StreamStore.
func (s *StreamStore) Save(ctx context.Context, stream *transmitter.EventStream) error {
	if stream == nil || stream.Configuration == nil || stream.Request == nil || stream.Issuer() == "" || stream.StreamID() == "" {
		return errors.New("the stream must have a configuration with an issuer and a stream_id, and a request")
	}
	configuration, err := json.Marshal(stream.Configuration.Claims())
	if err != nil {
		return err
	}
	request, err := json.Marshal(stream.Request.Claims())
	if err != nil {
		return err
	}
	var attributes any
	if len(stream.Metadata.Attributes) > 0 {
		encoded, err := json.Marshal(stream.Metadata.Attributes)
		if err != nil {
			return err
		}
		attributes = string(encoded)
	}
	issuerKey, receiverKey := sqlcore.Key(stream.Issuer()), sqlcore.Key(stream.Receiver)
	metadata := stream.Metadata
	update := func() (int64, error) {
		return s.ops.Update(ctx, s.sql.streamUpdate(), receiverKey, stream.Receiver, nullable(stream.Status.Status), nullable(stream.Status.Reason),
			string(configuration), string(request), attributes, seconds(metadata.CreatedAt), seconds(metadata.UpdatedAt), metadata.Generation,
			issuerKey, stream.StreamID())
	}
	updated, err := update()
	if err != nil || updated == 1 {
		return err
	}
	inserted, err := s.ops.Update(ctx, s.sql.streamInsert(), issuerKey, stream.StreamID(), stream.Issuer(), receiverKey, stream.Receiver,
		nullable(stream.Status.Status), nullable(stream.Status.Reason), string(configuration), string(request), attributes,
		seconds(metadata.CreatedAt), seconds(metadata.UpdatedAt), seconds(metadata.LastActivityAt), metadata.Generation)
	if err != nil && !sqlcore.IsDuplicateKey(err) {
		return err
	}
	if err != nil || inserted == 0 {
		// another node stored the stream meanwhile: this is the newer state
		_, err = update()
		return err
	}
	return nil
}

// Delete implements transmitter.StreamStore.
func (s *StreamStore) Delete(ctx context.Context, issuer, streamID string) (bool, error) {
	deleted, err := s.ops.Update(ctx, s.sql.streamDelete(), sqlcore.Key(issuer), streamID)
	return deleted > 0, err
}

// Touch implements transmitter.StreamStore: the one value is written, and nothing else of the
// stream.
func (s *StreamStore) Touch(ctx context.Context, issuer, streamID string, at time.Time) error {
	_, err := s.ops.Update(ctx, s.sql.streamTouch(), at.Unix(), sqlcore.Key(issuer), streamID)
	return err
}

// how many subjects one query looks for
const subjectChunk = 100

// StreamSubjectStore is a transmitter.StreamSubjectStore in a database table
// (JdbcSsfStreamSubjectStore in Java): a row per stream and subject, found by the key of the
// subject.
type StreamSubjectStore struct {
	ops *sqlcore.Operations
	sql statements
}

// NewStreamSubjectStore keeps the registrations of subjects in the table with the prefix.
func NewStreamSubjectStore(ops *sqlcore.Operations, prefix string) *StreamSubjectStore {
	return &StreamSubjectStore{ops: ops, sql: newStatements(ops, prefix)}
}

// canonical is a subject as JSON with the names of every object sorted and nothing escaped
// that JSON does not ask for, which is how the Java library writes it for the key.
func canonical(subject ssf.Claims) string {
	var written bytes.Buffer
	encoder := json.NewEncoder(&written)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(subject); err != nil {
		return fmt.Sprint(subject)
	}
	return string(bytes.TrimRight(written.Bytes(), "\n"))
}

// SubjectKey is the key of a subject: the SHA-256 of its canonical JSON, the same for the same
// members with the same values in whatever order they were sent (SsfJdbcSubjectKeys in Java).
func SubjectKey(subject ssf.Claims) string { return sqlcore.KeyOfText(canonical(subject)) }

func kindName(kind transmitter.SubjectKind) string {
	if kind == transmitter.Followed {
		return "FOLLOWED"
	}
	return "EXCLUDED"
}

// Register implements transmitter.StreamSubjectStore.
func (s *StreamSubjectStore) Register(ctx context.Context, issuer, streamID string, subject ssf.Claims, kind transmitter.SubjectKind) error {
	if issuer == "" || streamID == "" || subject == nil || (kind != transmitter.Followed && kind != transmitter.Excluded) {
		return errors.New("a registration needs an issuer, a stream, a subject and a kind")
	}
	issuerKey, subjectKey := sqlcore.Key(issuer), SubjectKey(subject)
	setKind := func() (int64, error) {
		return s.ops.Update(ctx, s.sql.subjectUpdateKind(), kindName(kind), issuerKey, subjectKey, streamID)
	}
	changed, err := setKind()
	if err != nil || changed > 0 {
		return err
	}
	inserted, err := s.ops.Update(ctx, s.sql.subjectInsert(), issuerKey, subjectKey, streamID, kindName(kind), canonical(subject))
	if err != nil && !sqlcore.IsDuplicateKey(err) {
		return err
	}
	if err != nil || inserted == 0 {
		_, err = setKind()
		return err
	}
	return nil
}

// Unregister implements transmitter.StreamSubjectStore.
func (s *StreamSubjectStore) Unregister(ctx context.Context, issuer, streamID string, subject ssf.Claims) (bool, error) {
	if subject == nil {
		return false, nil
	}
	removed, err := s.ops.Update(ctx, s.sql.subjectDelete(), sqlcore.Key(issuer), SubjectKey(subject), streamID)
	return removed > 0, err
}

// FindStreams implements transmitter.StreamSubjectStore.
func (s *StreamSubjectStore) FindStreams(ctx context.Context, issuer string, subjects []ssf.Claims, kind transmitter.SubjectKind) (map[string]bool, error) {
	streams := map[string]bool{}
	var keys []string
	seen := map[string]bool{}
	for _, subject := range subjects {
		if key := SubjectKey(subject); !seen[key] {
			seen[key] = true
			keys = append(keys, key)
		}
	}
	for from := 0; from < len(keys); from += subjectChunk {
		chunk := keys[from:min(from+subjectChunk, len(keys))]
		args := []any{sqlcore.Key(issuer), kindName(kind)}
		for _, key := range chunk {
			args = append(args, key)
		}
		rows, err := s.ops.Query(ctx, s.sql.subjectSelectStreams(len(chunk)), -1, args...)
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			streams[row.String(0)] = true
		}
	}
	return streams, nil
}

// Clear implements transmitter.StreamSubjectStore.
func (s *StreamSubjectStore) Clear(ctx context.Context, issuer, streamID string) error {
	_, err := s.ops.Update(ctx, s.sql.subjectDeleteOfStream(), sqlcore.Key(issuer), streamID)
	return err
}

// Lock is a transmitter.Lock in a database table, a row with a lease for each name
// (JdbcSsfTransmitterLock in Java): for the nodes that work on one database.
type Lock struct {
	ops   *sqlcore.Operations
	sql   statements
	clock transmitter.Clock
}

// NewLock keeps the locks in the table with the prefix; clock tells the time, the system clock
// if nil.
func NewLock(ops *sqlcore.Operations, prefix string, clock transmitter.Clock) *Lock {
	if clock == nil {
		clock = time.Now
	}
	return &Lock{ops: ops, sql: newStatements(ops, prefix), clock: clock}
}

// TryAcquire implements transmitter.Lock.
func (l *Lock) TryAcquire(ctx context.Context, name, holder string, lease time.Duration) (bool, error) {
	if name == "" || holder == "" || lease <= 0 {
		return false, errors.New("a lock needs a name, a holder and a lease")
	}
	now := l.clock().UnixMilli()
	until := now + lease.Milliseconds()
	key := sqlcore.Key(name)
	// free, run out, or the holder's own: one statement, which only one node wins
	acquired, err := l.ops.Update(ctx, l.sql.lockAcquire(), holder, until, key, holder, now)
	if err != nil || acquired == 1 {
		return acquired == 1, err
	}
	// nobody ever had it
	inserted, err := l.ops.Update(ctx, l.sql.lockInsert(), key, name, holder, until)
	if err != nil && !sqlcore.IsDuplicateKey(err) {
		return false, err
	}
	if err == nil && inserted == 1 {
		return true, nil
	}
	// somebody has it. The holder itself, if it asked again within the same millisecond: a
	// driver that counts the rows a statement changed, as the one of MySQL does, and not the
	// ones it found, says of an update that writes what is there that it did nothing
	rows, err := l.ops.Query(ctx, l.sql.lockSelect(), 1, key)
	if err != nil || len(rows) == 0 {
		return false, err
	}
	lockedUntil, _ := rows[0].Int64(1)
	return rows[0].String(0) == holder && lockedUntil > now, nil
}

// Release implements transmitter.Lock.
func (l *Lock) Release(ctx context.Context, name, holder string) error {
	_, err := l.ops.Update(ctx, l.sql.lockRelease(), sqlcore.Key(name), holder)
	return err
}

// Stores are the stores of a transmitter in one database, under one table prefix.
type Stores struct {
	// Streams keeps the streams.
	Streams *StreamStore
	// Subjects keeps the subjects registered with the streams.
	Subjects *StreamSubjectStore
	// Outbox keeps the SETs that wait for delivery.
	Outbox *OutboxStore
	// Lock is the lock the nodes share.
	Lock *Lock
	// Receivers keeps the registrations of the receivers.
	Receivers *ReceiverRegistrationStore
}

// NewStores are the stores of a transmitter in the tables with the prefix,
// DefaultTablePrefix for the ones the scripts create; clock tells the time, the system clock
// if nil. It panics if the prefix is not valid, see sqlcore.ValidTablePrefix. The tables are
// not looked at: see Prepare.
func NewStores(ops *sqlcore.Operations, prefix string, clock transmitter.Clock) *Stores {
	return &Stores{Streams: NewStreamStore(ops, prefix), Subjects: NewStreamSubjectStore(ops, prefix), Outbox: NewOutboxStore(ops, prefix, clock),
		Lock: NewLock(ops, prefix, clock), Receivers: NewReceiverRegistrationStore(ops, prefix)}
}

// Options are the given options of a transmitter with these stores in them.
func (s *Stores) Options(options transmitter.Options) transmitter.Options {
	options.StreamStore, options.SubjectStore, options.OutboxStore, options.Lock = s.Streams, s.Subjects, s.Outbox, s.Lock
	options.ReceiverRegistrations = s.Receivers
	return options
}
