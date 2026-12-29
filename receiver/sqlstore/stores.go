package sqlstore

import (
	"context"
	"fmt"
	"log/slog"
	"strconv"
	"time"

	"github.com/easyssf/easyssf-go/receiver"
)

// Stores are the database stores of the receiver, built from easyssf.receiver.data, dedup and
// revocation of its configuration: the counterpart of the JDBC auto-configuration of the Spring
// Boot starter and of AddDatabaseStores() in .NET.
type Stores struct {
	// Log is where the stores and the cleanup log; discarded if nil.
	Log *slog.Logger

	ops              *Operations
	prefix           string
	enabled          bool
	initializeSchema string
	cleanupInterval  time.Duration
	dedup            *JTIDedupStore
	revocations      *TokenRevocationStore
	acks             *PollAckStore
}

const hint = "set easyssf.receiver.data.initialize-schema = \"always\" to have it created on startup, or set easyssf.receiver.data.enabled = false to keep the state of the receiver in memory"

// NewStores are the stores on ops with the settings of the configuration. The clock of the
// stores is the system clock, see WithClock.
func NewStores(ops *Operations, config receiver.Config) *Stores {
	return NewStoresWithStatements(ops, config, NewStoreStatements(config.Data.TablePrefix))
}

// NewStoresWithStatements are the stores on ops with the settings of the configuration, which
// run the given statements: for an installation with statements of its own, see
// StoreStatements. The tables are those of the TablePrefix of the statements.
func NewStoresWithStatements(ops *Operations, config receiver.Config, statements StoreStatements) *Stores {
	data := config.Data
	mode, _ := data.SchemaInitialization()
	dedup := NewJTIDedupStoreWithStatements(ops, statements)
	dedup.Retention, dedup.Lease = config.Dedup.Retention.Std(), config.Dedup.Lease.Std()
	acks := NewPollAckStoreWithStatements(ops, statements)
	acks.Retention, acks.DeleteBatchSize = data.AckRetention.Std(), data.AckDeleteBatchSize
	return &Stores{
		ops: ops, prefix: statements.TablePrefix, enabled: data.Enabled, initializeSchema: mode, cleanupInterval: data.CleanupInterval.Std(),
		dedup:       dedup,
		revocations: NewTokenRevocationStoreWithStatements(ops, statements, config.Revocation.TTL.Std()),
		acks:        acks,
	}
}

// WithClock replaces the clock of the three stores, for tests.
func (s *Stores) WithClock(clock receiver.Clock) *Stores {
	s.dedup.Clock, s.revocations.Clock, s.acks.Clock = clock, clock, clock
	return s
}

// Operations is what the stores run their statements with.
func (s *Stores) Operations() *Operations { return s.ops }

// IsEnabled reports whether the stores are used, easyssf.receiver.data.enabled.
func (s *Stores) IsEnabled() bool { return s.enabled }

// JTIDedupStore is the dedup store.
func (s *Stores) JTIDedupStore() *JTIDedupStore { return s.dedup }

// TokenRevocationStore is the revocation store.
func (s *Stores) TokenRevocationStore() *TokenRevocationStore { return s.revocations }

// PollAckStore is the poll acknowledgement store.
func (s *Stores) PollAckStore() *PollAckStore { return s.acks }

// CreatesTables reports whether the tables are to be created and changed, by
// easyssf.receiver.data.initialize-schema.
func (s *Stores) CreatesTables() bool {
	switch s.initializeSchema {
	case receiver.SchemaAlways:
		return true
	case receiver.SchemaNever:
		return false
	}
	return s.ops.IsEmbeddedDatabase()
}

// PrepareTables brings the tables to the schema of the release where the application lets the
// receiver change them (easyssf.receiver.data.initialize-schema is always, or embedded on an
// embedded database): all three tables, by the numbered migrations, each applied once and
// noted in the version table, see Migrate. On MySQL and MariaDB that rebuilds the tables of an
// earlier release once, so that identifiers are compared exactly. Where it does not, tables
// the library versioned have to be at the version of the release; an installation with a
// migration tool has no rows of the receiver in the version table and is taken at its word.
// Either way every table is then checked: that it exists, has the columns of this release and
// tells two identifiers apart. Does nothing if the stores are disabled.
//
// It fails if a table is missing, outdated or compares identifiers inexactly and is not to be
// changed, with the statements to run: better at startup than on the first event.
func (s *Stores) PrepareTables(ctx context.Context) error {
	if !s.enabled {
		return nil
	}
	create := s.CreatesTables()
	if create {
		applied, err := Migrate(ctx, s.ops, s.prefix)
		if err != nil {
			return err
		}
		if len(applied) > 0 && s.Log != nil {
			descriptions := make([]string, 0, len(applied))
			for _, migration := range applied {
				descriptions = append(descriptions, strconv.Itoa(migration.Version)+" "+migration.Description)
			}
			s.Log.Info("Brought the tables of the easyssf receiver to a newer schema version", "version", applied[len(applied)-1].Version, "migrations", descriptions)
		}
	} else {
		mismatch, err := Mismatch(ctx, s.ops, s.prefix)
		if err != nil {
			return err
		}
		if mismatch != "" {
			return &Error{Message: fmt.Sprintf("The tables of the easyssf receiver are not at the schema of this release: %s. Apply the scripts in %s, or set easyssf.receiver.data.initialize-schema = \"always\" to have them applied on startup", mismatch, MigrationLocation)}
		}
	}
	if err := s.dedup.PrepareTable(ctx, create, hint); err != nil {
		return err
	}
	if err := s.revocations.PrepareTable(ctx, create, hint); err != nil {
		return err
	}
	if err := s.acks.PrepareTable(ctx, create, hint); err != nil {
		return err
	}
	if s.Log != nil {
		s.Log.Info("The SSF receiver keeps its state in the database", "section", receiver.ConfigurationSection)
	}
	return nil
}

// Cleanup is a cleanup of the expired rows of the three stores every
// easyssf.receiver.data.cleanup-interval; start it with Cleanup.Start.
func (s *Stores) Cleanup() *Cleanup {
	var stores []ExpiringStore
	if s.enabled {
		stores = []ExpiringStore{s.dedup, s.revocations, s.acks}
	}
	cleanup := NewCleanup(stores, s.cleanupInterval)
	cleanup.Log = s.Log
	return cleanup
}

// Options give the receiver the three stores instead of its in-memory ones, unless the stores
// are disabled: pass them to receiver.New.
func (s *Stores) Options() []receiver.Option {
	if !s.enabled {
		return nil
	}
	return []receiver.Option{receiver.WithDedupStore(s.dedup), receiver.WithTokenRevocationStore(s.revocations), receiver.WithPollAckStore(s.acks)}
}
