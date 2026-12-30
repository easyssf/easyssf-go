package sqlstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/easyssf/easyssf-go/sqlcore"
	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/transmitter"
)

// ReceiverRegistrationStore is a transmitter.ReceiverRegistrationStore in a database, so that
// every node of an application knows the same receivers (JdbcSsfReceiverRegistrationStore in
// Java). A registration is one row of the table EASYSSF_RECEIVER, with what it says as JSON in
// the column REGISTRATION, in the members the Java library writes: an application of either
// reads the registrations of the other.
type ReceiverRegistrationStore struct {
	ops *sqlcore.Operations
	sql statements
}

// NewReceiverRegistrationStore keeps registrations in the table with the prefix. It panics if
// the prefix is not valid, see sqlcore.ValidTablePrefix.
func NewReceiverRegistrationStore(ops *sqlcore.Operations, prefix string) *ReceiverRegistrationStore {
	return &ReceiverRegistrationStore{ops: ops, sql: newStatements(ops, prefix)}
}

// the names of the Java enumerations, which the rows are written with
var (
	accessNames = map[transmitter.ReceiverAccess]string{transmitter.AccessNone: "NONE", transmitter.AccessRead: "READ", transmitter.AccessManage: "MANAGE"}
	methodNames = map[ssf.DeliveryMethod]string{ssf.Push: "PUSH", ssf.Poll: "POLL"}
)

func registrationJSON(registration *transmitter.ReceiverRegistration) (string, error) {
	members := map[string]any{"name": registration.Name, "audience": orEmpty(registration.Audience), "access": accessNames[registration.Access],
		"push_endpoint_patterns": orEmpty(registration.PushEndpointPatterns), "profile": registration.Profile.String(),
		"attributes": registration.Attributes}
	if registration.Attributes == nil {
		members["attributes"] = map[string]any{}
	}
	if registration.ClientID != "" {
		members["client_id"] = registration.ClientID
	}
	if registration.Description != "" {
		members["description"] = registration.Description
	}
	// a member that is missing means "whatever the transmitter offers"
	if registration.Events != nil {
		members["events"] = registration.Events
	}
	if registration.DeliveryMethods != nil {
		methods := make([]string, 0, len(registration.DeliveryMethods))
		for _, method := range registration.DeliveryMethods {
			methods = append(methods, methodNames[method])
		}
		members["delivery_methods"] = methods
	}
	if interval := registration.MinVerificationInterval; interval != nil {
		members["min_verification_interval"] = int64(*interval / time.Second)
	}
	if verify := registration.VerifyStreamAfterCreation; verify != nil {
		members["verify_stream_after_creation"] = *verify
	}
	if timeout := registration.InactivityTimeout; timeout != nil {
		members["inactivity_timeout"] = int64(*timeout / time.Second)
	}
	if registration.DefaultStreamStatus != "" {
		members["default_stream_status"] = string(registration.DefaultStreamStatus)
	}
	if registration.VerificationRegardlessOfStatus {
		members["verification_regardless_of_status"] = true
	}
	if registration.TracePropagation {
		members["trace_propagation"] = true
	}
	encoded, err := json.Marshal(members)
	return string(encoded), err
}

func orEmpty(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}

func registrationOf(row sqlcore.Row) (*transmitter.ReceiverRegistration, error) {
	stored := func(what string) error {
		return fmt.Errorf("a receiver registration is not stored as it should be: %s", what)
	}
	members, err := ssf.ParseClaims([]byte(row.String(0)))
	if err != nil || members == nil {
		return nil, stored("no JSON object")
	}
	registration := transmitter.NewReceiverRegistration(ssf.StringMember(members, "name"))
	registration.ClientID = ssf.StringMember(members, "client_id")
	registration.Description = ssf.StringMember(members, "description")
	registration.Audience = ssf.Strings(members["audience"])
	registration.PushEndpointPatterns = ssf.Strings(members["push_endpoint_patterns"])
	access, known := "", false
	for level, name := range accessNames {
		if access = ssf.StringMember(members, "access"); name == access {
			registration.Access, known = level, true
		}
	}
	if !known {
		return nil, stored("access " + access)
	}
	switch profile := ssf.StringMember(members, "profile"); profile {
	case ssf.ProfileSSF1_0.String():
	case ssf.ProfileSSECAEP.String():
		registration.Profile = ssf.ProfileSSECAEP
	default:
		return nil, stored("profile " + profile)
	}
	if seconds, ok := ssf.Int64(members["min_verification_interval"]); ok {
		registration.MinVerificationInterval = new(time.Duration(seconds) * time.Second)
	}
	if verify, ok := members["verify_stream_after_creation"].(bool); ok {
		registration.VerifyStreamAfterCreation = new(verify)
	}
	if seconds, ok := ssf.Int64(members["inactivity_timeout"]); ok {
		registration.InactivityTimeout = new(time.Duration(seconds) * time.Second)
	}
	if status, ok := members["default_stream_status"].(string); ok {
		registration.DefaultStreamStatus = ssf.StreamStateFrom(status)
	}
	registration.VerificationRegardlessOfStatus, _ = members["verification_regardless_of_status"].(bool)
	registration.TracePropagation, _ = members["trace_propagation"].(bool)
	if members["events"] != nil {
		registration.Events = orEmpty(ssf.Strings(members["events"]))
	}
	if members["delivery_methods"] != nil {
		registration.DeliveryMethods = []ssf.DeliveryMethod{}
		for _, named := range ssf.Strings(members["delivery_methods"]) {
			found := false
			for method, name := range methodNames {
				if name == named {
					registration.DeliveryMethods, found = append(registration.DeliveryMethods, method), true
				}
			}
			if !found {
				return nil, stored("delivery method " + named)
			}
		}
	}
	if attributes, ok := members["attributes"].(map[string]any); ok && len(attributes) > 0 {
		registration.Attributes = attributes
	}
	normalized, err := registration.Normalized()
	if err != nil {
		return nil, stored(err.Error())
	}
	return normalized, nil
}

func (s *ReceiverRegistrationStore) query(ctx context.Context, statement string, args ...any) ([]*transmitter.ReceiverRegistration, error) {
	rows, err := s.ops.Query(ctx, statement, -1, args...)
	if err != nil {
		return nil, err
	}
	registrations := make([]*transmitter.ReceiverRegistration, 0, len(rows))
	for _, row := range rows {
		registration, err := registrationOf(row)
		if err != nil {
			return nil, err
		}
		registrations = append(registrations, registration)
	}
	return registrations, nil
}

// FindByName implements transmitter.ReceiverRegistrationStore.
func (s *ReceiverRegistrationStore) FindByName(ctx context.Context, issuer, name string) (*transmitter.ReceiverRegistration, error) {
	registrations, err := s.query(ctx, s.sql.receiverSelectByName(), sqlcore.Key(issuer), sqlcore.Key(name))
	if err != nil || len(registrations) == 0 {
		return nil, err
	}
	return registrations[0], nil
}

// FindByClientID implements transmitter.ReceiverRegistrationStore.
func (s *ReceiverRegistrationStore) FindByClientID(ctx context.Context, issuer, clientID string) (*transmitter.ReceiverRegistration, error) {
	if clientID == "" {
		return nil, nil
	}
	registrations, err := s.query(ctx, s.sql.receiverSelectByClient(), sqlcore.Key(issuer), sqlcore.Key(clientID))
	if err != nil || len(registrations) == 0 {
		return nil, err
	}
	return registrations[0], nil
}

// FindAll implements transmitter.ReceiverRegistrationStore.
func (s *ReceiverRegistrationStore) FindAll(ctx context.Context, issuer string) ([]*transmitter.ReceiverRegistration, error) {
	return s.query(ctx, s.sql.receiverSelectAll(), sqlcore.Key(issuer))
}

// Save implements transmitter.ReceiverRegistrationStore.
func (s *ReceiverRegistrationStore) Save(ctx context.Context, issuer string, registration *transmitter.ReceiverRegistration) error {
	if strings.TrimSpace(issuer) == "" {
		return errors.New("issuer must not be empty")
	}
	kept, err := registration.Normalized()
	if err != nil {
		return err
	}
	issuerKey, nameKey := sqlcore.Key(issuer), sqlcore.Key(kept.Name)
	var clientKey any
	// taken reports the receiver that is the client already, "" if none is
	taken := func() (string, error) {
		other, err := s.FindByClientID(ctx, issuer, kept.ClientID)
		if err != nil || other == nil || other.Name == kept.Name {
			return "", err
		}
		return other.Name, nil
	}
	if kept.ClientID != "" {
		clientKey = sqlcore.Key(kept.ClientID)
		// a client is one receiver of a transmitter; the unique key of the table says so as
		// well, for two nodes that register at the same time
		other, err := taken()
		if err != nil {
			return err
		}
		if other != "" {
			return transmitter.ReceiverClientTaken(kept.ClientID, other)
		}
	}
	encoded, err := registrationJSON(kept)
	if err != nil {
		return err
	}
	update := func() (int64, error) {
		return s.ops.Update(ctx, s.sql.receiverUpdate(), clientKey, encoded, issuerKey, nameKey)
	}
	updated, err := update()
	if err != nil && !sqlcore.IsDuplicateKey(err) {
		return err
	}
	if err == nil {
		if updated > 0 {
			return nil
		}
		var inserted int64
		if inserted, err = s.ops.Update(ctx, s.sql.receiverInsert(), issuerKey, nameKey, issuer, kept.Name, clientKey, encoded); err == nil {
			if inserted == 0 {
				// another node registered the receiver meanwhile: this is the newer state. Or
				// the row is there and says the same, which go-sql-driver/mysql counts as no
				// row changed
				_, err = update()
			}
			return err
		}
		if !sqlcore.IsDuplicateKey(err) {
			return err
		}
	}
	// a duplicate: the client of another receiver, registered by another node at the same
	// moment, or the receiver itself
	if kept.ClientID != "" {
		other, lookup := taken()
		if lookup != nil {
			return lookup
		}
		if other != "" {
			return transmitter.ReceiverClientTaken(kept.ClientID, other)
		}
	}
	_, err = update()
	return err
}

// Delete implements transmitter.ReceiverRegistrationStore.
func (s *ReceiverRegistrationStore) Delete(ctx context.Context, issuer, name string) (bool, error) {
	deleted, err := s.ops.Update(ctx, s.sql.receiverDelete(), sqlcore.Key(issuer), sqlcore.Key(name))
	return deleted > 0, err
}
