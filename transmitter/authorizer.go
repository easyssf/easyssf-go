package transmitter

import (
	"context"
	"strings"
)

// Operation is what whoever operates a transmitter does with it, as opposed to what a
// receiver does with its own stream: an action on a kind of thing, stream:delete, which is
// asked of an Authorizer before it is done (SsfTransmitterOperation in Java). The value is
// what a permission or an authority of an application is made of.
type Operation string

const (
	// OperationStreamRead: looking at streams, all of a transmitter or one.
	OperationStreamRead Operation = "stream:read"
	// OperationStreamStatus: pausing, disabling or enabling a stream (SSF 1.0, section 8.1.2).
	OperationStreamStatus Operation = "stream:status"
	// OperationStreamDelete: deleting a stream.
	OperationStreamDelete Operation = "stream:delete"
	// OperationStreamVerify: sending a verification event its receiver did not ask for (SSF
	// 1.0, section 8.1.4.1).
	OperationStreamVerify Operation = "stream:verify"
	// OperationStreamExpire: pausing, disabling or deleting the streams whose receiver was
	// not seen for the inactivity timeout, ahead of the transmitter doing so by itself.
	OperationStreamExpire Operation = "stream:expire"
	// OperationOutboxRead: looking at the outbox, counts and entries.
	OperationOutboxRead Operation = "outbox:read"
	// OperationOutboxRetry: queueing entries anew that were given up or delivered.
	OperationOutboxRetry Operation = "outbox:retry"
	// OperationOutboxDelete: removing entries of the outbox for good.
	OperationOutboxDelete Operation = "outbox:delete"
)

// Operations are the operations there are.
func Operations() []Operation {
	return []Operation{OperationStreamRead, OperationStreamStatus, OperationStreamDelete, OperationStreamVerify, OperationStreamExpire,
		OperationOutboxRead, OperationOutboxRetry, OperationOutboxDelete}
}

// Resource is the kind of thing the operation is about: stream or outbox.
func (o Operation) Resource() string {
	resource, _, _ := strings.Cut(string(o), ":")
	return resource
}

// Action is what is done with it: read, delete, ...
func (o Operation) Action() string {
	_, action, _ := strings.Cut(string(o), ":")
	return action
}

// IsRead reports whether the operation changes nothing.
func (o Operation) IsRead() bool { return o.Action() == "read" }

// OperationContext is what an operation is done to. A member is "" where the operation is
// about more than one of its kind: looking at all streams of a transmitter names no receiver
// and no stream.
type OperationContext struct {
	// Issuer is the issuer of the transmitter, which is the tenant where an application has
	// several.
	Issuer string
	// Receiver is the name of the receiver the stream or the entry belongs to.
	Receiver string
	// StreamID is the identifier of the stream.
	StreamID string
}

// Authorizer says whether whoever calls may do an operation on a transmitter: asked by what
// the application operates a transmitter with, the methods of StreamService that name no
// receiver and OutboxAdministration, before anything is done or returned
// (SsfTransmitterAuthorizer in Java). It is not asked for what a receiver does with its own
// stream, which its ReceiverAuthenticator decides, nor for what a transmitter does by itself.
//
// The caller is in the context, where an application keeps who calls: a handler of an
// administration console puts its user there, and the authorizer maps the operation to what
// the application checks. It returns nil if the caller may, and an error if not: an
// *AccessDeniedError, or what the application answers its other checks with.
//
// Without an authorizer everything is allowed: an application that calls the administration
// from its own code only needs no check. With one, what the application does by itself, a job
// that tidies up for instance, runs with AsSystem.
type Authorizer func(ctx context.Context, operation Operation, of OperationContext) error

// AccessDeniedError says that the caller may not do an operation on a transmitter
// (SsfAccessDeniedException in Java). Found with errors.As.
type AccessDeniedError struct {
	// Operation is the operation that was refused.
	Operation Operation
	// Message says why.
	Message string
}

// Error implements error.
func (e *AccessDeniedError) Error() string {
	if e.Message == "" {
		return "not allowed: " + string(e.Operation)
	}
	return e.Message
}

type systemCaller struct{}

// AsSystem is a context for something the application does itself and not for a caller: a job
// that tidies up, a listener of the application. No Authorizer is asked for what is done with
// it. Where Java marks the thread, Go marks the context: what is handed to another goroutine
// with this context is the application's as well.
func AsSystem(ctx context.Context) context.Context {
	return context.WithValue(ctx, systemCaller{}, true)
}

// IsSystem reports whether a context is one of AsSystem.
func IsSystem(ctx context.Context) bool {
	system, _ := ctx.Value(systemCaller{}).(bool)
	return system
}

// check asks the authorizer, unless there is none or the application itself calls.
func (a Authorizer) check(ctx context.Context, operation Operation, of OperationContext) error {
	if a == nil || IsSystem(ctx) {
		return nil
	}
	return a(ctx, operation, of)
}
