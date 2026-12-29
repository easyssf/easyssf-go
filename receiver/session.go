package receiver

import (
	"context"
	"fmt"
	"log/slog"
	"strings"

	"github.com/easyssf/easyssf-go/ssf"
	"github.com/easyssf/easyssf-go/ssf/eventtypes"
	"github.com/easyssf/easyssf-go/ssf/scim"
)

// Session termination: ending the local sessions of the subject of an event, for applications
// whose sessions are not access tokens (an OIDC client with a session cookie, say), and matching
// the subject of an event with the claims of a logged-in user; a port of session.rs of the Rust
// port and of org.easyssf.receiver.session.

// SessionTerminator terminates the local sessions of a subject. Implement it over the session
// store of the application; SubjectMatchesWithin tells which sessions belong to the subject.
type SessionTerminator interface {
	// TerminateSessions terminates the sessions that belong to the given subject among those of
	// users of the given issuers: the session with the subject's session identifier if it has
	// one, otherwise all sessions of its user. Returns the number of terminated sessions.
	//
	// issuers are the issuers the transmitter of the event is responsible for
	// (Context.SubjectIssuers). Where sessions of users of several issuers exist, of several
	// identity providers or tenants, only sessions of these issuers may be terminated: a subject
	// that names no issuer, an email address or a session identifier for instance, otherwise
	// ends the sessions of a user of another issuer as well. SubjectMatchesWithin matches within
	// issuers.
	TerminateSessions(ctx context.Context, subject *ssf.Subject, issuers []string) (int, error)
}

// AuthenticationRequirer is a SessionTerminator that can take the login out of a session without
// ending it. A terminator that does not implement it ends the sessions instead, which is the
// safe answer of one that cannot: nobody stays logged in who should not.
type AuthenticationRequirer interface {
	// RequireAuthentication makes the users of the sessions that belong to the given subject log
	// in again, without ending their sessions: the session with the subject's session identifier
	// if it has one, otherwise all sessions of its user, among those of users of the given
	// issuers. What a session holds besides the login stays, a cart or a form that was begun;
	// the next request finds nobody logged in. Returns the number of sessions whose user has to
	// log in again.
	RequireAuthentication(ctx context.Context, subject *ssf.Subject, issuers []string) (int, error)
}

// SessionTerminatorFunc is a SessionTerminator written as a function.
type SessionTerminatorFunc func(ctx context.Context, subject *ssf.Subject, issuers []string) (int, error)

// TerminateSessions implements SessionTerminator.
func (f SessionTerminatorFunc) TerminateSessions(ctx context.Context, subject *ssf.Subject, issuers []string) (int, error) {
	return f(ctx, subject, issuers)
}

// DefaultSessionTerminationUserEventTypes are the event types that terminate all sessions of
// their subject's user by default: CaepCredentialChange.
var DefaultSessionTerminationUserEventTypes = []string{"CaepCredentialChange"}

// SessionTerminationOptions say which event types do what to the local sessions. An event type
// is an alias or a URI; a type that is named for nothing does nothing.
type SessionTerminationOptions struct {
	// SessionEventTypes end the session their subject names, or all sessions of its user if it
	// names none.
	SessionEventTypes []string
	// UserEventTypes end all sessions of the user their subject names, and the session it names
	// besides.
	UserEventTypes []string
	// ReauthenticationEventTypes make the user of the session their subject names log in again,
	// or of all sessions of its user if it names none, without ending the sessions, see
	// AuthenticationRequirer.
	ReauthenticationEventTypes []string
	// LoggedEventTypes are logged with their subject and change nothing: to see what a
	// transmitter sends before acting on it.
	LoggedEventTypes []string
	// Log is where the handler says what it did; a nil logger discards.
	Log *slog.Logger
}

// DefaultSessionTerminationOptions are DefaultSessionEventTypes as session events and
// DefaultSessionTerminationUserEventTypes as user events.
func DefaultSessionTerminationOptions() SessionTerminationOptions {
	return SessionTerminationOptions{SessionEventTypes: DefaultSessionEventTypes, UserEventTypes: DefaultSessionTerminationUserEventTypes}
}

// SessionTerminationHandler terminates local sessions in reaction to security events.
//
// Session events (by default CAEP session-revoked) terminate the session named by the event, or
// all sessions of its user if it names no session. User events (by default CAEP
// credential-change) terminate all sessions of the user; if the event names a session as well,
// that session is ended first and by itself, so that it is ended whether or not the receiver
// finds the user of the event in it, and it is all there is to end for an event that names no
// user: the SessionTerminator is called twice for such an event. Reauthentication events take the
// login out of the sessions and keep them (AuthenticationRequirer), and logged events are only
// logged.
//
// Only sessions of users of the issuers the transmitter is responsible for are terminated
// (Context.SubjectIssuers): an event whose subject names another issuer is ignored, and the
// SessionTerminator is given the issuers for the subjects that name none.
type SessionTerminationHandler struct {
	terminator                 SessionTerminator
	sessionEventTypes          []string
	userEventTypes             []string
	reauthenticationEventTypes []string
	loggedEventTypes           []string
	log                        *slog.Logger
}

// NewSessionTerminationHandler is a handler for the given event types (alias or URI):
// sessionEventTypes (DefaultSessionEventTypes if nil) and userEventTypes
// (DefaultSessionTerminationUserEventTypes if nil). NewSessionTerminationHandlerWith has the
// event types that ask for a new login and those that are only logged as well.
func NewSessionTerminationHandler(terminator SessionTerminator, sessionEventTypes, userEventTypes []string, log *slog.Logger) *SessionTerminationHandler {
	if sessionEventTypes == nil {
		sessionEventTypes = DefaultSessionEventTypes
	}
	if userEventTypes == nil {
		userEventTypes = DefaultSessionTerminationUserEventTypes
	}
	return NewSessionTerminationHandlerWith(terminator, SessionTerminationOptions{SessionEventTypes: sessionEventTypes, UserEventTypes: userEventTypes, Log: log})
}

// NewSessionTerminationHandlerWith is a handler that does to the sessions what options say, and
// nothing for an event type they do not name.
func NewSessionTerminationHandlerWith(terminator SessionTerminator, options SessionTerminationOptions) *SessionTerminationHandler {
	return &SessionTerminationHandler{terminator: terminator, sessionEventTypes: resolveAll(options.SessionEventTypes),
		userEventTypes: resolveAll(options.UserEventTypes), reauthenticationEventTypes: resolveAll(options.ReauthenticationEventTypes),
		loggedEventTypes: resolveAll(options.LoggedEventTypes), log: orDiscard(options.Log)}
}

// Handle implements Handler.
func (h *SessionTerminationHandler) Handle(ctx context.Context, event *Context) error {
	for _, eventType := range h.sessionEventTypes {
		// an event type of both lists ends the session it names and the sessions of the user,
		// both below
		if !containsString(h.userEventTypes, eventType) && event.HasEvent(eventType) {
			if err := h.apply(ctx, event, eventType, event.SubjectFor(eventType), false); err != nil {
				return err
			}
		}
	}
	for _, eventType := range h.userEventTypes {
		if !event.HasEvent(eventType) {
			continue
		}
		subject := event.SubjectFor(eventType)
		// the session the event names first, by itself: it is ended whether or not the receiver
		// finds the user of the event in it, and it is all there is to end for an event that
		// names no user
		if subject.Session() != nil {
			if err := h.apply(ctx, event, eventType, subject, false); err != nil {
				return err
			}
		}
		if subject.HasUser() || subject.Session() == nil {
			if err := h.apply(ctx, event, eventType, subject.WithoutSession(), false); err != nil {
				return err
			}
		}
	}
	for _, eventType := range h.reauthenticationEventTypes {
		if event.HasEvent(eventType) {
			if err := h.apply(ctx, event, eventType, event.SubjectFor(eventType), true); err != nil {
				return err
			}
		}
	}
	for _, eventType := range h.loggedEventTypes {
		if event.HasEvent(eventType) {
			h.log.Info("event logged, no session was ended", "event", eventtypes.AliasOf(eventType), "jti", event.EventToken().JTI(),
				"subject", describeSubject(event.SubjectFor(eventType)))
		}
	}
	return nil
}

func (h *SessionTerminationHandler) apply(ctx context.Context, event *Context, eventType string, subject *ssf.Subject, reauthenticate bool) error {
	alias := eventtypes.AliasOf(eventType)
	if subject.IsEmpty() {
		h.log.Warn("event has no subject that identifies a session or user, no sessions were terminated",
			"event", alias, "jti", event.EventToken().JTI())
		return nil
	}
	if issuer := issuerOf(subject); issuer != "" && !event.IsSubjectIssuer(issuer) {
		// the signature of the SET proves who sent it, not that the sender is responsible for
		// the subject
		h.log.Warn("event names a subject of an issuer the transmitter is not responsible for, no sessions were terminated",
			"event", alias, "jti", event.EventToken().JTI(), "issuer", issuer, "transmitter", event.EventToken().Issuer())
		return nil
	}
	if requirer, ok := h.terminator.(AuthenticationRequirer); ok && reauthenticate {
		sessions, err := requirer.RequireAuthentication(ctx, subject, event.SubjectIssuers())
		if err != nil {
			return err
		}
		h.log.Info("session(s) have to log in again", "event", alias, "sessions", sessions, "subject", describeSubject(subject))
		return nil
	}
	terminated, err := h.terminator.TerminateSessions(ctx, subject, event.SubjectIssuers())
	if err != nil {
		return err
	}
	h.log.Info("terminated session(s)", "event", alias, "terminated", terminated, "subject", describeSubject(subject))
	return nil
}

// issuerOf is the issuer the subject names: the one of its session or, as a session belongs to
// its user, of the user; "" if it names none.
func issuerOf(subject *ssf.Subject) string {
	if session := subject.Session(); session != nil && session.Issuer() != "" {
		return session.Issuer()
	}
	return subject.Issuer()
}

func describeSubject(subject *ssf.Subject) string {
	if sessionID := subject.SessionID(); sessionID != "" {
		return "session " + sessionID
	}
	if user := subject.UserIdentifier(); user != nil {
		if value := user.Value(); value != "" {
			return "user " + value
		}
		return "user " + user.Format()
	}
	return "session or subject " + subject.OpaqueID()
}

// DefaultScimAttributeClaims are the attributes of a scim subject and the claims they are
// compared with by default: externalId and id with sub, userName with preferred_username.
var DefaultScimAttributeClaims = [][2]string{{"externalId", "sub"}, {"id", "sub"}, {"userName", "preferred_username"}}

// SubjectMatches decides whether the subject of a security event refers to a user or session
// that is described by claims, typically the claims of the ID token the user logged in with: sid
// for a session, iss and sub, email or phone_number for a user. name is the name of the user,
// compared with the subject of the event if the claims have no sub; "" for none.
//
// An iss_sub identifier names the user at an issuer, so both have to match: claims without an
// iss never match such a subject. A session is matched by its sid and, if the event names the
// issuer of the session or of its user, by that issuer as well.
//
// A scim identifier (RFC 9967) names a resource of a SCIM service provider, whose identifiers an
// OpenID Provider may or may not share; it is matched with the DefaultScimAttributeClaims, see
// SubjectMatchesWith.
//
// Most identifiers name no issuer: an email address, a phone number, a session or opaque
// identifier and a SCIM resource match a user of any issuer. Where users of several issuers log
// in, use SubjectMatchesWithin with the issuers the transmitter of the event is responsible for.
func SubjectMatches(subject *ssf.Subject, claims ssf.Claims, name string) bool {
	return SubjectMatchesWith(subject, claims, name, DefaultScimAttributeClaims)
}

// SubjectMatchesWith is SubjectMatches with the attributes of a scim subject (RFC 9967) and the
// claim each is compared with, for example externalId with sub; the subject matches if any pair
// does. A SCIM attribute that is multi-valued, such as emails, matches if any of its values (the
// value of each entry) does. Values compared with the email claim match ignoring case, all
// others exactly.
func SubjectMatchesWith(subject *ssf.Subject, claims ssf.Claims, name string, scimAttributeClaims [][2]string) bool {
	return SubjectMatchesWithin(subject, claims, name, scimAttributeClaims, nil)
}

// SubjectMatchesWithin is SubjectMatchesWith within the issuers the transmitter of the event is
// responsible for (Context.SubjectIssuers, what a SessionTerminator is given): the subject only
// matches claims whose iss is one of them, so claims without an iss never match. nil issuers
// match whatever the issuer; an empty, non-nil slice matches nothing. scimAttributeClaims are
// the DefaultScimAttributeClaims if nil.
func SubjectMatchesWithin(subject *ssf.Subject, claims ssf.Claims, name string, scimAttributeClaims [][2]string, issuers []string) bool {
	if scimAttributeClaims == nil {
		scimAttributeClaims = DefaultScimAttributeClaims
	}
	if issuers != nil {
		if issuer := claimString(claims, "iss"); issuer == "" || !containsString(issuers, issuer) {
			return false
		}
	}
	sessionID := claimString(claims, "sid")
	userSubject := claimString(claims, "sub")
	if userSubject == "" {
		userSubject = name
	}
	if session := subject.Session(); session != nil {
		if session.Value() == "" || session.Value() != sessionID {
			return false
		}
		// the session belongs to the issuer the event names, in the session identifier or the
		// user it belongs to; session identifiers are not unique across issuers
		issuer := session.Issuer()
		if issuer == "" && subject.User() != nil {
			issuer = subject.User().Issuer()
		}
		return issuer == "" || issuer == claimString(claims, "iss")
	}
	if user := subject.UserIdentifier(); user != nil {
		return matchesUser(user, claims, userSubject, scimAttributeClaims)
	}
	if opaqueID := subject.OpaqueID(); opaqueID != "" {
		// an opaque identifier does not tell whether it names a session or a user
		return opaqueID == sessionID || opaqueID == userSubject
	}
	return false
}

func matchesUser(user *ssf.SubjectIdentifier, claims ssf.Claims, userSubject string, scimAttributeClaims [][2]string) bool {
	value := user.Value()
	switch user.Format() {
	case ssf.FormatIssSub:
		return value != "" && value == userSubject && user.Issuer() != "" && user.Issuer() == claimString(claims, "iss")
	case ssf.FormatEmail:
		return value != "" && strings.EqualFold(value, claimString(claims, "email"))
	case ssf.FormatOpaque:
		return value != "" && value == userSubject
	case ssf.FormatAliases:
		for _, alias := range user.Aliases() {
			if matchesUser(alias, claims, userSubject, scimAttributeClaims) {
				return true
			}
		}
		return false
	case ssf.FormatSCIM:
		resource := scim.SubjectFromIdentifier(user)
		return resource != nil && matchesScimResource(resource, claims, userSubject, scimAttributeClaims)
	}
	// phone_number, account, did, uri and unknown formats: a claim of the same name
	return value != "" && value == claimString(claims, user.Format())
}

func matchesScimResource(resource *scim.Subject, claims ssf.Claims, userSubject string, scimAttributeClaims [][2]string) bool {
	for _, pair := range scimAttributeClaims {
		attribute, claimName := pair[0], pair[1]
		claimValue := claimString(claims, claimName)
		if claimName == "sub" {
			claimValue = userSubject
		}
		if claimValue == "" {
			continue
		}
		for _, value := range scimAttributeValues(resource, attribute) {
			if (claimName == "email" && strings.EqualFold(value, claimValue)) || value == claimValue {
				return true
			}
		}
	}
	return false
}

// scimAttributeValues are the values of an attribute of a SCIM resource: the string of a
// single-valued attribute, the id resolved from the uri if the resource has no id attribute, or
// the strings and the value members of a multi-valued attribute such as emails.
func scimAttributeValues(resource *scim.Subject, attribute string) []string {
	if attribute == "id" {
		if id := resource.ID(); id != "" {
			return []string{id}
		}
		return nil
	}
	switch value := resource.Claims()[attribute].(type) {
	case string:
		if strings.TrimSpace(value) != "" {
			return []string{value}
		}
	case []any:
		var values []string
		for _, element := range value {
			switch e := element.(type) {
			case string:
				if strings.TrimSpace(e) != "" {
					values = append(values, e)
				}
			case map[string]any:
				if v := ssf.StringMember(e, "value"); v != "" {
					values = append(values, v)
				}
			}
		}
		return values
	}
	return nil
}

// claimString is a claim as text: a string as it is, nil as "", anything else rendered, so that
// a numeric sub still compares.
func claimString(claims ssf.Claims, name string) string {
	switch v := claims[name].(type) {
	case nil:
		return ""
	case string:
		return v
	default:
		return fmt.Sprint(v)
	}
}
