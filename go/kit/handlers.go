package kit

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// Version is this SDK's; the kit shows it for each service.
const Version = "0.7.0"

// OutcomeHeader tells the kit what became of a delivered event: "handled",
// "ignored" with the service's reason, or "unknown" for a type this SDK does
// not know. SDKHeader names the SDK and its version.
const (
	OutcomeHeader = "Kit-Event-Outcome"
	SDKHeader     = "Kit-SDK"
)

// EventFunc handles one event. An error makes the kit deliver it again.
type EventFunc func(ctx context.Context, ev Event) error

// Reaction is what a service does about a type of event: On or Ignore.
type Reaction struct {
	fn  EventFunc
	why string
}

// On handles the event.
func On(fn EventFunc) Reaction { return Reaction{fn: fn} }

// Ignore says the service needs nothing done, and why. The kit's staff pages
// show the reason.
func Ignore(why string) Reaction { return Reaction{why: strings.TrimSpace(why)} }

// Handlers is what a service does about every event the kit sends. Each one
// is decided: a field left out is an error in NewEvents, so no event is
// dropped without anyone noticing, also when a new SDK adds one.
type Handlers struct {
	AccountCreated           Reaction
	MemberAdded              Reaction
	MemberRoleChanged        Reaction
	MemberProductRoleChanged Reaction
	MemberRemoved            Reaction
	SubscriptionChanged      Reaction
	ProductExpired           Reaction
	AccountDeleted           Reaction
	UserUpdated              Reaction
}

// Events hands the kit's events to a service's Handlers.
type Events struct{ by map[string]Reaction }

// NewEvents checks that every event has a reaction.
func NewEvents(h Handlers) (*Events, error) {
	by := map[string]Reaction{
		EventAccountCreated: h.AccountCreated, EventMemberAdded: h.MemberAdded, EventMemberRoleChanged: h.MemberRoleChanged,
		EventMemberProductRoleChanged: h.MemberProductRoleChanged, EventMemberRemoved: h.MemberRemoved,
		EventSubscriptionChanged: h.SubscriptionChanged, EventProductExpired: h.ProductExpired, EventAccountDeleted: h.AccountDeleted,
		EventUserUpdated: h.UserUpdated,
	}
	var errs []error
	for _, typ := range EventTypes {
		if r := by[typ]; r.fn == nil && r.why == "" {
			errs = append(errs, fmt.Errorf("kit: %s has no reaction: use kit.On, or kit.Ignore with the reason", typ))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return &Events{by: by}, nil
}

// Apply runs the event's reaction; the outcome belongs in OutcomeHeader. For
// a service that receives events outside net/http; Handler does it all.
func (e *Events) Apply(ctx context.Context, ev Event) (outcome string, err error) {
	r, ok := e.by[ev.Type]
	switch {
	case !ok:
		return "unknown", nil
	case r.fn == nil:
		return "ignored; why=" + url.QueryEscape(r.why), nil
	}
	return "handled", r.fn(ctx, ev)
}

// Handler is EventHandler for all of the service's reactions.
func (e *Events) Handler(secret string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(SDKHeader, "go/"+Version)
		EventHandler(secret, func(ctx context.Context, ev Event) error {
			outcome, err := e.Apply(ctx, ev)
			if err == nil {
				w.Header().Set(OutcomeHeader, outcome)
			}
			return err
		}).ServeHTTP(w, r)
	})
}
