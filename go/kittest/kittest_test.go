package kittest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vanami/accounts-sdk/go/kit"
)

// fault is a mistake a service makes; "" is a service that makes none.
type fault string

type orgState struct {
	data      bool
	plan      string
	planAt    time.Time
	off       bool
	deleted   bool
	purgeFrom time.Time
}

// example is a small service with everything a service needs, or one fault.
type example struct {
	orgs   map[string]*orgState
	seen   map[string]bool
	fault  fault
	broken bool
}

func (e *example) handler(secret string) http.Handler {
	if e.fault == "checks no signature" {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	}
	return kit.EventHandler(secret, func(_ context.Context, ev kit.Event) error {
		if !slices.Contains(kit.EventTypes, ev.Type) && e.fault == "refuses unknown types" {
			return errors.New("unknown type")
		}
		if e.seen[ev.ID] {
			return nil
		}
		if e.fault == "marks before it saves" {
			e.seen[ev.ID] = true
		}
		if e.broken {
			if e.fault == "hides a failure" {
				return nil
			}
			return errors.New("storage is down")
		}
		if err := e.apply(ev); err != nil {
			return err
		}
		e.seen[ev.ID] = true
		return nil
	})
}

func (e *example) apply(ev kit.Event) error {
	var d kit.SubscriptionData
	if err := json.Unmarshal(ev.Data, &d); err != nil {
		return err
	}
	o := e.orgs[d.AccountID]
	if o == nil {
		return nil
	}
	switch ev.Type {
	case kit.EventAccountDeleted:
		if e.fault == "keeps data of a deleted account" {
			return nil
		}
		o.deleted, o.purgeFrom = true, time.Now().Add(14*24*time.Hour)
		if e.fault == "deletes everyone" {
			for _, o := range e.orgs {
				o.purgeFrom = time.Now()
			}
		}
	case kit.EventProductExpired:
		if e.fault != "keeps data of an expired product" {
			o.purgeFrom = time.Now().Add(14 * 24 * time.Hour)
		}
	case kit.EventSubscriptionChanged:
		if ev.CreatedAt.Before(o.planAt) && e.fault != "takes late events" {
			return nil
		}
		if e.fault != "ignores being turned off" {
			o.off = d.Suspended()
		}
		if d.Suspended() && e.fault == "deletes when turned off" {
			o.data = false
		}
		o.plan, o.planAt = d.Plan, ev.CreatedAt
		if (d.Active() && (d.Entitled || e.fault != "forgets the free plan") || e.fault == "any plan event keeps the data") && !o.deleted && e.fault != "deletes in spite of a new plan" ||
			e.fault == "a late event undoes a deletion" {
			o.purgeFrom = time.Time{}
		}
	}
	return nil
}

func newExample(f fault) Service {
	e := &example{orgs: map[string]*orgState{}, seen: map[string]bool{}, fault: f}
	const secret = "s3cret"
	return Service{Product: "example", Secret: secret, Events: e.handler(secret),
		Seed:    func(_ testing.TB, o Org) { e.orgs[o.AccountID] = &orgState{data: true} },
		HasData: func(_ testing.TB, id string) bool { return e.orgs[id] != nil && e.orgs[id].data },
		Settle: func(_ testing.TB, at time.Time) {
			for _, o := range e.orgs {
				if !o.purgeFrom.IsZero() && !at.Before(o.purgeFrom) {
					o.data = false
				}
			}
		},
		Works: func(_ testing.TB, id string) bool { o := e.orgs[id]; return o != nil && o.data && !o.off },
		Plan:  func(_ testing.TB, id string) string { return e.orgs[id].plan },
		Break: func(testing.TB) func() { e.broken = true; return func() { e.broken = false } },
	}
}

func TestACorrectServicePasses(t *testing.T) { Run(t, newExample("")) }

// probe records a check's verdict instead of failing the test.
type probe struct {
	testing.TB
	failed string
}

func (p *probe) Helper()                   {}
func (p *probe) Errorf(f string, a ...any) { p.failed = fmt.Sprintf(f, a...) }
func (p *probe) Fatalf(f string, a ...any) { p.Errorf(f, a...); runtime.Goexit() }
func (p *probe) Fatal(a ...any)            { p.failed = fmt.Sprint(a...); runtime.Goexit() }
func (p *probe) Skip(...any)               { runtime.Goexit() }

func failing(t *testing.T, s Service) []string {
	var out []string
	for _, c := range checks {
		p := &probe{TB: t}
		done := make(chan struct{})
		go func() { defer close(done); c.run(p, newRunner(s)) }()
		<-done
		if p.failed != "" {
			out = append(out, c.name)
		}
	}
	return out
}

// Every fault is found, by the check that is about it and no other.
func TestEveryFaultIsFound(t *testing.T) {
	for f, want := range map[fault][]string{
		"checks no signature":              nil, // handles nothing: see below
		"refuses unknown types":            {"answers-every-event"},
		"keeps data of a deleted account":  {"deletes-when-the-account-is-deleted", "a-late-event-does-not-undo-a-deletion"},
		"deletes everyone":                 {"deletes-when-the-account-is-deleted"},
		"a late event undoes a deletion":   {"a-late-event-does-not-undo-a-deletion", "an-ended-plan-does-not-undo-the-expiry"},
		"keeps data of an expired product": {"deletes-when-the-product-expires", "an-ended-plan-does-not-undo-the-expiry"},
		"any plan event keeps the data":    {"an-ended-plan-does-not-undo-the-expiry"},
		"deletes in spite of a new plan":   {"a-new-plan-keeps-the-data", "turned-on-again-keeps-the-data"},
		"forgets the free plan":            {"turned-on-again-keeps-the-data"},
		"ignores being turned off":         {"stops-while-turned-off"},
		"deletes when turned off":          {"stops-while-turned-off"},
		"takes late events":                {"keeps-the-newest-plan"},
		"marks before it saves":            {"takes-a-failed-event-again"},
		"hides a failure":                  {"takes-a-failed-event-again"},
	} {
		got := failing(t, newExample(f))
		if f == "checks no signature" {
			if !slices.Contains(got, "refuses-forged-events") {
				t.Errorf("%s: found by %v", f, got)
			}
			continue
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: found by %v, want %v", f, got, want)
		}
	}
	if got := failing(t, newExample("")); got != nil {
		t.Errorf("a correct service fails %v", got)
	}
}

func TestNothingIsLeftOutSilently(t *testing.T) {
	if p := Problems(newExample("")); p != nil {
		t.Fatalf("complete: %v", p)
	}
	s := newExample("")
	s.Works = nil
	if p := Problems(s); len(p) != 1 || !strings.Contains(p[0], "stops-while-turned-off needs Works") {
		t.Fatalf("a missing hook: %v", p)
	}
	s.Without = map[string]string{"stops-while-turned-off": " "}
	if p := Problems(s); len(p) != 1 || !strings.Contains(p[0], "without a reason") {
		t.Fatalf("no reason: %v", p)
	}
	s.Without = map[string]string{"stops-while-turned-off": "nothing runs without a signed-in person"}
	if p := Problems(s); p != nil {
		t.Fatalf("with a reason: %v", p)
	}
	s.Without["nope"] = "x"
	if p := Problems(s); len(p) != 1 || !strings.Contains(p[0], `"nope"`) {
		t.Fatalf("an unknown check: %v", p)
	}
}
