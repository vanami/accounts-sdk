// Package kittest is the test every service that uses Vanami accounts runs
// in its own CI. It delivers events signed as the kit signs them to the
// service's real handler, and checks what became of the service's data, not
// what the service answered.
//
//	func TestKit(t *testing.T) {
//		kittest.Run(t, kittest.Service{Product: "mail", Secret: secret, Events: handler, Seed: ..., ...})
//	}
//
// A check the service has no use for is named in Without, with the reason.
// One it neither supports nor names there fails, so a new check in a new SDK
// is decided on and not missed.
package kittest

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vanami/accounts-sdk/go/kit"
)

// Org is an organisation in the kit with its owner.
type Org struct{ AccountID, UserID, Email string }

// Service is the service under test. Hooks look at and act on its real
// storage and code.
type Service struct {
	Product string       // its product key in the kit
	Secret  string       // the secret Events checks signatures with
	Events  http.Handler // what answers at the manifest's webhooks URL

	// Seed makes the service hold data for the organisation, as after its
	// owner has worked in it.
	Seed func(t testing.TB, o Org)
	// HasData: does the service still hold any of it?
	HasData func(t testing.TB, accountID string) bool
	// Settle runs what the service does later (queued jobs, deletions with a
	// grace period) as if the time were at.
	Settle func(t testing.TB, at time.Time)
	// Works does something for the organisation that needs no signed-in
	// person, with an API key or as background work, and answers whether
	// the service did it.
	Works func(t testing.TB, accountID string) bool
	// Plan is the plan the service keeps for the organisation.
	Plan func(t testing.TB, accountID string) string
	// Break makes the service's storage fail until restore is called.
	Break func(t testing.TB) (restore func())

	// Plans are two of the service's plan keys ("pro" and "business" when
	// empty), and Entitlements what they carry, for a service that reads them.
	Plans        [2]string
	Entitlements map[string]any

	// Without: checks the service has no use for, and why.
	Without map[string]string
}

type check struct {
	name  string
	needs func(s Service) map[string]bool // hook → is it there
	run   func(t testing.TB, r *runner)
}

func hooks(names ...string) func(Service) map[string]bool {
	return func(s Service) map[string]bool {
		all := map[string]bool{"Seed": s.Seed != nil, "HasData": s.HasData != nil, "Settle": s.Settle != nil,
			"Works": s.Works != nil, "Plan": s.Plan != nil, "Break": s.Break != nil}
		out := map[string]bool{}
		for _, n := range names {
			out[n] = all[n]
		}
		return out
	}
}

// later is past any grace period a service may have for deleting.
const later = 400 * 24 * time.Hour

var checks = []check{
	{"refuses-forged-events", hooks(), forged},
	{"answers-every-event", hooks(), everyType},
	{"deletes-when-the-account-is-deleted", hooks("Seed", "HasData", "Settle"), deleted},
	{"a-late-event-does-not-undo-a-deletion", hooks("Seed", "HasData", "Settle"), deletedStays},
	{"deletes-when-the-product-expires", hooks("Seed", "HasData", "Settle"), expired},
	{"an-ended-plan-does-not-undo-the-expiry", hooks("Seed", "HasData", "Settle"), expiredStays},
	{"a-new-plan-keeps-the-data", hooks("Seed", "HasData", "Settle"), renewed},
	{"turned-on-again-keeps-the-data", hooks("Seed", "HasData", "Settle"), turnedOn},
	{"stops-while-turned-off", hooks("Seed", "HasData", "Works"), suspended},
	{"keeps-the-newest-plan", hooks("Seed", "Plan"), newestPlan},
	{"takes-a-failed-event-again", hooks("Seed", "Plan", "Break"), retried},
}

// Checks are the names of the checks.
func Checks() []string {
	var out []string
	for _, c := range checks {
		out = append(out, c.name)
	}
	return out
}

// Run runs every check as a subtest.
func Run(t *testing.T, s Service) {
	t.Helper()
	for _, p := range Problems(s) {
		t.Error("kittest: " + p)
	}
	for _, c := range checks {
		if s.Without[c.name] != "" || missing(c, s) != nil || s.Events == nil {
			continue
		}
		t.Run(c.name, func(t *testing.T) { c.run(t, newRunner(s)) })
	}
}

// Problems are what stops a Service from being fully tested.
func Problems(s Service) []string {
	var out []string
	if s.Product == "" || s.Secret == "" || s.Events == nil {
		out = append(out, "Product, Secret and Events are required")
	}
	for _, c := range checks {
		why, left := s.Without[c.name]
		if left && strings.TrimSpace(why) == "" {
			out = append(out, fmt.Sprintf("%s is left out without a reason", c.name))
		}
		if m := missing(c, s); !left && m != nil {
			out = append(out, fmt.Sprintf("%s needs %s, or a reason in Without", c.name, strings.Join(m, ", ")))
		}
	}
	for name := range s.Without {
		if !slices.Contains(Checks(), name) {
			out = append(out, fmt.Sprintf("Without names %q, which is no check", name))
		}
	}
	slices.Sort(out)
	return out
}

func missing(c check, s Service) []string {
	var out []string
	for hook, there := range c.needs(s) {
		if !there {
			out = append(out, hook)
		}
	}
	slices.Sort(out)
	return out
}

type runner struct{ s Service }

func newRunner(s Service) *runner {
	if s.Plans == [2]string{} {
		s.Plans = [2]string{"pro", "business"}
	}
	return &runner{s}
}

func id() string {
	var b [16]byte
	rand.Read(b[:]) //nolint:errcheck // never fails
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func (r *runner) org(t testing.TB) Org {
	t.Helper()
	o := Org{AccountID: id(), UserID: id()}
	o.Email = "owner-" + o.UserID[:8] + "@example.com"
	return o
}

func (r *runner) seeded(t testing.TB) Org {
	t.Helper()
	o := r.org(t)
	r.s.Seed(t, o)
	if r.s.HasData != nil && !r.s.HasData(t, o.AccountID) {
		t.Fatal("Seed left nothing that HasData sees, so the checks would prove nothing")
	}
	return o
}

// Sign answers the Kit-Signature header for body, as the kit makes it.
func Sign(secret string, at time.Time, body []byte) string {
	ts := fmt.Sprint(at.Unix())
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts + "."))
	mac.Write(body)
	return "t=" + ts + ",v1=" + hex.EncodeToString(mac.Sum(nil))
}

func event(product, typ string, at time.Time, data any) kit.Event {
	raw, _ := json.Marshal(data) //nolint:errcheck // maps of plain values
	return kit.Event{ID: id(), Type: typ, Product: product, CreatedAt: at, Data: raw}
}

func (r *runner) post(ev kit.Event, secret string, signedAt time.Time) int {
	body, _ := json.Marshal(ev) //nolint:errcheck
	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(kit.SignatureHeader, Sign(secret, signedAt, body))
	w := httptest.NewRecorder()
	r.s.Events.ServeHTTP(w, req)
	return w.Code
}

func (r *runner) deliver(t testing.TB, ev kit.Event) {
	t.Helper()
	if code := r.post(ev, r.s.Secret, time.Now()); code/100 != 2 {
		t.Fatalf("%s was answered %d: the kit would deliver it again and again", ev.Type, code)
	}
}

func (r *runner) deletedEvent(o Org, at time.Time) kit.Event {
	return event(r.s.Product, kit.EventAccountDeleted, at, map[string]any{"account_id": o.AccountID})
}

func (r *runner) expiredEvent(o Org, at time.Time) kit.Event {
	return event(r.s.Product, kit.EventProductExpired, at,
		map[string]any{"account_id": o.AccountID, "product": r.s.Product, "lapsed_since": at.Add(-90 * 24 * time.Hour)})
}

func (r *runner) planEvent(o Org, at time.Time, plan, status string, entitled bool) kit.Event {
	// The kit sends the free plan's entitlements also with "canceled" and
	// "suspended", so they are not what tells whether the account is active.
	entitlements := r.s.Entitlements
	if entitlements == nil {
		entitlements = map[string]any{}
	}
	return event(r.s.Product, kit.EventSubscriptionChanged, at, map[string]any{"account_id": o.AccountID, "product": r.s.Product,
		"plan": plan, "status": status, "entitled": entitled, "entitlements": entitlements, "cancel_at_period_end": false})
}

func (r *runner) gone(t testing.TB, o Org, after string) {
	t.Helper()
	r.s.Settle(t, time.Now().Add(later))
	if r.s.HasData(t, o.AccountID) {
		t.Fatalf("the organisation's data is still there after %s", after)
	}
}

func forged(t testing.TB, r *runner) {
	o, now := r.org(t), time.Now()
	for name, code := range map[string]int{
		"another secret":          r.post(r.deletedEvent(o, now), r.s.Secret+"x", now),
		"a signature from 1h ago": r.post(r.deletedEvent(o, now), r.s.Secret, now.Add(-time.Hour)),
	} {
		if code/100 != 4 {
			t.Errorf("an event with %s was answered %d, not refused", name, code)
		}
	}
}

func everyType(t testing.TB, r *runner) {
	o, now := r.org(t), time.Now()
	if r.s.Seed != nil {
		o = r.seeded(t)
	}
	member := map[string]any{"account_id": o.AccountID, "user_id": o.UserID, "email": o.Email, "role": "owner",
		"previous_role": "admin", "product_role": "", "account_name": "Example AB"}
	for _, typ := range kit.EventTypes {
		ev := event(r.s.Product, typ, now, member)
		switch typ {
		case kit.EventSubscriptionChanged:
			ev = r.planEvent(o, now, r.s.Plans[0], "canceled", false)
		case kit.EventProductExpired:
			ev = r.expiredEvent(o, now)
		case kit.EventAccountDeleted:
			ev = r.deletedEvent(o, now)
		}
		r.deliver(t, ev)
		r.deliver(t, ev) // delivery is at least once
	}
	r.deliver(t, event(r.s.Product, "something.new", now, map[string]any{"account_id": o.AccountID}))
	// An organisation the service has never seen.
	r.deliver(t, r.deletedEvent(r.org(t), now))
}

func deleted(t testing.TB, r *runner) {
	o, other := r.seeded(t), r.seeded(t)
	ev := r.deletedEvent(o, time.Now())
	r.deliver(t, ev)
	r.deliver(t, ev)
	r.gone(t, o, "account.deleted")
	if !r.s.HasData(t, other.AccountID) {
		t.Fatal("another organisation's data went too")
	}
}

func deletedStays(t testing.TB, r *runner) {
	o, now := r.seeded(t), time.Now()
	r.deliver(t, r.deletedEvent(o, now))
	// Sent before the deletion, delivered after it.
	r.deliver(t, r.planEvent(o, now.Add(-time.Minute), r.s.Plans[0], "active", true))
	r.gone(t, o, "account.deleted and an older subscription.changed")
}

func expired(t testing.TB, r *runner) {
	o, other := r.seeded(t), r.seeded(t)
	r.deliver(t, r.expiredEvent(o, time.Now()))
	r.gone(t, o, "product.expired")
	if !r.s.HasData(t, other.AccountID) {
		t.Fatal("another organisation's data went too")
	}
}

func expiredStays(t testing.TB, r *runner) {
	o, now := r.seeded(t), time.Now()
	r.deliver(t, r.expiredEvent(o, now.Add(-time.Minute)))
	r.deliver(t, r.planEvent(o, now, r.s.Plans[0], "canceled", false))
	r.gone(t, o, "product.expired and a plan that ended")
}

func renewed(t testing.TB, r *runner) {
	r.keeps(t, r.s.Plans[0], "active", true, "has a plan again")
}

// The free plan is not "entitled": see kit.SubscriptionData.Active.
func turnedOn(t testing.TB, r *runner) {
	r.keeps(t, "free", kit.StatusFree, false, "has the service again, on the free plan")
}

func (r *runner) keeps(t testing.TB, plan, status string, entitled bool, why string) {
	t.Helper()
	o, now := r.seeded(t), time.Now()
	r.deliver(t, r.expiredEvent(o, now.Add(-time.Minute)))
	if !r.s.HasData(t, o.AccountID) {
		t.Skip("the service deletes at once, so there is nothing left to keep")
	}
	r.deliver(t, r.planEvent(o, now, plan, status, entitled))
	r.s.Settle(t, now.Add(later))
	if !r.s.HasData(t, o.AccountID) {
		t.Fatalf("the data was deleted although the organisation %s", why)
	}
}

func suspended(t testing.TB, r *runner) {
	o, other, now := r.seeded(t), r.seeded(t), time.Now()
	r.deliver(t, r.planEvent(o, now.Add(-3*time.Minute), r.s.Plans[0], "active", true))
	r.deliver(t, r.planEvent(other, now.Add(-3*time.Minute), r.s.Plans[0], "active", true))
	if !r.s.Works(t, o.AccountID) {
		t.Fatal("Works answers false for an organisation with a plan, so the check would prove nothing")
	}
	r.deliver(t, r.planEvent(o, now.Add(-2*time.Minute), "", kit.StatusSuspended, false))
	if r.s.Works(t, o.AccountID) {
		t.Fatal("the service still works for an organisation it is turned off for")
	}
	if !r.s.Works(t, other.AccountID) {
		t.Fatal("another organisation was turned off too")
	}
	if !r.s.HasData(t, o.AccountID) {
		t.Fatal("turning the service off deleted the data")
	}
	r.deliver(t, r.planEvent(o, now.Add(-time.Minute), r.s.Plans[0], "active", true))
	if !r.s.Works(t, o.AccountID) {
		t.Fatal("the service does not work after it was turned on again")
	}
}

func newestPlan(t testing.TB, r *runner) {
	o, now := r.seeded(t), time.Now()
	r.deliver(t, r.planEvent(o, now.Add(-2*time.Minute), r.s.Plans[0], "active", true))
	if got := r.s.Plan(t, o.AccountID); got != r.s.Plans[0] {
		t.Fatalf("the plan is %q, want %q", got, r.s.Plans[0])
	}
	r.deliver(t, r.planEvent(o, now, r.s.Plans[1], "active", true))
	r.deliver(t, r.planEvent(o, now.Add(-time.Minute), r.s.Plans[0], "active", true)) // late
	if got := r.s.Plan(t, o.AccountID); got != r.s.Plans[1] {
		t.Fatalf("a late event set the plan to %q, want %q", got, r.s.Plans[1])
	}
}

func retried(t testing.TB, r *runner) {
	o, now := r.seeded(t), time.Now()
	r.deliver(t, r.planEvent(o, now.Add(-time.Minute), r.s.Plans[0], "active", true))
	ev := r.planEvent(o, now, r.s.Plans[1], "active", true)
	restore := r.s.Break(t)
	code := r.post(ev, r.s.Secret, now)
	restore()
	if code/100 == 2 {
		t.Fatalf("the service could not save the event and answered %d, so the kit never sends it again", code)
	}
	r.deliver(t, ev)
	if got := r.s.Plan(t, o.AccountID); got != r.s.Plans[1] {
		t.Fatalf("the event delivered again was dropped: the plan is %q, want %q", got, r.s.Plans[1])
	}
}
