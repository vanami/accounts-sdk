package kit

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func allIgnored() Handlers {
	var h Handlers
	v := reflect.ValueOf(&h).Elem()
	for i := range v.NumField() {
		v.Field(i).Set(reflect.ValueOf(Ignore("not needed å")))
	}
	return h
}

func TestEveryEventNeedsAReaction(t *testing.T) {
	if n := reflect.TypeFor[Handlers]().NumField(); n != len(EventTypes) {
		t.Fatalf("%d fields for %d event types", n, len(EventTypes))
	}
	_, err := NewEvents(Handlers{SubscriptionChanged: On(func(context.Context, Event) error { return nil }), MemberAdded: Ignore(" ")})
	if err == nil || strings.Contains(err.Error(), EventSubscriptionChanged) || strings.Count(err.Error(), "has no reaction") != len(EventTypes)-1 {
		t.Fatalf("each undecided event is named: %v", err)
	}
	if _, err := NewEvents(allIgnored()); err != nil {
		t.Fatal(err)
	}
}

func TestTheKitHearsTheOutcome(t *testing.T) {
	h := allIgnored()
	var fail error
	h.AccountDeleted = On(func(context.Context, Event) error { return fail })
	e, err := NewEvents(h)
	if err != nil {
		t.Fatal(err)
	}
	post := func(typ string) (int, string, string) {
		body := `{"id":"e1","type":"` + typ + `","product":"p","data":{}}`
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		mac := hmac.New(sha256.New, []byte("s"))
		mac.Write([]byte(ts + "." + body))
		req := httptest.NewRequest("POST", "/", strings.NewReader(body))
		req.Header.Set(SignatureHeader, "t="+ts+",v1="+hex.EncodeToString(mac.Sum(nil)))
		w := httptest.NewRecorder()
		e.Handler("s").ServeHTTP(w, req)
		return w.Code, w.Header().Get(OutcomeHeader), w.Header().Get(SDKHeader)
	}
	for typ, want := range map[string]string{EventAccountDeleted: "handled", EventMemberAdded: "ignored; why=not+needed+%C3%A5", "new.type": "unknown"} {
		if code, got, sdk := post(typ); code != 204 || got != want || sdk != "go/"+Version {
			t.Errorf("%s: %d %q %q", typ, code, got, sdk)
		}
	}
	fail = errors.New("x")
	if code, got, _ := post(EventAccountDeleted); code != 500 || got != "" {
		t.Errorf("a failure: %d %q", code, got)
	}
}
