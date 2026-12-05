package redact

import (
	"strings"
	"testing"
)

func TestMetadataDropsSensitiveKeys(t *testing.T) {
	got := Metadata(map[string]any{
		"amount": 10.5, "account_id": "a1", "Password": "x", "new_password_hash": "y", "access_token": "z",
		"email": "a@b.c", "ip": "1.2.3.4", "note": "free text", "shipping": "ok", "status": "paid",
	})
	want := `{"account_id":"a1","amount":10.5,"shipping":"ok","status":"paid"}`
	if got != want {
		t.Fatalf("got %s\nwant %s", got, want)
	}
}

func TestMetadataIsCanonical(t *testing.T) {
	a := Metadata(map[string]any{"b": 1.0, "a": "x"})
	b := Metadata(map[string]any{"a": "x", "b": 1.0})
	if a != b || a != `{"a":"x","b":1}` {
		t.Fatalf("not canonical: %s %s", a, b)
	}
}

func TestMetadataNestedAndLimits(t *testing.T) {
	got := Metadata(map[string]any{"old": map[string]any{"amount": 1.0, "secret": "s"}, "new": map[string]any{"amount": 2.0}})
	if got != `{"new":{"amount":2},"old":{"amount":1}}` {
		t.Fatalf("got %s", got)
	}
	long := Metadata(map[string]any{"name": strings.Repeat("é", 400)})
	if len(long) > MaxString*2+20 || !strings.HasPrefix(long, `{"name":"é`) {
		t.Fatalf("string not cut: %d", len(long))
	}
	big := map[string]any{}
	for i := 0; i < 60; i++ {
		big["key"+strings.Repeat("k", 30)+string(rune('A'+i%26))+string(rune('a'+i/26))] = strings.Repeat("v", 250)
	}
	if got := Metadata(big); got != `{"_truncated":true}` {
		t.Fatalf("too big metadata kept: %d bytes", len(got))
	}
	deep := map[string]any{"a": map[string]any{"b": map[string]any{"c": map[string]any{"d": map[string]any{"e": 1.0}}}}}
	if got := Metadata(deep); strings.Contains(got, `"e"`) {
		t.Fatalf("depth not limited: %s", got)
	}
}

func TestMetadataEmpty(t *testing.T) {
	if Metadata(nil) != "{}" || Metadata(map[string]any{}) != "{}" {
		t.Fatal("empty must be {}")
	}
	if Metadata(map[string]any{"password": "x"}) != "{}" {
		t.Fatal("all dropped must be {}")
	}
}
