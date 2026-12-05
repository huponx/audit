package export

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/huponx/audit/internal/store"
	"github.com/huponx/audit/internal/view"
)

type fakeList struct{ events []store.Event }

func (f fakeList) List(_ context.Context, _ store.Filter, limit int, after store.Cursor) ([]store.Event, error) {
	start := 0
	if !after.IsZero() {
		for i, e := range f.events {
			if e.ID == after.ID {
				start = i + 1
			}
		}
	}
	end := min(start+limit, len(f.events))
	return f.events[start:end], nil
}

func events(n int) []store.Event {
	out := make([]store.Event, n)
	for i := range out {
		out[i] = store.Event{
			ID: fmt.Sprintf("id-%05d", i), OccurredAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Add(-time.Duration(i) * time.Second),
			Service: "billing", Category: "billing", Action: "billing.paid", Severity: store.SevInfo, Visibility: store.VisWorkspace, Result: store.ResSuccess,
			ActorType: store.ActorUser, ActorID: "u1", TargetType: "bill", TargetID: fmt.Sprint(i), IP: "10.0.0.1", UserAgent: "ua", Metadata: `{"a":1}`, Hash: "h",
		}
	}
	return out
}

func spec(l view.Level) Spec {
	return Spec{Level: l, Scope: store.ScopeAdmin, Requester: "u1", Filter: store.Filter{From: time.Now().Add(-time.Hour), To: time.Now()}}
}

func TestCSVPagesAndGuardsFormulas(t *testing.T) {
	es := events(2500)
	es[3].Action = "=cmd|' /C calc'!A0"
	es[4].TargetID = "+1"
	var buf bytes.Buffer
	var last int64
	n, err := Write(context.Background(), fakeList{es}, spec(view.Full), store.FormatCSV, "en", &buf, func(d int64) error { last = d; return nil })
	if err != nil || n != 2500 || last != 2500 {
		t.Fatalf("%d %d %v", n, last, err)
	}
	b := bytes.TrimPrefix(buf.Bytes(), []byte("\xEF\xBB\xBF"))
	rows, err := csv.NewReader(bytes.NewReader(b)).ReadAll()
	if err != nil || len(rows) != 2501 {
		t.Fatalf("%d rows, %v", len(rows), err)
	}
	if rows[4][4] != "'=cmd|' /C calc'!A0" || rows[5][12] != "'+1" {
		t.Fatalf("formula not neutralised: %q %q", rows[4][4], rows[5][12])
	}
}

func TestLevelLimitsWhatIsWritten(t *testing.T) {
	es := events(2)
	for _, tc := range []struct {
		l        view.Level
		ip, hash bool
	}{{view.Full, true, true}, {view.Workspace, false, false}, {view.Self, true, false}} {
		var buf bytes.Buffer
		if _, err := Write(context.Background(), fakeList{es}, spec(tc.l), store.FormatJSONL, "en", &buf, nil); err != nil {
			t.Fatal(err)
		}
		line := strings.Split(strings.TrimSpace(buf.String()), "\n")[0]
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatal(err)
		}
		if _, ok := m["ip"]; ok != tc.ip {
			t.Errorf("level %d ip: %v", tc.l, m)
		}
		if _, ok := m["hash"]; ok != tc.hash {
			t.Errorf("level %d hash: %v", tc.l, m)
		}
		if tc.l == view.Self {
			if _, ok := m["metadata"]; ok {
				t.Errorf("self sees metadata: %v", m)
			}
		}
	}
}

func TestPDFIsAPDFAndCanBeCancelled(t *testing.T) {
	es := events(1200)
	es[0].Action = "đăng nhập ạ ế"
	for _, loc := range []string{"en", "vi"} {
		var buf bytes.Buffer
		n, err := Write(context.Background(), fakeList{es}, spec(view.Workspace), store.FormatPDF, loc, &buf, nil)
		if err != nil || n != 1200 || !bytes.HasPrefix(buf.Bytes(), []byte("%PDF-")) || buf.Len() < 5000 {
			t.Fatalf("%s: n=%d len=%d err=%v", loc, n, buf.Len(), err)
		}
	}
	stop := errors.New("cancelled")
	var buf bytes.Buffer
	if _, err := Write(context.Background(), fakeList{es}, spec(view.Full), store.FormatCSV, "en", &buf, func(int64) error { return stop }); !errors.Is(err, stop) {
		t.Fatalf("progress error must stop the build: %v", err)
	}
}

func TestChunker(t *testing.T) {
	var got [][]byte
	c := NewChunker(func(n int, d []byte) error {
		if n != len(got) {
			t.Fatalf("chunk %d out of order", n)
		}
		got = append(got, d)
		return nil
	})
	data := bytes.Repeat([]byte("x"), ChunkSize*2+10)
	for i := 0; i < len(data); i += 777 {
		if _, err := c.Write(data[i:min(i+777, len(data))]); err != nil {
			t.Fatal(err)
		}
	}
	size, sum, err := c.Close()
	if err != nil || size != int64(len(data)) || len(sum) != 64 || len(got) != 3 || len(got[0]) != ChunkSize || len(got[2]) != 10 {
		t.Fatalf("%d %s %d %v", size, sum, len(got), err)
	}
}
