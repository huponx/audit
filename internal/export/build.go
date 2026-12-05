package export

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"strings"
	"time"

	"github.com/go-pdf/fpdf"
	"github.com/huponx/audit/internal/catalog"
	"github.com/huponx/audit/internal/store"
	"github.com/huponx/audit/internal/view"
)

//go:embed fonts/DejaVuSans.ttf
var fontRegular []byte

//go:embed fonts/DejaVuSans-Bold.ttf
var fontBold []byte

// Lister is what the builder reads events from (the store).
type Lister interface {
	List(ctx context.Context, f store.Filter, limit int, after store.Cursor) ([]store.Event, error)
}

// PageSize is how many events are read at a time.
const PageSize = 1000

// Progress is told how many events are written; an error (the export was cancelled, the lease was lost) stops the build.
type Progress func(done int64) error

// Write writes the export in the format to w.
func Write(ctx context.Context, l Lister, sp Spec, format int, locale string, w io.Writer, progress Progress) (int64, error) {
	switch format {
	case store.FormatCSV:
		return writeCSV(ctx, l, sp, w, progress)
	case store.FormatJSONL:
		return writeJSONL(ctx, l, sp, w, progress)
	case store.FormatPDF:
		return writePDF(ctx, l, sp, locale, w, progress)
	}
	return 0, fmt.Errorf("unknown export format %d", format)
}

// each calls fn for every event of the spec as its level shows it, newest first.
func each(ctx context.Context, l Lister, sp Spec, progress Progress, fn func(store.Event) error) (int64, error) {
	var done int64
	var cur store.Cursor
	for {
		rows, err := l.List(ctx, sp.Filter, PageSize, cur)
		if err != nil {
			return done, err
		}
		for _, e := range rows {
			if err := fn(view.Apply(e, sp.Level)); err != nil {
				return done, err
			}
			done++
		}
		if progress != nil {
			if err := progress(done); err != nil {
				return done, err
			}
		}
		if len(rows) < PageSize {
			return done, nil
		}
		last := rows[len(rows)-1]
		cur = store.Cursor{OccurredAt: last.OccurredAt, ID: last.ID}
		if err := ctx.Err(); err != nil {
			return done, err
		}
	}
}

// ---- names -----------------------------------------------------------------------------------------------------

// SeverityName, ResultName and ActorName are the words of the files (not translated: they are data).
func SeverityName(v int) string {
	switch v {
	case store.SevWarn:
		return "warn"
	case store.SevCritical:
		return "critical"
	}
	return "info"
}

func ResultName(v int) string {
	switch v {
	case store.ResFailure:
		return "failure"
	case store.ResDenied:
		return "denied"
	}
	return "success"
}

func ActorName(v int) string {
	switch v {
	case store.ActorService:
		return "service"
	case store.ActorSystem:
		return "system"
	}
	return "user"
}

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

// ---- CSV -------------------------------------------------------------------------------------------------------

var csvHeader = []string{"occurred_at", "id", "service", "category", "action", "severity", "result", "actor_type", "actor_id", "client_id",
	"workspace_id", "target_type", "target_id", "ip", "user_agent", "request_id", "metadata"}

// safe stops a spreadsheet from running a cell as a formula: a value that starts with one of = + - @ tab or CR gets a
// quote in front (what OWASP recommends). Values the audit service writes itself (times) are not passed through it.
func safe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

func writeCSV(ctx context.Context, l Lister, sp Spec, w io.Writer, progress Progress) (int64, error) {
	// a byte order mark: Excel then opens the file as UTF-8
	if _, err := w.Write([]byte("\xEF\xBB\xBF")); err != nil {
		return 0, err
	}
	cw := csv.NewWriter(w)
	if err := cw.Write(csvHeader); err != nil {
		return 0, err
	}
	n, err := each(ctx, l, sp, progress, func(e store.Event) error {
		return cw.Write([]string{
			stamp(e.OccurredAt), e.ID, safe(e.Service), safe(e.Category), safe(e.Action), SeverityName(e.Severity), ResultName(e.Result),
			ActorName(e.ActorType), safe(e.ActorID), safe(e.ClientID), e.WorkspaceID, safe(e.TargetType), safe(e.TargetID), safe(e.IP),
			safe(e.UserAgent), safe(e.RequestID), safe(e.Metadata),
		})
	})
	cw.Flush()
	if err == nil {
		err = cw.Error()
	}
	return n, err
}

// ---- JSONL -----------------------------------------------------------------------------------------------------

type jsonLine struct {
	OccurredAt  string          `json:"occurred_at"`
	ID          string          `json:"id"`
	Service     string          `json:"service"`
	Category    string          `json:"category"`
	Action      string          `json:"action"`
	Severity    string          `json:"severity"`
	Result      string          `json:"result"`
	ActorType   string          `json:"actor_type"`
	ActorID     string          `json:"actor_id,omitempty"`
	ClientID    string          `json:"client_id,omitempty"`
	WorkspaceID string          `json:"workspace_id,omitempty"`
	TargetType  string          `json:"target_type,omitempty"`
	TargetID    string          `json:"target_id,omitempty"`
	IP          string          `json:"ip,omitempty"`
	UserAgent   string          `json:"user_agent,omitempty"`
	RequestID   string          `json:"request_id,omitempty"`
	Metadata    json.RawMessage `json:"metadata,omitempty"`
	Hash        string          `json:"hash,omitempty"`
}

func writeJSONL(ctx context.Context, l Lister, sp Spec, w io.Writer, progress Progress) (int64, error) {
	enc := json.NewEncoder(w)
	return each(ctx, l, sp, progress, func(e store.Event) error {
		md := json.RawMessage(e.Metadata)
		if !json.Valid(md) || e.Metadata == "{}" || e.Metadata == "" {
			md = nil
		}
		return enc.Encode(jsonLine{
			OccurredAt: stamp(e.OccurredAt), ID: e.ID, Service: e.Service, Category: e.Category, Action: e.Action, Severity: SeverityName(e.Severity),
			Result: ResultName(e.Result), ActorType: ActorName(e.ActorType), ActorID: e.ActorID, ClientID: e.ClientID, WorkspaceID: e.WorkspaceID,
			TargetType: e.TargetType, TargetID: e.TargetID, IP: e.IP, UserAgent: e.UserAgent, RequestID: e.RequestID, Metadata: md, Hash: e.Hash,
		})
	})
}

// ---- PDF -------------------------------------------------------------------------------------------------------

var labels = map[string]map[string]string{
	"en": {
		"title": "Audit log", "requester": "Requested by", "scope": "Scope", "range": "Period", "count": "Events", "generated": "Generated",
		"retention": "Retention (days)", "forever": "unlimited", "time": "Time", "actor": "Actor", "action": "Action", "target": "Target", "result": "Result",
		"where": "Source", "page": "Page", "of": "of", "note": "Times are in UTC.", "none": "No events in this period.",
		"scope1": "All events (administrator)", "scope2": "Workspace", "scope3": "My security events",
		"res_success": "Success", "res_failure": "Failed", "res_denied": "Denied",
		"sev_info": "Info", "sev_warn": "Warning", "sev_critical": "Critical", "severity": "Severity", "to": "to",
		"actor_user": "User", "actor_service": "Service", "actor_system": "System",
	},
	"vi": {
		"title": "Nhật ký kiểm toán", "requester": "Người yêu cầu", "scope": "Phạm vi", "range": "Khoảng thời gian", "count": "Số sự kiện", "generated": "Tạo lúc",
		"retention": "Thời gian lưu (ngày)", "forever": "không giới hạn", "time": "Thời gian", "actor": "Người thực hiện", "action": "Hành động", "target": "Đối tượng",
		"result": "Kết quả", "where": "Nguồn", "page": "Trang", "of": "/", "note": "Thời gian theo giờ UTC.", "none": "Không có sự kiện nào trong khoảng thời gian này.",
		"scope1": "Tất cả sự kiện (quản trị viên)", "scope2": "Không gian làm việc", "scope3": "Sự kiện bảo mật của tôi",
		"res_success": "Thành công", "res_failure": "Thất bại", "res_denied": "Bị từ chối",
		"sev_info": "Thông tin", "sev_warn": "Cảnh báo", "sev_critical": "Nghiêm trọng", "severity": "Mức độ", "to": "đến",
		"actor_user": "Người dùng", "actor_service": "Dịch vụ", "actor_system": "Hệ thống",
	},
}

type rgb struct{ r, g, b int }

var (
	cInk   = rgb{31, 41, 55}    // text, header band
	cMuted = rgb{107, 114, 128} // secondary text
	cLine  = rgb{229, 231, 235} // rules
	cZebra = rgb{249, 250, 251}
	cCard  = rgb{243, 244, 246}
	cInfo  = rgb{148, 163, 184}
	cWarn  = rgb{217, 119, 6}
	cCrit  = rgb{220, 38, 38}
	cOK    = rgb{22, 128, 61}
	cWhite = rgb{255, 255, 255}
)

func sevColor(v int) rgb {
	switch v {
	case store.SevWarn:
		return cWarn
	case store.SevCritical:
		return cCrit
	}
	return cInfo
}

func resColor(v int) rgb {
	switch v {
	case store.ResFailure:
		return cCrit
	case store.ResDenied:
		return cWarn
	}
	return cOK
}

// short keeps the start of a long id: enough to recognise it, the full value is in the CSV and JSONL.
func short(s string) string {
	if r := []rune(s); len(r) > 13 {
		return string(r[:8]) + "…"
	}
	return s
}

func writePDF(ctx context.Context, l Lister, sp Spec, locale string, w io.Writer, progress Progress) (int64, error) {
	lb := labels[locale]
	if lb == nil {
		lb = labels["en"]
	}
	const (
		left   = 12.0
		pageW  = 297.0
		bodyW  = pageW - 2*left
		rowH   = 9.5
		bottom = 190.0
	)
	pdf := fpdf.New("L", "mm", "A4", "")
	pdf.SetTitle(lb["title"], true)
	pdf.SetCreator("audit", true)
	pdf.AddUTF8FontFromBytes("dv", "", fontRegular)
	pdf.AddUTF8FontFromBytes("dv", "B", fontBold)
	pdf.SetMargins(left, 12, left)
	pdf.SetAutoPageBreak(false, 0)
	pdf.AliasNbPages("{nb}")
	ink := func(c rgb) { pdf.SetTextColor(c.r, c.g, c.b) }
	fill := func(c rgb) { pdf.SetFillColor(c.r, c.g, c.b) }
	generated := time.Now()
	pdf.SetFooterFunc(func() {
		pdf.SetDrawColor(cLine.r, cLine.g, cLine.b)
		pdf.Line(left, 198, pageW-left, 198)
		pdf.SetY(199.5)
		pdf.SetX(left)
		pdf.SetFont("dv", "", 7.5)
		ink(cMuted)
		pdf.CellFormat(bodyW/2, 4, lb["title"]+"  ·  "+generated.UTC().Format("2006-01-02 15:04")+" UTC", "", 0, "L", false, 0, "")
		pdf.CellFormat(bodyW/2, 4, fmt.Sprintf("%s %d %s {nb}", lb["page"], pdf.PageNo(), lb["of"]), "", 0, "R", false, 0, "")
	})

	// fit cuts s, with an ellipsis, so that it fits in w mm with the font set now.
	fit := func(s string, w float64) string {
		if pdf.GetStringWidth(s) <= w {
			return s
		}
		r := []rune(s)
		for len(r) > 0 && pdf.GetStringWidth(string(r)+"…") > w {
			r = r[:len(r)-1]
		}
		return string(r) + "…"
	}

	// ---- the first page: a band with the title, then what was asked -------------------------------------------
	pdf.AddPage()
	fill(cInk)
	pdf.Rect(0, 0, pageW, 26, "F")
	pdf.SetXY(left, 8)
	pdf.SetFont("dv", "B", 20)
	ink(cWhite)
	pdf.CellFormat(bodyW*0.6, 10, lb["title"], "", 0, "L", false, 0, "")
	pdf.SetFont("dv", "", 11)
	pdf.CellFormat(bodyW*0.4, 10, lb[fmt.Sprintf("scope%d", sp.Scope)], "", 1, "R", false, 0, "")

	type kv struct{ k, v string }
	var facts []kv
	day := func(t time.Time) string {
		if t.IsZero() {
			return "…"
		}
		return t.UTC().Format("2006-01-02 15:04")
	}
	facts = append(facts, kv{"range", day(sp.Filter.From) + "  " + lb["to"] + "  " + day(sp.Filter.To)})
	if sp.Requester != "" {
		facts = append(facts, kv{"requester", sp.Requester})
	}
	facts = append(facts, kv{"generated", generated.UTC().Format("2006-01-02 15:04:05") + " UTC"})
	if sp.Scope == store.ScopeWorkspace {
		d := lb["forever"]
		if sp.RetentionDays > 0 {
			d = fmt.Sprint(sp.RetentionDays)
		}
		facts = append(facts, kv{"retention", d})
	}
	cardH := 10.0 + 6.5*float64((len(facts)+1)/2)
	fill(cCard)
	pdf.RoundedRect(left, 32, bodyW, cardH, 2, "1234", "F")
	colW := bodyW / 2
	for i, f := range facts {
		x := left + 5 + float64(i%2)*colW
		y := 36 + float64(i/2)*6.5
		pdf.SetXY(x, y)
		pdf.SetFont("dv", "", 8)
		ink(cMuted)
		pdf.CellFormat(34, 5, lb[f.k], "", 0, "L", false, 0, "")
		pdf.SetFont("dv", "B", 9)
		ink(cInk)
		pdf.CellFormat(colW-44, 5, fit(f.v, colW-44), "", 0, "L", false, 0, "")
	}
	y := 32 + cardH + 5
	// the legend of the stripe on the left of a row, and the note on the time
	pdf.SetXY(left, y)
	pdf.SetFont("dv", "", 8)
	for _, lg := range []struct {
		c   rgb
		key string
	}{{cInfo, "sev_info"}, {cWarn, "sev_warn"}, {cCrit, "sev_critical"}} {
		fill(lg.c)
		pdf.Rect(pdf.GetX(), pdf.GetY()+1, 2.4, 2.4, "F")
		pdf.SetX(pdf.GetX() + 4)
		ink(cMuted)
		pdf.CellFormat(pdf.GetStringWidth(lb[lg.key])+6, 4.4, lb[lg.key], "", 0, "L", false, 0, "")
	}
	pdf.SetX(left)
	pdf.CellFormat(bodyW, 4.4, lb["note"], "", 1, "R", false, 0, "")
	pdf.Ln(3)

	// ---- the table -------------------------------------------------------------------------------------------
	cols := []struct {
		key string
		w   float64
	}{{"time", 36}, {"actor", 42}, {"action", 80}, {"target", 54}, {"result", 30}, {"where", 31}}
	head := func() {
		x := left
		yy := pdf.GetY()
		fill(cInk)
		pdf.Rect(left, yy, bodyW, 7, "F")
		pdf.SetFont("dv", "B", 8)
		ink(cWhite)
		for i, c := range cols {
			pad := 2.0
			if i == 0 {
				pad = 5 // room for the stripe
			}
			pdf.SetXY(x+pad, yy+1)
			pdf.CellFormat(c.w-pad, 5, lb[c.key], "", 0, "L", false, 0, "")
			x += c.w
		}
		pdf.SetY(yy + 7)
	}
	head()
	count := 0
	n, err := each(ctx, l, sp, progress, func(e store.Event) error {
		if pdf.GetY() > bottom-rowH {
			pdf.AddPage()
			pdf.SetY(12)
			head()
		}
		y0 := pdf.GetY()
		if count%2 == 1 {
			fill(cZebra)
			pdf.Rect(left, y0, bodyW, rowH, "F")
		}
		count++
		sc := sevColor(e.Severity)
		fill(sc)
		pdf.Rect(left, y0, 1.4, rowH, "F")
		pdf.SetDrawColor(cLine.r, cLine.g, cLine.b)
		pdf.Line(left, y0+rowH, left+bodyW, y0+rowH)

		actorMain, actorSub := short(e.ActorID), lb["actor_"+ActorName(e.ActorType)]
		if e.ActorID == "" {
			actorMain, actorSub = lb["actor_"+ActorName(e.ActorType)], e.ClientID
		}
		src := e.Service
		srcSub := e.IP
		type cell struct{ main, sub string }
		cells := []cell{
			{e.OccurredAt.UTC().Format("2006-01-02"), e.OccurredAt.UTC().Format("15:04:05")},
			{actorMain, actorSub},
			{catalog.Name(e.Action, locale), e.Action},
			{e.TargetType, short(e.TargetID)},
			{lb["res_"+ResultName(e.Result)], ""},
			{src, srcSub},
		}
		x := left
		for i, c := range cols {
			pad := 2.0
			if i == 0 {
				pad = 5
			}
			iw := c.w - pad - 1
			pdf.SetXY(x+pad, y0+1.1)
			bold := e.Severity == store.SevCritical && c.key == "action"
			if bold || c.key == "time" || c.key == "result" {
				pdf.SetFont("dv", "B", 8)
			} else {
				pdf.SetFont("dv", "", 8)
			}
			switch c.key {
			case "result":
				ink(resColor(e.Result))
			case "time":
				ink(cInk)
			default:
				ink(cInk)
			}
			pdf.CellFormat(iw, 3.8, fit(cells[i].main, iw), "", 0, "L", false, 0, "")
			if cells[i].sub != "" {
				pdf.SetXY(x+pad, y0+4.9)
				pdf.SetFont("dv", "", 6.5)
				ink(cMuted)
				pdf.CellFormat(iw, 3.2, fit(cells[i].sub, iw), "", 0, "L", false, 0, "")
			}
			x += c.w
		}
		pdf.SetY(y0 + rowH)
		return nil
	})
	if err != nil {
		return n, err
	}
	if count == 0 {
		pdf.Ln(8)
		pdf.SetFont("dv", "", 10)
		ink(cMuted)
		pdf.SetX(left)
		pdf.CellFormat(bodyW, 8, lb["none"], "", 1, "C", false, 0, "")
	}
	var buf bytes.Buffer
	if err := pdf.Output(&buf); err != nil {
		return n, err
	}
	_, err = w.Write(buf.Bytes())
	return n, err
}

// ---- chunks ----------------------------------------------------------------------------------------------------

// ChunkSize is the size of the pieces a file is stored in.
const ChunkSize = 1 << 20

// Chunker is an io.Writer that hands its input to put in pieces of ChunkSize, and counts and hashes it.
type Chunker struct {
	put  func(n int, data []byte) error
	buf  []byte
	n    int
	size int64
	sum  hash.Hash
}

// NewChunker returns a chunker that calls put for chunk 0, 1, ...
func NewChunker(put func(n int, data []byte) error) *Chunker {
	return &Chunker{put: put, sum: sha256.New()}
}

func (c *Chunker) Write(p []byte) (int, error) {
	total := len(p)
	c.size += int64(total)
	_, _ = c.sum.Write(p)
	for len(p) > 0 {
		room := ChunkSize - len(c.buf)
		take := min(room, len(p))
		c.buf = append(c.buf, p[:take]...)
		p = p[take:]
		if len(c.buf) == ChunkSize {
			if err := c.flush(); err != nil {
				return 0, err
			}
		}
	}
	return total, nil
}

func (c *Chunker) flush() error {
	if len(c.buf) == 0 {
		return nil
	}
	err := c.put(c.n, append([]byte(nil), c.buf...))
	c.n++
	c.buf = c.buf[:0]
	return err
}

// Close stores the last chunk and returns the size and the SHA-256 (hex) of the file.
func (c *Chunker) Close() (int64, string, error) {
	if err := c.flush(); err != nil {
		return 0, "", err
	}
	return c.size, hex.EncodeToString(c.sum.Sum(nil)), nil
}

// Sum is an io.Writer that passes its input on and counts and hashes it (the size and the SHA-256 of the file).
type Sum struct {
	w    io.Writer
	size int64
	sum  hash.Hash
}

// NewSum wraps w.
func NewSum(w io.Writer) *Sum { return &Sum{w: w, sum: sha256.New()} }

func (s *Sum) Write(p []byte) (int, error) {
	n, err := s.w.Write(p)
	s.size += int64(n)
	_, _ = s.sum.Write(p[:n])
	return n, err
}

// Size is the number of bytes written.
func (s *Sum) Size() int64 { return s.size }

// Hex is the SHA-256 of what was written, in hex.
func (s *Sum) Hex() string { return hex.EncodeToString(s.sum.Sum(nil)) }
