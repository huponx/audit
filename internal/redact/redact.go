// Package redact cleans the metadata of an audit event before it is stored: a key that names a secret, a person or
// free text is dropped, long strings are cut, and the result has a bounded size. What is stored is canonical JSON
// (sorted keys), the exact text the hash chain covers.
package redact

import (
	"bytes"
	"encoding/json"
	"strings"
)

const (
	// MaxBytes is the most the stored metadata may take; a larger one is replaced by {"_truncated":true}.
	MaxBytes = 4096
	// MaxString is the longest string value kept.
	MaxString = 256
	maxDepth  = 4
	maxKeys   = 64
)

// sensitive: a key containing one of these is dropped (secrets, personal data, free text).
var sensitive = []string{
	"password", "passwd", "secret", "token", "otp", "apikey", "api_key", "authorization", "cookie", "credential",
	"private_key", "recovery", "pin", "cvv", "card_number", "iban",
	"email", "phone", "address", "ip",
	"note", "description", "message", "comment", "memo", "content", "body",
}

// exactOnly keys are dropped only when equal (a substring test would drop "pin" from "shipping").
var exactOnly = map[string]bool{"pin": true, "ip": true, "body": true}

func drop(key string) bool {
	k := strings.ToLower(key)
	for _, s := range sensitive {
		if exactOnly[s] {
			if k == s {
				return true
			}
			continue
		}
		if strings.Contains(k, s) {
			return true
		}
	}
	return false
}

// Metadata returns the canonical JSON of m after the clean-up; nil or empty gives "{}".
func Metadata(m map[string]any) string {
	if len(m) == 0 {
		return "{}"
	}
	clean := object(m, 0)
	b, err := marshal(clean)
	if err != nil || len(b) > MaxBytes {
		return `{"_truncated":true}`
	}
	return string(b)
}

func object(m map[string]any, depth int) map[string]any {
	out := make(map[string]any, len(m))
	n := 0
	for k, v := range m {
		if drop(k) {
			continue
		}
		if n++; n > maxKeys {
			out["_truncated"] = true
			break
		}
		if cv, ok := value(v, depth+1); ok {
			out[k] = cv
		}
	}
	return out
}

func value(v any, depth int) (any, bool) {
	switch x := v.(type) {
	case nil, bool, float64, float32, int, int32, int64, uint, uint32, uint64, json.Number:
		return x, true
	case string:
		if len(x) > MaxString {
			x = x[:MaxString]
			for len(x) > 0 && x[len(x)-1]&0xC0 == 0x80 { // do not cut inside a UTF-8 sequence
				x = x[:len(x)-1]
			}
			if len(x) > 0 && x[len(x)-1] >= 0xC0 {
				x = x[:len(x)-1]
			}
		}
		return x, true
	case map[string]any:
		if depth >= maxDepth {
			return nil, false
		}
		return object(x, depth), true
	case []any:
		if depth >= maxDepth {
			return nil, false
		}
		out := make([]any, 0, len(x))
		for i, e := range x {
			if i >= maxKeys {
				break
			}
			if cv, ok := value(e, depth+1); ok {
				out = append(out, cv)
			}
		}
		return out, true
	}
	return nil, false
}

// marshal writes JSON without escaping <, > and & (the stored text is read back by people).
func marshal(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}
