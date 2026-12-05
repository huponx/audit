// Package export builds the files of the audit exports: CSV, JSONL and PDF. The API decides what an export may contain
// (the Spec, fixed when the export starts); the worker builds it.
package export

import (
	"encoding/json"

	"github.com/huponx/audit/internal/store"
	"github.com/huponx/audit/internal/view"
)

// Spec is what an export contains and how much of each event it shows, as the API decided when the export started
// (from the scope and the rights of the requester). The worker never widens it.
type Spec struct {
	Filter store.Filter `json:"filter"`
	// Level is how much of each event the export shows (package view).
	Level view.Level `json:"level"`
	// Requester is the user id of who made the export (the cover of the PDF names it).
	Requester string `json:"requester"`
	// Scope and RetentionDays describe the export on the cover of the PDF.
	Scope         int `json:"scope"`
	RetentionDays int `json:"retention_days"`
}

// Marshal encodes the spec for the column filter.
func (s Spec) Marshal() []byte {
	b, _ := json.Marshal(s)
	return b
}

// ParseSpec decodes the column filter.
func ParseSpec(b []byte) (Spec, error) {
	var s Spec
	err := json.Unmarshal(b, &s)
	return s, err
}

// ContentType and extension of a format.
func ContentType(format int) string {
	switch format {
	case store.FormatCSV:
		return "text/csv; charset=utf-8"
	case store.FormatJSONL:
		return "application/x-ndjson"
	case store.FormatPDF:
		return "application/pdf"
	}
	return "application/octet-stream"
}

// Extension is the file extension of a format, without the dot.
func Extension(format int) string {
	switch format {
	case store.FormatCSV:
		return "csv"
	case store.FormatJSONL:
		return "jsonl"
	case store.FormatPDF:
		return "pdf"
	}
	return "bin"
}
