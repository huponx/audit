// Package catalog is the one place where the actions of the audit log get a name a person can read, in every language
// of the product. The admin app and the portal ask the service for it (GetActionNames), and the PDF export uses it
// directly, so a name is defined once and the three can never disagree.
//
// To name a new action, add it to actions.json (both languages). TestEveryActionOfTheServicesHasAName fails until
// then, and an action with no name still shows its code.
package catalog

import (
	_ "embed"
	"encoding/json"
	"sort"
	"strings"
)

//go:embed actions.json
var raw []byte

// Fallback is the language used when the one asked for has no name.
const Fallback = "en"

// names: action -> language -> name.
var names = func() map[string]map[string]string {
	m := map[string]map[string]string{}
	if err := json.Unmarshal(raw, &m); err != nil {
		panic("audit catalog: actions.json: " + err.Error())
	}
	return m
}()

// Name returns the name of an action in the language ("vi", "en", or a tag such as "vi-VN"). An action with no name
// gives its code, so nothing is ever blank.
func Name(action, lang string) string {
	m, ok := names[action]
	if !ok {
		return action
	}
	if n := m[short(lang)]; n != "" {
		return n
	}
	if n := m[Fallback]; n != "" {
		return n
	}
	return action
}

// Entry is one action with its names by language.
type Entry struct {
	Action string
	Names  map[string]string
}

// All lists every named action, sorted by code.
func All() []Entry {
	out := make([]Entry, 0, len(names))
	for a, m := range names {
		c := make(map[string]string, len(m))
		for k, v := range m {
			c[k] = v
		}
		out = append(out, Entry{Action: a, Names: c})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Action < out[j].Action })
	return out
}

// Has reports whether the action has a name.
func Has(action string) bool { _, ok := names[action]; return ok }

// Languages are the languages every action must be named in.
var Languages = []string{"en", "vi"}

func short(lang string) string {
	lang = strings.ToLower(strings.TrimSpace(lang))
	if i := strings.IndexAny(lang, "-_"); i > 0 {
		lang = lang[:i]
	}
	return lang
}
