package catalog

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

func TestName(t *testing.T) {
	if got := Name("finance.transaction_created", "vi-VN"); got != "Đã tạo giao dịch" {
		t.Fatalf("vi-VN: %q", got)
	}
	if got := Name("finance.transaction_created", "en"); got != "Transaction created" {
		t.Fatalf("en: %q", got)
	}
	if got := Name("finance.transaction_created", "fr"); got != "Transaction created" {
		t.Fatalf("an unknown language falls back to English: %q", got)
	}
	if got := Name("nobody.knows", "vi"); got != "nobody.knows" {
		t.Fatalf("an action with no name shows its code: %q", got)
	}
}

func TestEveryActionIsNamedInEveryLanguage(t *testing.T) {
	for _, e := range All() {
		for _, l := range Languages {
			if e.Names[l] == "" {
				t.Errorf("%s has no %s name", e.Action, l)
			}
		}
	}
}

// The actions the services record are in their rules.go (and a few that the audit service and identity emit by hand).
// Every one needs a name; the services live next to this module in the repository, so the test is skipped elsewhere.
func TestEveryActionOfTheServicesHasAName(t *testing.T) {
	files, _ := filepath.Glob("../../../*/internal/audit/rules.go")
	if len(files) == 0 {
		t.Skip("the other services are not next to this module")
	}
	re := regexp.MustCompile(`Action:\s*"([a-z_]+\.[a-z_]+)"`)
	seen := 0
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			seen++
			if !Has(m[1]) {
				t.Errorf("%s: action %q has no name in actions.json", f, m[1])
			}
		}
	}
	if seen == 0 {
		t.Fatal("found no action in the rules: the pattern is out of date")
	}
}
