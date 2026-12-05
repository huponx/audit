package appconfig

import "testing"

func TestPseudonymKeys(t *testing.T) {
	const cur = "current-key-0123456789"
	if err := checkKeys(cur, ""); err != nil {
		t.Fatal(err)
	}
	if err := checkKeys(cur, "old-key-0123456789, older-key-0123456789"); err != nil {
		t.Fatal(err)
	}
	if err := checkKeys("short", ""); err == nil {
		t.Fatal("short current key accepted")
	}
	if err := checkKeys(cur, "short"); err == nil {
		t.Fatal("short previous key accepted")
	}
	if err := checkKeys(cur, "old-key-0123456789,"+cur); err == nil {
		t.Fatal("the current key listed as a previous one")
	}
	if got := (Audit{PseudonymKeyPrevious: " a , ,b "}).PreviousKeys(); len(got) != 2 || string(got[0]) != "a" || string(got[1]) != "b" {
		t.Fatalf("%q", got)
	}
}
