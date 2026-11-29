package i18n

import "testing"

func TestTWithoutGermanReturnsTheText(t *testing.T) {
	Set("en")
	if got := T("Ask VirusTotal"); got != "Ask VirusTotal" {
		t.Fatalf("T(\"Ask VirusTotal\") = %q, want %q", got, "Ask VirusTotal")
	}
}

func TestSetGerman(t *testing.T) {
	defer Set("en")
	for _, code := range []string{"de", "DE", "de-DE", "de_AT", " de "} {
		Set(code)
		if Current() != "de" {
			t.Fatalf("Set(%q): Current() = %q, want de", code, Current())
		}
	}
	for _, code := range []string{"default", "en", "den", "deutsch", ""} {
		Set(code)
		if Current() != "en" {
			t.Fatalf("Set(%q): Current() = %q, want en", code, Current())
		}
	}
	Set("de")
	if got := T("Ask VirusTotal"); got != "VirusTotal fragen" {
		t.Fatalf("T(\"Open\") = %q, want VirusTotal fragen", got)
	}
}

func TestMissingEntryFallsBackToEnglish(t *testing.T) {
	defer Set("en")
	Set("de")
	const unknown = "a sentence no one has translated yet"
	if got := T(unknown); got != unknown {
		t.Fatalf("T(%q) = %q, want the text unchanged", unknown, got)
	}
}

func TestFromArgs(t *testing.T) {
	if got := FromArgs([]string{"--demo", "--lang", "de"}); got != "de" {
		t.Fatalf("FromArgs = %q, want de", got)
	}
	if got := FromArgs([]string{"--demo", "--lang=de"}); got != "de" {
		t.Fatalf("FromArgs with --lang=de = %q, want de", got)
	}
	if got := FromArgs([]string{"--demo", "--lang"}); got != "" {
		t.Fatalf("FromArgs with a --lang at the end = %q, want empty", got)
	}
	if got := FromArgs([]string{"--demo"}); got != "" {
		t.Fatalf("FromArgs = %q, want empty", got)
	}
}
