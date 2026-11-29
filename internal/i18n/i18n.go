// Package i18n holds the translations of the text the window shows.
//
// The English text is the key: every user-visible string is passed through
// T, and the German file maps it to German. If a string has no translation,
// T returns it unchanged, so a missing entry is never an error.
//
// The package is plain Go on purpose: it must build and test on every
// platform, and it must not reach Windows.
package i18n

import (
	_ "embed"
	"encoding/json"
	"os"
	"strings"
)

//go:embed de.json
var deJSON []byte

var (
	lang  = "en"
	table = load()
)

func load() map[string]string {
	m := map[string]string{}
	if err := json.Unmarshal(deJSON, &m); err != nil {
		return map[string]string{}
	}
	return m
}

// Set chooses the language: "de", "de-DE" and "de_DE" turn German on,
// everything else leaves the English text in place. The code has to be the
// whole tag up to a dash or an underscore, so that "default" is not German.
func Set(l string) {
	l = strings.ToLower(strings.TrimSpace(l))
	if l == "de" || strings.HasPrefix(l, "de-") || strings.HasPrefix(l, "de_") {
		lang = "de"
		return
	}
	lang = "en"
}

// Current is the language in use, "en" or "de".
func Current() string { return lang }

// T returns the text in the current language, or s itself when there is no
// translation. s stays the English wording, so the two can never drift.
func T(s string) string {
	if lang == "de" {
		if v, ok := table[s]; ok {
			return v
		}
	}
	return s
}

// FromArgs looks for --lang <code> or --lang=<code> and returns the code, or
// "" when neither is there.
func FromArgs(args []string) string {
	for i := 0; i < len(args); i++ {
		if code, ok := strings.CutPrefix(args[i], "--lang="); ok {
			return code
		}
		if args[i] == "--lang" && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

func env() string { return os.Getenv("LAZASCOPE_LANG") }

// Init picks --lang first, then LAZASCOPE_LANG. It never guesses from the
// system: the window stays English unless it is asked for German.
func Init(args []string) {
	if l := FromArgs(args); l != "" {
		Set(l)
		return
	}
	if l := env(); l != "" {
		Set(l)
	}
}
