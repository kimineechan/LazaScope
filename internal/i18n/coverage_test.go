package i18n

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The window package that may use T. Every literal passed to T there must
// have a German entry, so an English sentence cannot quietly lose its
// translation when it is reworded. internal/winui is shared in form with
// LazaScrub and LazaReplay and stays free of the translation table.
var windowDirs = []string{
	filepath.Join("..", "..", "cmd", "lazascope"),
}

// placeholder finds the order and the kind of the verbs in a format string.
var placeholder = regexp.MustCompile(`%[-+# 0-9.]*[a-zA-Z]`)

func literals(t *testing.T) map[string]string {
	t.Helper()
	found := map[string]string{}
	fset := token.NewFileSet()
	for _, dir := range windowDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("reading %s: %v", dir, err)
		}
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			path := filepath.Join(dir, name)
			f, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				t.Fatalf("parsing %s: %v", path, err)
			}
			ast.Inspect(f, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "T" {
					return true
				}
				id, ok := sel.X.(*ast.Ident)
				if !ok || id.Name != "i18n" || len(call.Args) != 1 {
					return true
				}
				lit, ok := call.Args[0].(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					return true
				}
				s, err := strconv.Unquote(lit.Value)
				if err != nil {
					t.Fatalf("%s: %v", path, err)
				}
				found[s] = path
				return true
			})
		}
	}
	return found
}

func TestEveryWindowTextHasATranslation(t *testing.T) {
	used := literals(t)
	if len(used) == 0 {
		t.Fatal("no i18n.T calls found in the window packages")
	}
	var missing []string
	for s, path := range used {
		if _, ok := table[s]; !ok {
			missing = append(missing, path+": "+strconv.Quote(s))
		}
	}
	if len(missing) > 0 {
		t.Fatalf("%d window texts have no German entry:\n%s", len(missing), strings.Join(missing, "\n"))
	}
}

func TestPlaceholdersMatch(t *testing.T) {
	for en, de := range table {
		want := placeholder.FindAllString(en, -1)
		got := placeholder.FindAllString(de, -1)
		if strings.Join(want, " ") != strings.Join(got, " ") {
			t.Errorf("%q: placeholders %v, but the German text has %v", en, want, got)
		}
	}
}
