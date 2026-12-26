package cli

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The output standard (docs/cli.md) bans old words, semicolons and a final full stop in
// the messages the CLI prints. This reads the string literals of the message functions.
var messageFuncs = map[string]bool{"uiOK": true, "uiNote": true, "uiWarn": true, "uiErr": true, "uiProgress": true}

func messageLiterals(t *testing.T, dir string, each func(pos token.Position, fn, text string)) {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, path, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			id, ok := call.Fun.(*ast.Ident)
			if !ok || !messageFuncs[id.Name] {
				return true
			}
			for _, a := range call.Args {
				lit, ok := a.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					continue
				}
				if text, err := strconv.Unquote(lit.Value); err == nil {
					each(fset.Position(lit.Pos()), id.Name, text)
				}
			}
			return true
		})
	}
}

func TestMessagesFollowTheOutputStandard(t *testing.T) {
	banned := []string{"Forget", "forget", "Freeze", "freeze", "No changes made", "Nothing changed"}
	messageLiterals(t, ".", func(pos token.Position, fn, text string) {
		trimmed := strings.TrimRight(text, "\n")
		switch {
		case strings.Contains(trimmed, ";"):
			t.Errorf("%s: %s has a semicolon: %q", pos, fn, text)
		case strings.HasSuffix(trimmed, ".") && !strings.HasSuffix(trimmed, "..."):
			t.Errorf("%s: %s ends with a full stop: %q", pos, fn, text)
		}
		for _, w := range banned {
			if strings.Contains(text, w) {
				t.Errorf("%s: %s uses %q: %q", pos, fn, w, text)
			}
		}
	})
}

// Error text reaches the person as well, through Error: lines. The first literal of
// errors.New and fmt.Errorf follows the same rule: sentences, no semicolons.
func TestErrorTextHasNoSemicolons(t *testing.T) {
	fset := token.NewFileSet()
	for _, root := range []string{"../../cmd", "../../internal"} {
		err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			src, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			f, err := parser.ParseFile(fset, path, src, 0)
			if err != nil {
				return err
			}
			ast.Inspect(f, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok || len(call.Args) == 0 {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				pkg, isIdent := ast.Expr(nil), false
				if ok {
					pkg = sel.X
					_, isIdent = pkg.(*ast.Ident)
				}
				if !ok || !isIdent {
					return true
				}
				name := pkg.(*ast.Ident).Name + "." + sel.Sel.Name
				if name != "errors.New" && name != "fmt.Errorf" {
					return true
				}
				lit, ok := call.Args[0].(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					return true
				}
				if text, err := strconv.Unquote(lit.Value); err == nil && strings.Contains(text, ";") {
					t.Errorf("%s: %s has a semicolon: %q", fset.Position(lit.Pos()), name, text)
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
