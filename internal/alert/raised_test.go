package alert

import (
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Every alert the node's daemon, its operations and its store raise by a
// fixed code is on the sender's list with the severity it is raised with, so
// that none of them reaches the destination as unlisted-code. A code held in
// a constant named alert… counts as raised wherever it is used.
func TestCodes_EveryRaisedCodeIsListed(t *testing.T) {
	// The argument that carries the code, by the call's name; the severity
	// follows it and the figures end the call.
	at := map[string]int{"RaiseAlert": 2, "raiseAlertTx": 3, "alert": 3}
	found := map[string]bool{}
	for _, dir := range []string{"../../cmd/supapaced", "../saga", "../store"} {
		names, err := filepath.Glob(dir + "/*.go")
		if err != nil || len(names) == 0 {
			t.Fatalf("%s: %d files, %v", dir, len(names), err)
		}
		var files []*ast.File
		consts := map[string]string{} // the package's string constants
		for _, name := range names {
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			f, err := parser.ParseFile(gotoken.NewFileSet(), name, nil, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			files = append(files, f)
			ast.Inspect(f, func(n ast.Node) bool {
				if v, ok := n.(*ast.ValueSpec); ok {
					for i, name := range v.Names {
						if i < len(v.Values) {
							if s, ok := str(v.Values[i], nil); ok {
								consts[name.Name] = s
							}
						}
					}
				}
				return true
			})
		}
		for name, code := range consts {
			if strings.HasPrefix(name, "alert") {
				found[code] = true
				if _, known := Severity(code); !known {
					t.Errorf("%s: %s = %q is not listed", dir, name, code)
				}
			}
		}
		for _, f := range files {
			ast.Inspect(f, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				name := ""
				switch f := call.Fun.(type) {
				case *ast.Ident:
					name = f.Name
				case *ast.SelectorExpr:
					name = f.Sel.Name
				}
				i, ok := at[name]
				if !ok || len(call.Args) != i+3 {
					return true
				}
				code, ok := str(call.Args[i], consts)
				if !ok {
					return true // a code decided at run time: its constants are checked above
				}
				found[code] = true
				want, known := Severity(code)
				if !known {
					t.Errorf("%s: %q is raised and not listed", dir, code)
				} else if sev, ok := str(call.Args[i+1], consts); ok && sev != want {
					t.Errorf("%s: %q is raised as %s and listed as %s", dir, code, sev, want)
				}
				return true
			})
		}
	}
	// The scan sees the calls: these are raised in each of the three.
	for _, c := range []string{"fleet-node-key", "fleet-foreign-claim", "fenced", "fn-runtime-failing"} {
		if !found[c] {
			t.Errorf("control: the scan did not find %s", c)
		}
	}
}

// str is e as a string literal, or as one of the named string constants.
func str(e ast.Expr, consts map[string]string) (string, bool) {
	switch v := e.(type) {
	case *ast.BasicLit:
		if v.Kind == gotoken.STRING {
			s, err := strconv.Unquote(v.Value)
			return s, err == nil
		}
	case *ast.Ident:
		s, ok := consts[v.Name]
		return s, ok
	}
	return "", false
}
