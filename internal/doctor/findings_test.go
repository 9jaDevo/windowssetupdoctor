package doctor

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

func TestFindingReference(t *testing.T) {
	page, err := os.ReadFile(filepath.Join("..", "..", "docs", "findings.md"))
	if err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	documented := string(page)
	checked := 0
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		src, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(src, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) != 5 {
				return true
			}
			fn, ok := call.Fun.(*ast.Ident)
			if !ok || fn.Name != "add" {
				return true
			}
			checked++
			literal, ok := call.Args[0].(*ast.BasicLit)
			if !ok || literal.Kind != token.STRING {
				t.Errorf("%s: cannot check a nonliteral finding code", fset.Position(call.Pos()))
				return true
			}
			code, err := strconv.Unquote(literal.Value)
			if err != nil || !strings.Contains(documented, "| `"+code+"` |") {
				t.Errorf("%s: missing %s in docs/findings.md", fset.Position(call.Pos()), code)
			}
			return true
		})
	}
	if checked == 0 {
		t.Fatal("no finding calls found")
	}
}
