package doctor

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestToolVersions(t *testing.T) {
	for _, tc := range []struct{ name, config, code string }{
		{"matching alternatives", "\ufeff# node 18\r\nnodejs 22 20.11.0 # primary and fallback\r\npython\t3.11 3.12\n", ""},
		{"node alias", "node 18 22 # 20.11.0", "TOOL_VERSIONS_MISMATCH"},
		{"python mismatch", "python 3.10 3.11", "TOOL_VERSIONS_MISMATCH"},
		{"unknown fallback", "python 3.10 system", "TOOL_VERSIONS_UNVERIFIED"},
		{"matching fallback", "nodejs system 20", ""},
		{"unrelated", "# python 3.8\nruby 3.0\nnode\n", ""},
		{"oversized", "python 2\n" + strings.Repeat("x", maxConfig), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			makeFile(t, dir, ".tool-versions", tc.config)
			for _, name := range []string{"node.exe", "npm.cmd", "python.exe"} {
				makeFile(t, dir, name, "fixture")
			}
			s := mockWindows()
			version := s.ver
			s.ver = func(p string) (string, string) {
				if filepath.Base(p) == "python.exe" {
					return "3.12.10150.1013", "windows-file-version"
				}
				return version(p)
			}
			r, err := s.scan(Options{Workspace: dir, Path: dir})
			if err != nil {
				t.Fatal(err)
			}
			if tc.code == "" && len(r.Findings) != 0 || tc.code != "" && (len(r.Findings) != 1 || r.Findings[0].Code != tc.code) {
				t.Fatalf("expected %q, got %+v", tc.code, r.Findings)
			}
		})
	}
}

func TestToolVersionsMissingTools(t *testing.T) {
	dir := t.TempDir()
	makeFile(t, dir, ".tool-versions", "nodejs 20\npython 3.11\n")
	r, err := mockWindows().scan(Options{Workspace: dir, Path: dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != 2 || !hasCode(r, "NODE_NOT_FOUND") || !hasCode(r, "PYTHON_NOT_FOUND") {
		t.Fatalf("unexpected findings: %+v", r.Findings)
	}
}
