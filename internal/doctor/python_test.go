package doctor

import (
	"strings"
	"testing"
)

func TestPythonVersionPin(t *testing.T) {
	for _, tc := range []struct {
		pin, version, want string
	}{
		{"3.12", "3.12.10150.1013", ""},
		{"3.12.10", "3.12.10150.1013", ""},
		{"3.12.0", "3.12.150.1013", ""},
		{"3.8", "3.12.10150.1013", "warning"},
		{"3.12.1", "3.12.10150.1013", "warning"},
		{"3.12", "", "info"},
		{"3.12.1", "3.12.1141.1013", "info"},
		{"3.12.1", "3.12.1.0", "info"},
		{"system", "3.12.10150.1013", "info"},
		{"3.11\n3.12", "3.12.10150.1013", "info"},
	} {
		t.Run(tc.pin+"/"+tc.version, func(t *testing.T) {
			dir := t.TempDir()
			makeFile(t, dir, ".python-version", tc.pin+"\r\n")
			makeFile(t, dir, "python.exe", "fixture")
			s := mockWindows()
			s.ver = func(string) (string, string) { return tc.version, "windows-file-version" }
			r, err := s.scan(Options{Workspace: dir, Path: dir})
			if err != nil {
				t.Fatal(err)
			}
			if tc.want == "" {
				if len(r.Findings) != 0 {
					t.Fatalf("unexpected findings: %+v", r.Findings)
				}
				return
			}
			if len(r.Findings) != 1 || r.Findings[0].Severity != tc.want {
				t.Fatalf("expected one %s, got %+v", tc.want, r.Findings)
			}
			f := r.Findings[0]
			if tc.want == "warning" && (f.Code != "PYTHON_PIN_MISMATCH" ||
				!strings.Contains(f.Detail, tc.pin) || !strings.Contains(f.Detail, "3.12.10")) {
				t.Errorf("missing versions: %+v", f)
			}
			if r.Redacted().Findings[0].Detail != "[redacted]" {
				t.Error("version detail was not redacted")
			}
		})
	}
}

func TestRequiresPython(t *testing.T) {
	for _, tc := range []struct {
		name, contents, version, want string
	}{
		{"range match", "[project]\nrequires-python = \">=3.12,<3.13\"\n", "3.12.10150.1013", ""},
		{"range miss", "[project]\nrequires-python = \">=3.99\"\n", "3.12.10150.1013", "warning"},
		{"upper exclusive", "[project]\nrequires-python = '<3.12' # comment\n", "3.12.150.1013", "warning"},
		{"compatible", "[project]\nrequires-python = '~=3.12.1'\n", "3.12.10150.1013", ""},
		{"compatible miss", "[project]\nrequires-python = '~=3.11.1'\n", "3.12.10150.1013", "warning"},
		{"wildcard match", "[project]\nrequires-python = '==3.12.*'\n", "3.12.10150.1013", ""},
		{"wildcard miss", "[project]\nrequires-python = '==3.11.*'\n", "3.12.10150.1013", "warning"},
		{"unknown specifier", "[project]\nrequires-python = '==3.12rc1'\n", "3.12.10150.1013", "info"},
		{"unknown metadata", "[project]\nrequires-python = '>=3.12'\n", "", "info"},
		{"plain equality uses zeros", "[project]\nrequires-python = '==3.12'\n", "3.12.10150.1013", "warning"},
		{"strict greater", "[project]\nrequires-python = '>3.12'\n", "3.12.10150.1013", ""},
		{"compatible minor range", "[project]\nrequires-python = '~=3.11'\n", "3.12.10150.1013", ""},
		{"unsupported alongside mismatch", "[project]\nrequires-python = '>=3.99,!=3.12rc1'\n", "3.12.10150.1013", "info"},
		{"quoted key", "['project']\n'requires-python' = '>=3.99'\n", "3.12.10150.1013", "warning"},
		{"dotted key", "project.requires-python = '>=3.99'\n", "3.12.10150.1013", "warning"},
		{"unknown table", "[tool.poetry]\nrequires-python = '>=3.99'\n", "3.12.10150.1013", ""},
		{"case-sensitive table", "[Project]\nrequires-python = '>=3.99'\n", "3.12.10150.1013", ""},
		{"case-sensitive key", "[project]\nRequires-Python = '>=3.99'\n", "3.12.10150.1013", ""},
		{"wrong type", "[project]\nrequires-python = 42\n", "3.12.10150.1013", "info"},
		{"comment only", "[project]\n# requires-python = '>=3.99'\n", "3.12.10150.1013", ""},
		{"other table", "[tool.example]\nrequires-python = '>=3.99'\n", "3.12.10150.1013", ""},
		{"multiline string", "[project]\ndescription = '''\nrequires-python = '>=3.99'\n'''\nrequires-python = '>=3.12'\n", "3.12.10150.1013", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			makeFile(t, dir, "pyproject.toml", tc.contents)
			makeFile(t, dir, "python.exe", "fixture")
			s := mockWindows()
			s.ver = func(string) (string, string) { return tc.version, "windows-file-version" }
			r, err := s.scan(Options{Workspace: dir, Path: dir})
			if err != nil {
				t.Fatal(err)
			}
			if tc.want == "" {
				if len(r.Findings) != 0 {
					t.Fatalf("unexpected findings: %+v", r.Findings)
				}
				return
			}
			if len(r.Findings) != 1 || r.Findings[0].Severity != tc.want {
				t.Fatalf("expected one %s, got %+v", tc.want, r.Findings)
			}
			code := "PYTHON_REQUIRES_UNVERIFIED"
			if tc.want == "warning" {
				code = "PYTHON_REQUIRES_MISMATCH"
			}
			if r.Findings[0].Code != code {
				t.Errorf("expected %s, got %+v", code, r.Findings[0])
			}
			if r.Redacted().Findings[0].Detail != "[redacted]" {
				t.Error("version detail was not redacted")
			}
		})
	}
}
