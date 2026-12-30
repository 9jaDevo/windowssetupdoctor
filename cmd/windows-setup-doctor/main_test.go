package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Unique50101/windowssetupdoctor/internal/doctor"
)

func emptyEnv(string) string { return "" }

func TestCLIProducesJSONAndCanFailOnWarning(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"engines":{"node":">=20"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	var out, stderr bytes.Buffer
	exit := run([]string{"scan", "--workspace", dir, "--format", "json", "--fail-on", "warning", "--redact"}, &out, &stderr, emptyEnv)
	if exit != 1 || stderr.Len() != 0 {
		t.Fatalf("exit=%d error=%s", exit, stderr.String())
	}
	var r doctor.Report
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatalf("invalid report: %v", err)
	}
	if r.SchemaVersion != 1 || r.Workspace != "[redacted]" || len(r.Tools) != 4 || len(r.Findings) == 0 || strings.Contains(out.String(), dir) {
		t.Fatalf("unexpected report: %s", out.String())
	}
}

func TestCLIFailOnInfo(t *testing.T) {
	dir := t.TempDir()
	// A directory in place of the manifest produces only informational findings.
	if err := os.Mkdir(filepath.Join(dir, "package.json"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		level string
		exit  int
	}{
		{"", 0},
		{"info", 1},
		{"warning", 0},
		{"error", 0},
	} {
		args := []string{"scan", "--workspace", dir}
		if tc.level != "" {
			args = append(args, "--fail-on", tc.level)
		}
		var out, stderr bytes.Buffer
		exit := run(args, &out, &stderr, emptyEnv)
		if exit != tc.exit || stderr.Len() != 0 || !strings.Contains(out.String(), "PACKAGE_JSON_SKIPPED") {
			t.Errorf("%v exit=%d, want %d: %s %s", args, exit, tc.exit, out.String(), stderr.String())
		}
	}
}

func TestFindingsExitCode(t *testing.T) {
	warning := []doctor.Finding{{Severity: "warning"}}
	withError := []doctor.Finding{{Severity: "info"}, {Severity: "error"}}
	for _, tc := range []struct {
		level    string
		findings []doctor.Finding
		exit     int
	}{
		{"info", nil, 0},
		{"warning", nil, 0},
		{"error", nil, 0},
		{"info", warning, 1},
		{"warning", warning, 1},
		{"error", warning, 0},
		{"", withError, 0},
		{"info", withError, 1},
		{"warning", withError, 1},
		{"error", withError, 1},
	} {
		if exit := findingsExitCode(tc.findings, doctor.Severity(tc.level)); exit != tc.exit {
			t.Errorf("fail-on=%q findings=%+v exit=%d, want %d", tc.level, tc.findings, exit, tc.exit)
		}
	}
}

func TestCLIVersionAndErrors(t *testing.T) {
	for _, tc := range []struct {
		args []string
		exit int
	}{
		{[]string{"--version"}, 0},
		{[]string{"scan", "--help"}, 0},
		{[]string{"scan", "--format", "xml"}, 2},
		{[]string{"scan", "--source", "unknown"}, 2},
		{[]string{"scan", "--fail-on", "critical"}, 2},
		{[]string{"scan", "--workspace", filepath.Join(t.TempDir(), "missing")}, 2},
		{[]string{"scan", "--editor-python", "relative"}, 2},
	} {
		var out, stderr bytes.Buffer
		if exit := run(tc.args, &out, &stderr, emptyEnv); exit != tc.exit {
			t.Fatalf("%v exit=%d: %s %s", tc.args, exit, out.String(), stderr.String())
		}
	}
}

func TestTextReportEscapesTerminalAndBidiControls(t *testing.T) {
	var out bytes.Buffer
	r := doctor.Report{Platform: "a", Workspace: "foo\x1b[5m\u202e\nbar", Findings: []doctor.Finding{{Title: "title", Detail: "bad\rline"}}}
	writeText(&out, r)
	if strings.ContainsAny(out.String(), "\u202e\r\x1b") || strings.Contains(out.String(), "\nbar") {
		t.Fatalf("terminal control in report: %q", out.String())
	}
}
