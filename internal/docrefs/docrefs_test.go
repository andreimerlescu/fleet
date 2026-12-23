package docrefs_test

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andreimerlescu/fleet/internal/docrefs"
)

// TestRefreshAndCheck_ConvergesOnTempModule creates an isolated temporary Go
// module, runs Refresh, verifies exact verified file:line references and the
// build-tag scope footer appear, and confirms Check passes cleanly.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestRefreshAndCheck_ConvergesOnTempModule$' ./internal/docrefs
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestRefreshAndCheck_ConvergesOnTempModule(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/docrefstest\n\ngo 1.26.12\n"), 0o600); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}

	sample := `// Package sample verifies docrefs AST indexing.
package sample

// Helper adds one to v.
//
// # Parameters
//
//   - v: Input integer.
//
// # Returns
//
// v + 1.
//
// # Example
//
//	_ = Helper(1)
//
// # Used By
//
// Stale placeholder.
func Helper(v int) int {
	return v + 1
}

// Entry invokes Helper directly.
//
// # Parameters
//
//   - v: Input integer.
//
// # Returns
//
// Result of Helper(v).
//
// # Example
//
//	_ = Entry(2)
func Entry(v int) int {
	return Helper(v)
}
`
	srcPath := filepath.Join(dir, "sample.go")
	if err := os.WriteFile(srcPath, []byte(sample), 0o600); err != nil {
		t.Fatalf("write sample.go: %v", err)
	}

	if _, err := docrefs.Check(dir, []string{"./..."}); !errors.Is(err, docrefs.ErrDrifted) {
		t.Fatalf("Check(before refresh) = %v, want ErrDrifted", err)
	}

	sum, err := docrefs.Refresh(dir, []string{"./..."})
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if sum.SymbolsIndexed != 2 || len(sum.FilesChanged) != 1 {
		t.Fatalf("unexpected summary: %+v", sum)
	}

	checkSum, err := docrefs.Check(dir, []string{"./..."})
	if err != nil {
		t.Fatalf("Check(after refresh): %v (drifts=%+v)", err, checkSum.Drifts)
	}

	updated, err := os.ReadFile(srcPath)
	if err != nil {
		t.Fatalf("read sample.go: %v", err)
	}
	text := string(updated)
	if !strings.Contains(text, "sample.go:") || !strings.Contains(text, "(direct call)") {
		t.Fatalf("expected verified direct call reference in updated file:\n%s", text)
	}
	wantFooter := "// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive."
	if !strings.Contains(text, wantFooter) {
		t.Fatalf("expected updated scope footer in updated file:\n%s", text)
	}
}

// TestRefreshAndCheck_CrossPackageAndTestVariants verifies two-phase stdlib
// loading across non-test dependencies, internal tests, export_test.go,
// external *_test packages, test-only packages, generic calls, and subset
// pattern scoping.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestRefreshAndCheck_CrossPackageAndTestVariants$' ./internal/docrefs
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestRefreshAndCheck_CrossPackageAndTestVariants(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	writeTestFile(t, dir, "go.mod", "module example.com/multi\n\ngo 1.26.12\n")

	writeTestFile(t, dir, "pkg/a/a.go", `package a

// Add returns x + y.
//
// # Parameters
//
//   - x: Left operand.
//   - y: Right operand.
//
// # Returns
//
// Sum of x and y.
//
// # Example
//
//	_ = Add(1, 2)
func Add(x, y int) int {
	return x + y
}

// Identity returns v unchanged.
//
// # Parameters
//
//   - v: Input value.
//
// # Returns
//
// Input value v.
//
// # Example
//
//	_ = Identity(1)
func Identity[T any](v T) T {
	return v
}

// Counter tracks an integer value.
type Counter struct {
	n int
}

// Inc increments the counter and returns the new value.
//
// # Parameters
//
// None.
//
// # Returns
//
// Updated counter value.
//
// # Example
//
//	var c Counter
//	_ = c.Inc()
func (c *Counter) Inc() int {
	c.n++
	return c.n
}

// secretHelper supports internal test exports.
//
// # Parameters
//
//   - v: Input value.
//
// # Returns
//
// v doubled.
//
// # Example
//
//	_ = secretHelper(2)
func secretHelper(v int) int {
	return v * 2
}
`)

	writeTestFile(t, dir, "pkg/a/export_test.go", `package a

// ExportedForTest exposes secretHelper to external tests.
//
// # Parameters
//
//   - v: Input value.
//
// # Returns
//
// Result of secretHelper(v).
//
// # Example
//
//	_ = ExportedForTest(2)
func ExportedForTest(v int) int {
	return secretHelper(v)
}
`)

	writeTestFile(t, dir, "pkg/a/a_test.go", `package a_test

import (
	"testing"

	"example.com/multi/pkg/a"
)

// TestAddAndExport verifies pkg/a from an external test package.
//
// # Parameters
//
//   - t: Testing handle.
//
// # Example
//
//	go test ./...
func TestAddAndExport(t *testing.T) {
	if a.Add(1, 2) != 3 {
		t.Fatal("bad sum")
	}
	if a.Identity[int](7) != 7 {
		t.Fatal("bad identity")
	}
	if a.ExportedForTest(3) != 6 {
		t.Fatal("bad export")
	}
}
`)

	writeTestFile(t, dir, "pkg/b/b.go", `package b

import "example.com/multi/pkg/a"

// UseA calls functions and methods in pkg/a.
//
// # Parameters
//
// None.
//
// # Returns
//
// Combined result.
//
// # Example
//
//	_ = UseA()
func UseA() int {
	var c a.Counter
	_ = a.Identity[string]("ok")
	return a.Add(c.Inc(), 1)
}
`)

	writeTestFile(t, dir, "pkg/b/b_internal_test.go", `package b

import (
	"testing"

	"example.com/multi/pkg/a"
)

// TestInternalB exercises both direct calls and function value references.
//
// # Parameters
//
//   - t: Testing handle.
//
// # Example
//
//	go test ./...
func TestInternalB(t *testing.T) {
	fn := a.Add
	if fn(2, 3) != 5 || UseA() == 0 {
		t.Fatal("unexpected result")
	}
}
`)

	writeTestFile(t, dir, "tests/it/it_test.go", `package it_test

import (
	"testing"

	"example.com/multi/pkg/a"
)

// TestOnlyDir verifies test-only directories are indexed without non-test files.
//
// # Parameters
//
//   - t: Testing handle.
//
// # Example
//
//	go test ./...
func TestOnlyDir(t *testing.T) {
	if a.Add(4, 5) != 9 {
		t.Fatal("bad sum")
	}
}
`)

	sum, err := docrefs.Refresh(dir, []string{"./..."})
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if sum.FilesScanned != 6 {
		t.Fatalf("FilesScanned = %d, want 6", sum.FilesScanned)
	}

	if checkSum, err := docrefs.Check(dir, []string{"./..."}); err != nil {
		t.Fatalf("Check(./...): %v (drifts=%+v)", err, checkSum.Drifts)
	}

	// Scoping Check to ./pkg/a must still preserve callers from pkg/b and tests/it.
	subsetSum, err := docrefs.Check(dir, []string{"./pkg/a"})
	if err != nil {
		t.Fatalf("Check(./pkg/a): %v (drifts=%+v)", err, subsetSum.Drifts)
	}
	if subsetSum.FilesScanned != 3 {
		t.Fatalf("subset FilesScanned = %d, want 3", subsetSum.FilesScanned)
	}

	aBytes, err := os.ReadFile(filepath.Join(dir, "pkg/a/a.go"))
	if err != nil {
		t.Fatalf("read pkg/a/a.go: %v", err)
	}
	aText := string(aBytes)
	for _, want := range []string{
		"pkg/a/a_test.go:",
		"pkg/b/b.go:",
		"pkg/b/b_internal_test.go:",
		"tests/it/it_test.go:",
		"(function value)",
		"(direct call)",
	} {
		if !strings.Contains(aText, want) {
			t.Errorf("pkg/a/a.go missing %q:\n%s", want, aText)
		}
	}
}

// TestCheck_FailsClosedOnErrors verifies that missing GoDoc comments, missing
// go.mod, parse errors, type errors, and import cycles all fail closed with
// their documented sentinel errors.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestCheck_FailsClosedOnErrors$' ./internal/docrefs
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestCheck_FailsClosedOnErrors(t *testing.T) {
	t.Parallel()

	t.Run("missing GoDoc comment", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		writeTestFile(t, dir, "go.mod", "module example.com/missingdoc\n\ngo 1.26.12\n")
		writeTestFile(t, dir, "a.go", "package a\n\nfunc Undocumented() {}\n")
		if _, err := docrefs.Check(dir, []string{"./..."}); !errors.Is(err, docrefs.ErrMissingDoc) {
			t.Fatalf("Check = %v, want ErrMissingDoc", err)
		}
	})

	t.Run("missing go.mod", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		if _, err := docrefs.Check(dir, []string{"./..."}); !errors.Is(err, docrefs.ErrTypecheckFailed) {
			t.Fatalf("Check = %v, want ErrTypecheckFailed", err)
		}
	})

	t.Run("parse error", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		writeTestFile(t, dir, "go.mod", "module example.com/badparse\n\ngo 1.26.12\n")
		writeTestFile(t, dir, "a.go", "package a\nfunc Broken(\n")
		if _, err := docrefs.Check(dir, []string{"./..."}); !errors.Is(err, docrefs.ErrTypecheckFailed) {
			t.Fatalf("Check = %v, want ErrTypecheckFailed", err)
		}
	})

	t.Run("typecheck error", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		writeTestFile(t, dir, "go.mod", "module example.com/badtype\n\ngo 1.26.12\n")
		writeTestFile(t, dir, "a.go", "package a\n\n// F calls unknown.\nfunc F() { _ = doesNotExist }\n")
		if _, err := docrefs.Check(dir, []string{"./..."}); !errors.Is(err, docrefs.ErrTypecheckFailed) {
			t.Fatalf("Check = %v, want ErrTypecheckFailed", err)
		}
	})

	t.Run("import cycle", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		writeTestFile(t, dir, "go.mod", "module example.com/cycle\n\ngo 1.26.12\n")
		writeTestFile(t, dir, "x/x.go", "package x\nimport _ \"example.com/cycle/y\"\n")
		writeTestFile(t, dir, "y/y.go", "package y\nimport _ \"example.com/cycle/x\"\n")
		if _, err := docrefs.Check(dir, []string{"./..."}); !errors.Is(err, docrefs.ErrTypecheckFailed) {
			t.Fatalf("Check = %v, want ErrTypecheckFailed", err)
		}
	})
}

// TestCheck_SkipsExcludedBuildTagsAndSpecialDirs verifies that hidden
// directories, testdata, vendor, nested submodules, and non-host build-tagged
// files are excluded without failing type-checking.
//
// # Parameters
//
//   - t: Testing handle provided by `go test`.
//
// # Example
//
//	go test -run '^TestCheck_SkipsExcludedBuildTagsAndSpecialDirs$' ./internal/docrefs
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func TestCheck_SkipsExcludedBuildTagsAndSpecialDirs(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	writeTestFile(t, dir, "go.mod", "module example.com/exclusions\n\ngo 1.26.12\n")
	writeTestFile(t, dir, "ok.go", `package ok

// Ping returns true.
//
// # Parameters
//
// None.
//
// # Returns
//
// Always true.
//
// # Example
//
//	_ = Ping()
func Ping() bool {
	return true
}
`)
	writeTestFile(t, dir, "ignored_tag.go", "//go:build docrefs_never_enabled\n\npackage ok\n\nfunc BrokenOnHost() { _ = missing }\n")
	writeTestFile(t, dir, "testdata/bad.go", "not valid go\n")
	writeTestFile(t, dir, "vendor/bad/bad.go", "not valid go\n")
	writeTestFile(t, dir, ".hidden/bad.go", "not valid go\n")
	writeTestFile(t, dir, "submod/go.mod", "module example.com/sub\n\ngo 1.26.12\n")
	writeTestFile(t, dir, "submod/bad.go", "not valid go\n")

	sum, err := docrefs.Refresh(dir, []string{"./..."})
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if sum.FilesScanned != 1 {
		t.Fatalf("FilesScanned = %d, want 1", sum.FilesScanned)
	}
	if _, err := docrefs.Check(dir, []string{"./..."}); err != nil {
		t.Fatalf("Check: %v", err)
	}
}

// ExampleCheck demonstrates refreshing and verifying "# Used By" GoDoc
// comments on a minimal temporary Go module.
//
// # Parameters
//
// None. Invoked by `go test` as an executable example.
//
// # Example
//
//	go test -run '^ExampleCheck$' ./internal/docrefs
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - Invoked by the Go test runner (`go test`).
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func ExampleCheck() {
	dir, err := os.MkdirTemp("", "docrefs-example-*")
	if err != nil {
		panic(err)
	}
	defer func() {
		_ = os.RemoveAll(dir)
	}()

	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/ex\n\ngo 1.26.12\n"), 0o600); err != nil {
		panic(err)
	}
	src := `package ex

// Hello returns a greeting.
//
// # Parameters
//
// None.
//
// # Returns
//
// Greeting string.
//
// # Example
//
//	_ = Hello()
func Hello() string { return "hi" }
`
	if err := os.WriteFile(filepath.Join(dir, "ex.go"), []byte(src), 0o600); err != nil {
		panic(err)
	}
	if _, err := docrefs.Refresh(dir, []string{"./..."}); err != nil {
		panic(err)
	}
	sum, err := docrefs.Check(dir, []string{"./..."})
	fmt.Println(err == nil, sum.SymbolsIndexed)
	// Output:
	// true 1
}

// writeTestFile writes content to relPath under rootDir, creating parent
// directories as needed and failing the test immediately on error.
//
// # Parameters
//
//   - t: Testing handle.
//   - rootDir: Base temporary module directory.
//   - relPath: Slash-separated path relative to rootDir.
//   - content: File contents to write.
//
// # Example
//
//	writeTestFile(t, dir, "go.mod", "module example.com/app\n\ngo 1.26.12\n")
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/docrefs/docrefs_test.go:142 (direct call)
//   - internal/docrefs/docrefs_test.go:144 (direct call)
//   - internal/docrefs/docrefs_test.go:223 (direct call)
//   - internal/docrefs/docrefs_test.go:243 (direct call)
//   - internal/docrefs/docrefs_test.go:273 (direct call)
//   - internal/docrefs/docrefs_test.go:297 (direct call)
//   - internal/docrefs/docrefs_test.go:322 (direct call)
//   - internal/docrefs/docrefs_test.go:411 (direct call)
//   - internal/docrefs/docrefs_test.go:412 (direct call)
//   - internal/docrefs/docrefs_test.go:429 (direct call)
//   - internal/docrefs/docrefs_test.go:430 (direct call)
//   - internal/docrefs/docrefs_test.go:439 (direct call)
//   - internal/docrefs/docrefs_test.go:440 (direct call)
//   - internal/docrefs/docrefs_test.go:449 (direct call)
//   - internal/docrefs/docrefs_test.go:450 (direct call)
//   - internal/docrefs/docrefs_test.go:451 (direct call)
//   - internal/docrefs/docrefs_test.go:481 (direct call)
//   - internal/docrefs/docrefs_test.go:482 (direct call)
//   - internal/docrefs/docrefs_test.go:501 (direct call)
//   - internal/docrefs/docrefs_test.go:502 (direct call)
//   - internal/docrefs/docrefs_test.go:503 (direct call)
//   - internal/docrefs/docrefs_test.go:504 (direct call)
//   - internal/docrefs/docrefs_test.go:505 (direct call)
//   - internal/docrefs/docrefs_test.go:506 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func writeTestFile(t *testing.T, rootDir, relPath, content string) {
	t.Helper()
	full := filepath.Join(rootDir, filepath.FromSlash(relPath))
	if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
		t.Fatalf("mkdir %q: %v", filepath.Dir(full), err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatalf("write %q: %v", full, err)
	}
}
