// Package docrefs implements a typed-AST Go symbol reference analyzer that
// maintains and verifies the trailing "# Used By" GoDoc section required by
// go-documentation-discipline. It operates strictly offline on local workspace
// packages using the Go standard library only and fails closed if any package
// fails to typecheck.
package docrefs

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"go/ast"
	"go/build"
	"go/format"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// Sentinel errors returned by Refresh and Check.
var (
	ErrTypecheckFailed = errors.New("go packages failed to typecheck")
	ErrMissingDoc      = errors.New("named function or method is missing a GoDoc comment")
	ErrDrifted         = errors.New("one or more # Used By sections are out of date")
	ErrNotConverged    = errors.New("reference refresh did not converge within pass budget")
)

const (
	usedByHeader = "// # Used By"
	maxPasses    = 6
	maxGoModSize = 1 << 20 // 1 MiB cap for go.mod reads
	scopeFooter  = "// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive."
)

// Reference records one verified static in-repository symbol reference.
type Reference struct {
	RelPath string
	Line    int
	Kind    string
}

// Drift describes a file whose on-disk "# Used By" blocks differ from the
// current typed-AST reference index.
type Drift struct {
	RelPath string
	Reason  string
}

// Summary reports the outcome of a Refresh or Check pass.
type Summary struct {
	Passes         int
	FilesScanned   int
	SymbolsIndexed int
	FilesChanged   []string
	Drifts         []Drift
}

// Refresh updates all trailing "# Used By" sections across packages matching
// patterns under rootDir, formats updated files with go/format, and repeats
// until two successive passes produce zero diffs (converged line numbers).
//
// # Parameters
//
//   - rootDir: Absolute or relative path to the Go module root.
//   - patterns: Go package patterns (e.g. "./..."); empty defaults to "./...".
//
// # Returns
//
// Summary reporting passes run, symbols indexed, and changed files, or an
// error matching ErrTypecheckFailed, ErrMissingDoc, or ErrNotConverged.
//
// # Example
//
//	sum, err := Refresh(".", []string{"./..."})
//	_, _ = sum, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/docrefs/main.go:86 (direct call)
//   - internal/docrefs/docrefs_test.go:91 (direct call)
//   - internal/docrefs/docrefs_test.go:346 (direct call)
//   - internal/docrefs/docrefs_test.go:508 (direct call)
//   - internal/docrefs/docrefs_test.go:570 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func Refresh(rootDir string, patterns []string) (Summary, error) {
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return Summary{}, fmt.Errorf("resolve root %q: %w", rootDir, err)
	}
	if len(patterns) == 0 {
		patterns = []string{"./..."}
	}

	changedSet := make(map[string]struct{})
	var lastSum Summary

	for pass := 1; pass <= maxPasses; pass++ {
		plan, missing, sum, err := computeUpdates(absRoot, patterns)
		if err != nil {
			return Summary{}, err
		}
		if len(missing) > 0 {
			return Summary{Drifts: missing}, fmt.Errorf("%d functions missing GoDoc comments: %w", len(missing), ErrMissingDoc)
		}
		sum.Passes = pass
		lastSum = sum

		if len(plan) == 0 {
			files := make([]string, 0, len(changedSet))
			for f := range changedSet {
				files = append(files, f)
			}
			slices.Sort(files)
			lastSum.FilesChanged = files
			return lastSum, nil
		}

		for rel, content := range plan {
			absPath := filepath.Join(absRoot, filepath.FromSlash(rel))
			if err := writeFilePreservingMode(absPath, content); err != nil {
				return Summary{}, err
			}
			changedSet[rel] = struct{}{}
		}
	}

	return lastSum, fmt.Errorf("exceeded %d convergence passes: %w", maxPasses, ErrNotConverged)
}

// Check verifies without modifying any files that every named function/method
// in patterns under rootDir has a GoDoc comment and an up-to-date "# Used By"
// section matching the current typed-AST index.
//
// # Parameters
//
//   - rootDir: Path to the Go module root.
//   - patterns: Go package patterns (e.g. "./...").
//
// # Returns
//
// Summary with any detected Drifts, and nil error when clean or ErrDrifted /
// ErrMissingDoc / ErrTypecheckFailed when non-compliant.
//
// # Example
//
//	sum, err := Check(".", []string{"./..."})
//	_, _ = sum, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - cmd/docrefs/main.go:99 (direct call)
//   - internal/docrefs/docrefs_test.go:87 (direct call)
//   - internal/docrefs/docrefs_test.go:99 (direct call)
//   - internal/docrefs/docrefs_test.go:354 (direct call)
//   - internal/docrefs/docrefs_test.go:359 (direct call)
//   - internal/docrefs/docrefs_test.go:413 (direct call)
//   - internal/docrefs/docrefs_test.go:421 (direct call)
//   - internal/docrefs/docrefs_test.go:431 (direct call)
//   - internal/docrefs/docrefs_test.go:441 (direct call)
//   - internal/docrefs/docrefs_test.go:452 (direct call)
//   - internal/docrefs/docrefs_test.go:515 (direct call)
//   - internal/docrefs/docrefs_test.go:573 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func Check(rootDir string, patterns []string) (Summary, error) {
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return Summary{}, fmt.Errorf("resolve root %q: %w", rootDir, err)
	}
	if len(patterns) == 0 {
		patterns = []string{"./..."}
	}
	plan, missing, sum, err := computeUpdates(absRoot, patterns)
	if err != nil {
		return Summary{}, err
	}
	sum.Passes = 1
	if len(missing) > 0 {
		sum.Drifts = append(sum.Drifts, missing...)
		return sum, fmt.Errorf("%d functions missing GoDoc comments: %w", len(missing), ErrMissingDoc)
	}
	if len(plan) > 0 {
		rels := make([]string, 0, len(plan))
		for rel := range plan {
			rels = append(rels, rel)
		}
		slices.Sort(rels)
		for _, rel := range rels {
			sum.Drifts = append(sum.Drifts, Drift{
				RelPath: rel,
				Reason:  "# Used By section differs from verified AST reference index",
			})
		}
		return sum, fmt.Errorf("%d file(s) have stale # Used By references: %w", len(plan), ErrDrifted)
	}
	return sum, nil
}

// symbolKey uniquely identifies a declared Go function or method by package
// path, optional receiver type name, and symbol name so identically named
// functions in distinct packages or receiver types never collide.
type symbolKey struct {
	pkgPath  string
	recvType string
	name     string
}

type funcTarget struct {
	decl     *ast.FuncDecl
	key      symbolKey
	relPath  string
	declLine int
}

type discoveredPkg struct {
	dir     string
	relDir  string
	pkgPath string
	bpkg    *build.Package
}

// computeUpdates loads all in-module packages via two-phase Go stdlib
// discovery and type-checking, builds the full static reference map across the
// module, and computes formatted target bytes for files inside patterns.
//
// # Parameters
//
//   - absRoot: Absolute repository module root directory.
//   - patterns: Go package patterns scoping which files are checked/rewritten.
//
// # Returns
//
// Map of repo-relative file paths to updated formatted contents, list of
// missing-doc drifts, scan Summary, and any module/typecheck error.
//
// # Example
//
//	plan, missing, sum, err := computeUpdates("/repo", []string{"./..."})
//	_, _, _, _ = plan, missing, sum, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/docrefs/docrefs.go:111 (direct call)
//   - internal/docrefs/docrefs.go:188 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func computeUpdates(absRoot string, patterns []string) (map[string][]byte, []Drift, Summary, error) {
	modulePath, hasRequires, err := readModuleInfo(absRoot)
	if err != nil {
		return nil, nil, Summary{}, err
	}

	allPkgs, err := discoverModulePackages(absRoot, modulePath)
	if err != nil {
		return nil, nil, Summary{}, err
	}

	inScope := matchPatterns(absRoot, modulePath, patterns, allPkgs)

	// Separate packages with non-test Go source files for Phase 1 topological
	// type-checking. Test-only packages (e.g. tests/e2e) are checked in Phase 2.
	var nonTestPkgs []*discoveredPkg
	for _, pkg := range allPkgs {
		if len(pkg.bpkg.CgoFiles) > 0 {
			return nil, nil, Summary{}, fmt.Errorf("%w: package %s uses cgo, which is unsupported", ErrTypecheckFailed, pkg.pkgPath)
		}
		if len(pkg.bpkg.GoFiles) > 0 {
			nonTestPkgs = append(nonTestPkgs, pkg)
		}
	}

	orderedNonTest, err := topoSortPackages(nonTestPkgs)
	if err != nil {
		return nil, nil, Summary{}, err
	}

	fset := token.NewFileSet()
	checkedPkgs := make(map[string]*types.Package, len(orderedNonTest))
	imp := newModuleImporter(fset, absRoot, hasRequires, checkedPkgs)

	refsBySymbol := make(map[symbolKey]map[Reference]struct{})
	filesByRel := make(map[string]*fileRecord)
	phase1AST := make(map[string][]*ast.File, len(orderedNonTest))

	// Phase 1: Type-check all in-module non-test packages in dependency order so
	// every cross-package import resolves to a complete *types.Package.
	for _, pkg := range orderedNonTest {
		astFiles, err := parsePackageFiles(fset, pkg.dir, pkg.bpkg.GoFiles)
		if err != nil {
			return nil, nil, Summary{}, err
		}
		tpkg, info, err := typecheckPackage(fset, pkg.pkgPath, astFiles, imp)
		if err != nil {
			return nil, nil, Summary{}, err
		}
		checkedPkgs[pkg.pkgPath] = tpkg
		phase1AST[pkg.pkgPath] = astFiles

		indexReferences(fset, absRoot, astFiles, info, refsBySymbol)
		if inScope[pkg.pkgPath] {
			registerDeclaredFiles(fset, absRoot, astFiles, info, filesByRel)
		}
	}

	// Phase 2: Type-check internal and external test packages against Phase 1's
	// complete checkedPkgs map so cross-package test imports never hit cycles.
	for _, pkg := range allPkgs {
		var internalTestPkg *types.Package

		if len(pkg.bpkg.TestGoFiles) > 0 {
			testAST, err := parsePackageFiles(fset, pkg.dir, pkg.bpkg.TestGoFiles)
			if err != nil {
				return nil, nil, Summary{}, err
			}
			combinedAST := make([]*ast.File, 0, len(phase1AST[pkg.pkgPath])+len(testAST))
			combinedAST = append(combinedAST, phase1AST[pkg.pkgPath]...)
			combinedAST = append(combinedAST, testAST...)

			testPkgPath := fmt.Sprintf("%s [%s.test]", pkg.pkgPath, pkg.bpkg.Name)
			tpkg, info, err := typecheckPackage(fset, testPkgPath, combinedAST, imp)
			if err != nil {
				return nil, nil, Summary{}, err
			}
			internalTestPkg = tpkg

			// Only scan testAST here: phase1AST references and declarations were
			// already indexed under their canonical Phase 1 types.Package.
			indexReferences(fset, absRoot, testAST, info, refsBySymbol)
			if inScope[pkg.pkgPath] {
				registerDeclaredFiles(fset, absRoot, testAST, info, filesByRel)
			}
		}

		if len(pkg.bpkg.XTestGoFiles) > 0 {
			xtestAST, err := parsePackageFiles(fset, pkg.dir, pkg.bpkg.XTestGoFiles)
			if err != nil {
				return nil, nil, Summary{}, err
			}
			var xtestImp types.Importer = imp
			if internalTestPkg != nil {
				// Allow external tests (package foo_test) to see symbols exposed by
				// internal test files (e.g. export_test.go) for the same package.
				xtestImp = &overrideImporter{
					base: imp,
					overrides: map[string]*types.Package{
						pkg.pkgPath: internalTestPkg,
					},
				}
			}

			xtestPkgPath := pkg.pkgPath + "_test"
			_, info, err := typecheckPackage(fset, xtestPkgPath, xtestAST, xtestImp)
			if err != nil {
				return nil, nil, Summary{}, err
			}

			indexReferences(fset, absRoot, xtestAST, info, refsBySymbol)
			if inScope[pkg.pkgPath] {
				registerDeclaredFiles(fset, absRoot, xtestAST, info, filesByRel)
			}
		}
	}

	plan := make(map[string][]byte)
	var missing []Drift
	symbolsIndexed := 0

	sortedRels := make([]string, 0, len(filesByRel))
	for rel := range filesByRel {
		sortedRels = append(sortedRels, rel)
	}
	slices.Sort(sortedRels)

	for _, rel := range sortedRels {
		rec := filesByRel[rel]
		if len(rec.funcs) == 0 {
			continue
		}
		origBytes, err := os.ReadFile(rec.absPath)
		if err != nil {
			return nil, nil, Summary{}, fmt.Errorf("read %q: %w", rel, err)
		}

		updatedBytes, fileMissing, count, err := rewriteFileUsedBy(origBytes, rec, refsBySymbol)
		if err != nil {
			return nil, nil, Summary{}, fmt.Errorf("rewrite %q: %w", rel, err)
		}
		symbolsIndexed += count
		missing = append(missing, fileMissing...)

		formatted, err := format.Source(updatedBytes)
		if err != nil {
			return nil, nil, Summary{}, fmt.Errorf("gofmt %q after docrefs update: %w", rel, err)
		}
		if !bytes.Equal(origBytes, formatted) {
			plan[rel] = formatted
		}
	}

	return plan, missing, Summary{
		FilesScanned:   len(filesByRel),
		SymbolsIndexed: symbolsIndexed,
	}, nil
}

// readModuleInfo reads go.mod at absRoot and extracts its declared module path
// and whether any external require directives are present.
//
// # Parameters
//
//   - absRoot: Absolute path to the Go module root containing go.mod.
//
// # Returns
//
// Declared Go module import path, true when go.mod contains require entries,
// or an error wrapping ErrTypecheckFailed if go.mod cannot be read or lacks a
// valid module directive.
//
// # Example
//
//	modPath, hasReqs, err := readModuleInfo("/repo")
//	_, _, _ = modPath, hasReqs, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/docrefs/docrefs.go:265 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func readModuleInfo(absRoot string) (string, bool, error) {
	goModPath := filepath.Join(absRoot, "go.mod")
	f, err := os.Open(goModPath)
	if err != nil {
		return "", false, fmt.Errorf("%w: open go.mod: %w", ErrTypecheckFailed, err)
	}
	defer func() {
		_ = f.Close()
	}()

	data, err := io.ReadAll(io.LimitReader(f, maxGoModSize+1))
	if err != nil {
		return "", false, fmt.Errorf("%w: read go.mod: %w", ErrTypecheckFailed, err)
	}
	if len(data) > maxGoModSize {
		return "", false, fmt.Errorf("%w: go.mod exceeds %d bytes", ErrTypecheckFailed, maxGoModSize)
	}

	scanner := bufio.NewScanner(bytes.NewReader(data))
	var modPath string
	hasRequires := false
	inModuleBlock := false
	inRequireBlock := false
	for scanner.Scan() {
		line := stripGoModComment(scanner.Text())
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if inModuleBlock {
			if line == ")" {
				inModuleBlock = false
				continue
			}
			if modPath == "" {
				if mod := unquoteGoModToken(line); mod != "" {
					modPath = mod
				}
			}
			continue
		}
		if inRequireBlock {
			if line == ")" {
				inRequireBlock = false
				continue
			}
			hasRequires = true
			continue
		}
		if line == "module (" {
			inModuleBlock = true
			continue
		}
		if line == "require (" {
			inRequireBlock = true
			continue
		}
		if strings.HasPrefix(line, "module") {
			rest := strings.TrimPrefix(line, "module")
			if rest != "" && (rest[0] == ' ' || rest[0] == '\t') {
				rest = strings.TrimSpace(rest)
				if rest == "(" {
					inModuleBlock = true
					continue
				}
				if modPath == "" {
					if mod := unquoteGoModToken(rest); mod != "" {
						modPath = mod
					}
				}
			}
			continue
		}
		if strings.HasPrefix(line, "require") {
			rest := strings.TrimPrefix(line, "require")
			if rest != "" && (rest[0] == ' ' || rest[0] == '\t') {
				rest = strings.TrimSpace(rest)
				if rest == "(" {
					inRequireBlock = true
					continue
				}
				if rest != "" {
					hasRequires = true
				}
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return "", false, fmt.Errorf("%w: scan go.mod: %w", ErrTypecheckFailed, err)
	}
	if modPath == "" {
		return "", false, fmt.Errorf("%w: missing module directive in %s", ErrTypecheckFailed, goModPath)
	}
	return modPath, hasRequires, nil
}

// stripGoModComment removes a trailing // comment from a go.mod line while
// preserving // sequences inside quoted strings.
//
// # Parameters
//
//   - line: Single raw line from go.mod.
//
// # Returns
//
// Line prefix before any unquoted // comment.
//
// # Example
//
//	clean := stripGoModComment(`module example.com/app // main module`)
//	_ = clean
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/docrefs/docrefs.go:472 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func stripGoModComment(line string) string {
	var quote byte
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			escaped = false
			continue
		}
		if quote == '"' && c == '\\' {
			escaped = true
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '`' {
			quote = c
			continue
		}
		if c == '/' && i+1 < len(line) && line[i+1] == '/' {
			return line[:i]
		}
	}
	return line
}

// unquoteGoModToken parses the first token from a go.mod module operand,
// unquoting double-quoted or backtick-quoted module paths.
//
// # Parameters
//
//   - s: Trimmed text following the go.mod "module" keyword.
//
// # Returns
//
// Unquoted module path token, or empty string if invalid.
//
// # Example
//
//	mod := unquoteGoModToken(`"example.com/my/mod"`)
//	_ = mod
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/docrefs/docrefs.go:483 (direct call)
//   - internal/docrefs/docrefs.go:514 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func unquoteGoModToken(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if s[0] == '"' || s[0] == '`' {
		if unq, err := strconv.Unquote(s); err == nil {
			return unq
		}
		return ""
	}
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

// discoverModulePackages walks absRoot to find every Go package directory in
// the module using go/build.Default.ImportDir with host build tags.
//
// # Parameters
//
//   - absRoot: Absolute path to the Go module root.
//   - modulePath: Module import path read from go.mod.
//
// # Returns
//
// Deterministically sorted slice of discovered in-module packages, or an error
// wrapping ErrTypecheckFailed if a package directory fails to import.
//
// # Example
//
//	pkgs, err := discoverModulePackages("/repo", "github.com/example/repo")
//	_, _ = pkgs, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/docrefs/docrefs.go:270 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func discoverModulePackages(absRoot, modulePath string) ([]*discoveredPkg, error) {
	var pkgs []*discoveredPkg

	err := filepath.WalkDir(absRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !d.IsDir() {
			return nil
		}

		if path != absRoot {
			name := d.Name()
			if strings.HasPrefix(name, ".") || name == "testdata" || name == "vendor" {
				return filepath.SkipDir
			}
			// Do not cross into nested submodules; they define their own module boundary.
			if _, statErr := os.Stat(filepath.Join(path, "go.mod")); statErr == nil {
				return filepath.SkipDir
			}
		}

		relDir, inside := repoRelPath(absRoot, path)
		if !inside {
			return nil
		}

		bpkg, importErr := build.Default.ImportDir(path, 0)
		if importErr != nil {
			var noGoErr *build.NoGoError
			if !errors.As(importErr, &noGoErr) {
				return fmt.Errorf("%w: import %s: %w", ErrTypecheckFailed, relDir, importErr)
			}
			// A directory with only _test.go files returns NoGoError from ImportDir
			// while still populating TestGoFiles/XTestGoFiles; keep those packages.
			if bpkg == nil || (len(bpkg.TestGoFiles) == 0 && len(bpkg.XTestGoFiles) == 0) {
				return nil
			}
		}

		if len(bpkg.GoFiles) == 0 && len(bpkg.CgoFiles) == 0 && len(bpkg.TestGoFiles) == 0 && len(bpkg.XTestGoFiles) == 0 {
			return nil
		}

		pkgPath := modulePath
		if relDir != "." {
			pkgPath = modulePath + "/" + relDir
		}

		pkgs = append(pkgs, &discoveredPkg{
			dir:     path,
			relDir:  relDir,
			pkgPath: pkgPath,
			bpkg:    bpkg,
		})
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrTypecheckFailed) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: walk module %q: %w", ErrTypecheckFailed, absRoot, err)
	}

	slices.SortFunc(pkgs, func(a, b *discoveredPkg) int {
		return strings.Compare(a.pkgPath, b.pkgPath)
	})
	return pkgs, nil
}

// matchPatterns determines which discovered packages match at least one of the
// caller-supplied package patterns.
//
// # Parameters
//
//   - absRoot: Absolute module root directory.
//   - modulePath: Module import path from go.mod.
//   - patterns: Go package patterns (e.g. "./...", "./cmd/docrefs").
//   - pkgs: All discovered in-module packages.
//
// # Returns
//
// Set keyed by pkgPath containing true for each package matching patterns.
//
// # Example
//
//	inScope := matchPatterns("/repo", "example.com/app", []string{"./cmd/..."}, pkgs)
//	_ = inScope
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/docrefs/docrefs.go:275 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func matchPatterns(absRoot, modulePath string, patterns []string, pkgs []*discoveredPkg) map[string]bool {
	inScope := make(map[string]bool, len(pkgs))
	for _, pkg := range pkgs {
		for _, pat := range patterns {
			if matchPattern(absRoot, modulePath, pkg.pkgPath, pkg.relDir, pat) {
				inScope[pkg.pkgPath] = true
				break
			}
		}
	}
	return inScope
}

// matchPattern reports whether a single Go package matches pattern.
//
// # Parameters
//
//   - absRoot: Absolute module root directory.
//   - modulePath: Module import path from go.mod.
//   - pkgPath: Candidate package import path.
//   - relDir: Candidate package directory relative to absRoot (slash-separated).
//   - pattern: Go package pattern (relative path, "..." wildcard, or import path).
//
// # Returns
//
// true when the candidate package is selected by pattern.
//
// # Example
//
//	ok := matchPattern("/repo", "example.com/app", "example.com/app/cmd/cli", "cmd/cli", "./cmd/...")
//	_ = ok
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/docrefs/docrefs.go:764 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func matchPattern(absRoot, modulePath, pkgPath, relDir, pattern string) bool {
	p := strings.TrimSpace(pattern)
	if p == "" {
		return false
	}

	if filepath.IsAbs(p) {
		if rel, ok := repoRelPath(absRoot, p); ok {
			p = rel
		} else {
			return false
		}
	}

	p = filepath.ToSlash(p)

	// Import-path patterns rooted at modulePath.
	if p == modulePath {
		return pkgPath == modulePath
	}
	if strings.HasPrefix(p, modulePath+"/") {
		if p == modulePath+"/..." {
			return true
		}
		if strings.HasSuffix(p, "/...") {
			prefix := strings.TrimSuffix(p, "/...")
			return pkgPath == prefix || strings.HasPrefix(pkgPath, prefix+"/")
		}
		p = strings.TrimSuffix(p, "/")
		return pkgPath == p
	}

	// Relative directory patterns (".", "./...", "./cmd/...", "internal/docrefs").
	if p == "..." || p == "./..." {
		return true
	}
	if p == "." || p == "./" {
		return relDir == "."
	}

	p = strings.TrimPrefix(p, "./")
	if strings.HasSuffix(p, "/...") {
		prefix := strings.TrimSuffix(p, "/...")
		prefix = strings.TrimSuffix(prefix, "/")
		if prefix == "" || prefix == "." {
			return true
		}
		return relDir == prefix || strings.HasPrefix(relDir, prefix+"/")
	}

	p = strings.TrimSuffix(p, "/")
	if p == "" || p == "." {
		return relDir == "."
	}
	return relDir == p
}

// topoSortPackages returns pkgs ordered so every in-module dependency appears
// before any package that imports it, failing closed on import cycles.
//
// # Parameters
//
//   - pkgs: Non-test in-module packages to order.
//
// # Returns
//
// Topologically ordered slice of packages, or an error wrapping
// ErrTypecheckFailed if an import cycle is detected.
//
// # Example
//
//	ordered, err := topoSortPackages(pkgs)
//	_, _ = ordered, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/docrefs/docrefs.go:289 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func topoSortPackages(pkgs []*discoveredPkg) ([]*discoveredPkg, error) {
	byPath := make(map[string]*discoveredPkg, len(pkgs))
	for _, p := range pkgs {
		byPath[p.pkgPath] = p
	}

	const (
		unvisited = 0
		visiting  = 1
		visited   = 2
	)
	state := make(map[string]int, len(pkgs))
	ordered := make([]*discoveredPkg, 0, len(pkgs))

	var visit func(p *discoveredPkg) error
	visit = func(p *discoveredPkg) error {
		switch state[p.pkgPath] {
		case visiting:
			return fmt.Errorf("%w: import cycle involving %s", ErrTypecheckFailed, p.pkgPath)
		case visited:
			return nil
		}
		state[p.pkgPath] = visiting

		deps := slices.Clone(p.bpkg.Imports)
		slices.Sort(deps)
		for _, impPath := range deps {
			if dep, ok := byPath[impPath]; ok {
				if err := visit(dep); err != nil {
					return err
				}
			}
		}

		state[p.pkgPath] = visited
		ordered = append(ordered, p)
		return nil
	}

	for _, p := range pkgs {
		if err := visit(p); err != nil {
			return nil, err
		}
	}
	return ordered, nil
}

// parsePackageFiles parses filenames inside dir into ast.File trees using fset
// with comments preserved so GoDoc comments remain attached to declarations.
//
// # Parameters
//
//   - fset: Shared token.FileSet for all parsed files in the pass.
//   - dir: Absolute package directory path.
//   - filenames: Base Go filenames selected by go/build for the package.
//
// # Returns
//
// Parsed AST files in deterministic filename order, or ErrTypecheckFailed on
// syntax errors.
//
// # Example
//
//	files, err := parsePackageFiles(fset, "/repo/pkg", []string{"pkg.go"})
//	_, _ = files, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/docrefs/docrefs.go:305 (direct call)
//   - internal/docrefs/docrefs.go:328 (direct call)
//   - internal/docrefs/docrefs.go:352 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func parsePackageFiles(fset *token.FileSet, dir string, filenames []string) ([]*ast.File, error) {
	sortedNames := slices.Clone(filenames)
	slices.Sort(sortedNames)

	files := make([]*ast.File, 0, len(sortedNames))
	for _, name := range sortedNames {
		absPath := filepath.Join(dir, name)
		af, err := parser.ParseFile(fset, absPath, nil, parser.ParseComments)
		if err != nil {
			return nil, fmt.Errorf("%w: parse %s: %w", ErrTypecheckFailed, absPath, err)
		}
		files = append(files, af)
	}
	return files, nil
}

// typecheckPackage runs go/types type-checking on files under pkgPath using imp
// and returns the checked *types.Package and populated *types.Info.
//
// # Parameters
//
//   - fset: Shared token.FileSet matching the parsed AST files.
//   - pkgPath: Canonical package path (or "<pkgPath> [<name>.test]" / "<pkgPath>_test").
//   - files: Parsed AST files belonging to the package.
//   - imp: Importer resolving in-module and standard library packages.
//
// # Returns
//
// Checked *types.Package, *types.Info with Defs/Uses populated, or an error
// wrapping ErrTypecheckFailed if any type error occurs.
//
// # Example
//
//	tpkg, info, err := typecheckPackage(fset, "example.com/app", files, imp)
//	_, _, _ = tpkg, info, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/docrefs/docrefs.go:309 (direct call)
//   - internal/docrefs/docrefs.go:337 (direct call)
//   - internal/docrefs/docrefs.go:369 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func typecheckPackage(fset *token.FileSet, pkgPath string, files []*ast.File, imp types.Importer) (*types.Package, *types.Info, error) {
	info := &types.Info{
		Defs: make(map[*ast.Ident]types.Object),
		Uses: make(map[*ast.Ident]types.Object),
	}

	var typeErrs []string
	cfg := &types.Config{
		Importer: imp,
		Error: func(err error) {
			typeErrs = append(typeErrs, err.Error())
		},
	}

	tpkg, err := cfg.Check(pkgPath, fset, files, info)
	if err != nil || len(typeErrs) > 0 {
		if len(typeErrs) > 0 {
			return nil, nil, fmt.Errorf("%w: %s", ErrTypecheckFailed, strings.Join(typeErrs, "; "))
		}
		return nil, nil, fmt.Errorf("%w: %w", ErrTypecheckFailed, err)
	}
	return tpkg, info, nil
}

// indexReferences records every statically resolved *types.Func reference in
// files into refsBySymbol, distinguishing direct calls from function/method values.
//
// # Parameters
//
//   - fset: Shared token.FileSet for line resolution.
//   - absRoot: Absolute module root for normalizing repository-relative paths.
//   - files: Type-checked AST files to inspect.
//   - info: Populated *types.Info containing Uses mappings.
//   - refsBySymbol: Destination reference map mutated in place.
//
// # Returns
//
// None. Mutates refsBySymbol in place.
//
// # Example
//
//	indexReferences(fset, "/repo", files, info, refsBySymbol)
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/docrefs/docrefs.go:316 (direct call)
//   - internal/docrefs/docrefs.go:345 (direct call)
//   - internal/docrefs/docrefs.go:374 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func indexReferences(fset *token.FileSet, absRoot string, files []*ast.File, info *types.Info, refsBySymbol map[symbolKey]map[Reference]struct{}) {
	// Collect direct CallExpr targets (unwrapping generic IndexExpr/IndexListExpr
	// and ParenExpr wrappers) so generic calls classify as "direct call".
	callFunNodes := make(map[ast.Expr]struct{})
	for _, file := range files {
		ast.Inspect(file, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				callFunNodes[unwrapCallTarget(call.Fun)] = struct{}{}
			}
			return true
		})
	}

	for _, file := range files {
		posFile := fset.Position(file.Package).Filename
		rel, inside := repoRelPath(absRoot, posFile)
		if !inside {
			continue
		}

		ast.Inspect(file, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.CallExpr:
				// Handled via callFunNodes lookup below when visiting Idents/Selectors.
				_ = node
			case *ast.SelectorExpr:
				if obj, ok := info.Uses[node.Sel]; ok {
					if fnObj, ok := obj.(*types.Func); ok {
						key, valid := makeSymbolKey(fnObj.Origin())
						if valid {
							kind := "method value"
							if _, isCall := callFunNodes[node]; isCall {
								kind = "direct call"
							}
							line := fset.Position(node.Sel.Pos()).Line
							addReference(refsBySymbol, key, Reference{RelPath: rel, Line: line, Kind: kind})
						}
					}
				}
				return true
			case *ast.Ident:
				if obj, ok := info.Uses[node]; ok {
					if fnObj, ok := obj.(*types.Func); ok {
						key, valid := makeSymbolKey(fnObj.Origin())
						if valid {
							kind := "function value"
							if _, isCall := callFunNodes[node]; isCall {
								kind = "direct call"
							}
							line := fset.Position(node.Pos()).Line
							addReference(refsBySymbol, key, Reference{RelPath: rel, Line: line, Kind: kind})
						}
					}
				}
			}
			return true
		})
	}
}

// unwrapCallTarget strips parentheses and generic type-argument index wrappers
// from a CallExpr.Fun expression to expose the underlying Ident or SelectorExpr.
//
// # Parameters
//
//   - expr: CallExpr.Fun expression node.
//
// # Returns
//
// Underlying callee expression node.
//
// # Example
//
//	target := unwrapCallTarget(call.Fun)
//	_ = target
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/docrefs/docrefs.go:1059 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func unwrapCallTarget(expr ast.Expr) ast.Expr {
	for {
		switch e := expr.(type) {
		case *ast.ParenExpr:
			expr = e.X
		case *ast.IndexExpr:
			expr = e.X
		case *ast.IndexListExpr:
			expr = e.X
		default:
			return expr
		}
	}
}

// registerDeclaredFiles collects all named function and method declarations from
// files into filesByRel, deduplicating by repo-relative path.
//
// # Parameters
//
//   - fset: Shared token.FileSet for line resolution.
//   - absRoot: Absolute module root directory.
//   - files: Type-checked AST files inside the target pattern scope.
//   - info: Populated *types.Info containing Defs mappings.
//   - filesByRel: Destination map keyed by slash-normalized relative file path.
//
// # Returns
//
// None. Mutates filesByRel in place.
//
// # Example
//
//	registerDeclaredFiles(fset, "/repo", files, info, filesByRel)
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/docrefs/docrefs.go:318 (direct call)
//   - internal/docrefs/docrefs.go:347 (direct call)
//   - internal/docrefs/docrefs.go:376 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func registerDeclaredFiles(fset *token.FileSet, absRoot string, files []*ast.File, info *types.Info, filesByRel map[string]*fileRecord) {
	for _, file := range files {
		posFile := fset.Position(file.Package).Filename
		rel, inside := repoRelPath(absRoot, posFile)
		if !inside {
			continue
		}
		if _, already := filesByRel[rel]; already {
			continue
		}
		rec := &fileRecord{
			absPath: posFile,
			relPath: rel,
			fset:    fset,
			file:    file,
		}
		for _, decl := range file.Decls {
			fnDecl, ok := decl.(*ast.FuncDecl)
			if !ok || fnDecl.Name == nil {
				continue
			}
			obj, ok := info.Defs[fnDecl.Name]
			if !ok {
				continue
			}
			fnObj, ok := obj.(*types.Func)
			if !ok {
				continue
			}
			key, valid := makeSymbolKey(fnObj)
			if !valid {
				continue
			}
			rec.funcs = append(rec.funcs, funcTarget{
				decl:     fnDecl,
				key:      key,
				relPath:  rel,
				declLine: fset.Position(fnDecl.Name.Pos()).Line,
			})
		}
		filesByRel[rel] = rec
	}
}

// moduleImporter resolves imports for a single computeUpdates pass by consulting
// checked in-module packages first, then a single unified gcImporter instance so
// standard library and any external module dependencies share identical
// *types.Package objects. It is single-goroutine scoped and not thread-safe.
type moduleImporter struct {
	fset       *token.FileSet
	absRoot    string
	checked    map[string]*types.Package
	gcImporter types.Importer
	extSeeded  bool
	extExports map[string]string
}

// newModuleImporter constructs a moduleImporter backed by checked in-module
// packages and Go's gc export-data importer. When hasRequires is false (stdlib-
// only modules), stdlib imports resolve directly without external export lookup.
//
// # Parameters
//
//   - fset: Shared token.FileSet used across all packages in the pass.
//   - absRoot: Absolute module root directory for external export-data lookup.
//   - hasRequires: True when go.mod declares external module dependencies.
//   - checked: Map of already type-checked in-module packages keyed by import path.
//
// # Returns
//
// Initialized *moduleImporter.
//
// # Example
//
//	imp := newModuleImporter(fset, "/repo", false, checkedPkgs)
//	_ = imp
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/docrefs/docrefs.go:296 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func newModuleImporter(fset *token.FileSet, absRoot string, hasRequires bool, checked map[string]*types.Package) *moduleImporter {
	m := &moduleImporter{
		fset:       fset,
		absRoot:    absRoot,
		checked:    checked,
		extExports: make(map[string]string),
	}
	if hasRequires {
		// Use one unified gcImporter with lookupExport so transitive stdlib types
		// inside external packages share the exact *types.Package instances.
		m.gcImporter = importer.ForCompiler(fset, "gc", m.lookupExport)
	} else {
		m.gcImporter = importer.ForCompiler(fset, "gc", nil)
	}
	return m
}

// Import resolves path by delegating to ImportFrom with zero source dir and mode.
//
// # Parameters
//
//   - path: Canonical Go package import path.
//
// # Returns
//
// Imported *types.Package or resolution error.
//
// # Example
//
//	pkg, err := imp.Import("fmt")
//	_, _ = pkg, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - No statically resolvable in-repo references found in the stated scope.
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (m *moduleImporter) Import(path string) (*types.Package, error) {
	return m.ImportFrom(path, "", 0)
}

// ImportFrom resolves path by checking in-module checked packages first, then
// the unified gc export-data importer.
//
// # Parameters
//
//   - path: Canonical Go package import path.
//   - dir: Importing package directory (unused for canonical module paths).
//   - mode: Reserved types.ImportMode (must be 0).
//
// # Returns
//
// Imported *types.Package or error when mode != 0 or package cannot be resolved.
//
// # Example
//
//	pkg, err := imp.ImportFrom("fmt", "", 0)
//	_, _ = pkg, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/docrefs/docrefs.go:1302 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (m *moduleImporter) ImportFrom(path, dir string, mode types.ImportMode) (*types.Package, error) {
	_ = dir
	if mode != 0 {
		return nil, fmt.Errorf("unsupported import mode %d", mode)
	}
	if path == "unsafe" {
		return types.Unsafe, nil
	}
	if pkg, ok := m.checked[path]; ok {
		return pkg, nil
	}
	if m.gcImporter != nil {
		return m.gcImporter.Import(path)
	}
	return nil, fmt.Errorf("package %q not found in module or stdlib", path)
}

// lookupExport resolves a package's compiled archive path using `go list -export`
// in absRoot and returns an open reader to its gc export data.
//
// # Parameters
//
//   - path: Canonical Go package import path.
//
// # Returns
//
// Open io.ReadCloser for the package archive, or an error if unavailable.
//
// # Example
//
//	rc, err := imp.lookupExport("fmt")
//	if err == nil {
//		_ = rc.Close()
//	}
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/docrefs/docrefs.go:1272 (function value)
//   - internal/docrefs/docrefs.go:1272 (method value)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (m *moduleImporter) lookupExport(path string) (io.ReadCloser, error) {
	if !m.extSeeded {
		m.extSeeded = true
		seedCmd := exec.Command("go", "list", "-export", "-deps", "-f", "{{if .Export}}{{.ImportPath}}\t{{.Export}}{{end}}", "./...")
		seedCmd.Dir = m.absRoot
		if out, err := seedCmd.Output(); err == nil {
			scanner := bufio.NewScanner(bytes.NewReader(out))
			for scanner.Scan() {
				if pkg, exp, ok := strings.Cut(scanner.Text(), "\t"); ok && pkg != "" && exp != "" {
					m.extExports[pkg] = exp
				}
			}
		}
	}

	exportFile, ok := m.extExports[path]
	if !ok {
		cmd := exec.Command("go", "list", "-export", "-f", "{{.Export}}", "--", path)
		cmd.Dir = m.absRoot
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			msg := strings.TrimSpace(stderr.String())
			if msg == "" {
				msg = err.Error()
			}
			return nil, fmt.Errorf("lookup export for %q: %s", path, msg)
		}
		lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
		if len(lines) != 1 || strings.TrimSpace(lines[0]) == "" {
			return nil, fmt.Errorf("no export data for %q", path)
		}
		exportFile = strings.TrimSpace(lines[0])
		m.extExports[path] = exportFile
	}

	f, err := os.Open(exportFile)
	if err != nil {
		return nil, fmt.Errorf("open export data %q for %q: %w", exportFile, path, err)
	}
	return f, nil
}

// overrideImporter wraps a base types.ImporterFrom to substitute selected
// import paths (used so external *_test packages see internal test exports).
type overrideImporter struct {
	base      types.ImporterFrom
	overrides map[string]*types.Package
}

// Import delegates to ImportFrom with zero source dir and mode.
//
// # Parameters
//
//   - path: Canonical Go package import path.
//
// # Returns
//
// Imported *types.Package or error.
//
// # Example
//
//	pkg, err := ov.Import("example.com/app")
//	_, _ = pkg, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - No statically resolvable in-repo references found in the stated scope.
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (o *overrideImporter) Import(path string) (*types.Package, error) {
	return o.ImportFrom(path, "", 0)
}

// ImportFrom returns an overridden *types.Package when path is present in
// overrides, or delegates to the underlying importer.
//
// # Parameters
//
//   - path: Canonical Go package import path.
//   - dir: Importing package directory.
//   - mode: Reserved types.ImportMode (must be 0).
//
// # Returns
//
// Imported *types.Package or error.
//
// # Example
//
//	pkg, err := ov.ImportFrom("example.com/app", "", 0)
//	_, _ = pkg, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/docrefs/docrefs.go:1447 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func (o *overrideImporter) ImportFrom(path, dir string, mode types.ImportMode) (*types.Package, error) {
	if pkg, ok := o.overrides[path]; ok {
		return pkg, nil
	}
	return o.base.ImportFrom(path, dir, mode)
}

type fileRecord struct {
	absPath string
	relPath string
	fset    *token.FileSet
	file    *ast.File
	funcs   []funcTarget
}

type textEdit struct {
	start int
	end   int
	repl  string
}

// rewriteFileUsedBy computes splice edits replacing only the trailing
// "# Used By" block inside each named function/method's GoDoc comment.
//
// # Parameters
//
//   - src: Original on-disk file bytes.
//   - rec: Parsed AST metadata for the file.
//   - refsBySymbol: Verified reference map indexed by symbolKey.
//
// # Returns
//
// Rewritten bytes, any missing-doc drifts, count of indexed functions, and error.
//
// # Example
//
//	out, missing, n, err := rewriteFileUsedBy(src, rec, refs)
//	_, _, _, _ = out, missing, n, err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/docrefs/docrefs.go:401 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func rewriteFileUsedBy(src []byte, rec *fileRecord, refsBySymbol map[symbolKey]map[Reference]struct{}) ([]byte, []Drift, int, error) {
	var edits []textEdit
	var missing []Drift
	indexed := 0

	tokFile := rec.fset.File(rec.file.Pos())
	if tokFile == nil {
		return src, nil, 0, nil
	}

	for _, fn := range rec.funcs {
		indexed++
		if fn.decl.Doc == nil || len(fn.decl.Doc.List) == 0 {
			missing = append(missing, Drift{
				RelPath: fmt.Sprintf("%s:%d", rec.relPath, fn.declLine),
				Reason:  fmt.Sprintf("function %q lacks a GoDoc comment", fn.decl.Name.Name),
			})
			continue
		}

		refs := sortedRefsFor(refsBySymbol[fn.key], fn.relPath, fn.declLine)
		newBlock := formatUsedBySection(fn.decl.Name.Name, fn.decl.Recv != nil, refs)

		// Locate an existing "// # Used By" heading inside fn.decl.Doc; if found,
		// replace from that heading through the end of the doc comment group.
		// Otherwise append the generated block cleanly at the end of fn.decl.Doc.
		docList := fn.decl.Doc.List
		usedByIdx := -1
		for i, c := range docList {
			if strings.TrimSpace(c.Text) == usedByHeader {
				usedByIdx = i
				break
			}
		}

		if usedByIdx >= 0 {
			startOff := tokFile.Offset(docList[usedByIdx].Pos())
			endOff := tokFile.Offset(docList[len(docList)-1].End())
			edits = append(edits, textEdit{start: startOff, end: endOff, repl: newBlock})
		} else {
			endOff := tokFile.Offset(docList[len(docList)-1].End())
			edits = append(edits, textEdit{start: endOff, end: endOff, repl: "\n//\n" + newBlock})
		}
	}

	if len(edits) == 0 {
		return src, missing, indexed, nil
	}

	// Apply splices from highest offset to lowest so earlier offsets remain valid.
	slices.SortFunc(edits, func(a, b textEdit) int {
		return b.start - a.start
	})
	out := slices.Clone(src)
	for _, ed := range edits {
		if ed.start < 0 || ed.end > len(out) || ed.start > ed.end {
			return nil, nil, indexed, fmt.Errorf("invalid splice range [%d:%d] for file len %d", ed.start, ed.end, len(out))
		}
		var next bytes.Buffer
		next.Grow(len(out) - (ed.end - ed.start) + len(ed.repl))
		next.Write(out[:ed.start])
		next.WriteString(ed.repl)
		next.Write(out[ed.end:])
		out = next.Bytes()
	}
	return out, missing, indexed, nil
}

// formatUsedBySection renders the canonical GoDoc "# Used By" block.
//
// # Parameters
//
//   - name: Declared Go function or method name.
//   - isMethod: True when the declaration has a receiver.
//   - refs: Sorted, deduplicated in-repository static references.
//
// # Returns
//
// Multi-line "//"-prefixed comment block without trailing newline.
//
// # Example
//
//	block := formatUsedBySection("ParseEndpoint", false, nil)
//	_ = block
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/docrefs/docrefs.go:1542 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func formatUsedBySection(name string, isMethod bool, refs []Reference) string {
	var b strings.Builder
	b.WriteString(usedByHeader + "\n")
	b.WriteString("//\n")
	b.WriteString("// Generated from repository symbol references; do not edit these lines.\n")
	b.WriteString("//\n")

	switch {
	case len(refs) > 0:
		for _, r := range refs {
			fmt.Fprintf(&b, "//   - %s:%d (%s)\n", r.RelPath, r.Line, r.Kind)
		}
	case !isMethod && (name == "main" || name == "init"):
		b.WriteString("//   - Invoked by the Go runtime at program startup.\n")
	case !isMethod && isGoTestEntrypoint(name):
		b.WriteString("//   - Invoked by the Go test runner (`go test`).\n")
	default:
		b.WriteString("//   - No statically resolvable in-repo references found in the stated scope.\n")
	}

	b.WriteString("//\n")
	b.WriteString(scopeFooter)
	return b.String()
}

// isGoTestEntrypoint reports whether name matches a standard Go test,
// benchmark, fuzz, or executable example entrypoint prefix.
//
// # Parameters
//
//   - name: Top-level function identifier.
//
// # Returns
//
// true if go test discovers and runs this function directly.
//
// # Example
//
//	_ = isGoTestEntrypoint("TestFoo") // true
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/docrefs/docrefs.go:1627 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func isGoTestEntrypoint(name string) bool {
	return strings.HasPrefix(name, "Test") ||
		strings.HasPrefix(name, "Benchmark") ||
		strings.HasPrefix(name, "Fuzz") ||
		strings.HasPrefix(name, "Example")
}

// makeSymbolKey derives a stable, receiver-qualified symbolKey from a
// *types.Func, normalizing test-package suffixes ("_test" stays distinct).
//
// # Parameters
//
//   - fn: Type-checked *types.Func symbol.
//
// # Returns
//
// symbolKey and true if fn belongs to a named package; zero and false otherwise.
//
// # Example
//
//	key, ok := makeSymbolKey(fnObj)
//	_, _ = key, ok
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/docrefs/docrefs.go:1080 (direct call)
//   - internal/docrefs/docrefs.go:1095 (direct call)
//   - internal/docrefs/docrefs.go:1207 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func makeSymbolKey(fn *types.Func) (symbolKey, bool) {
	if fn == nil || fn.Pkg() == nil {
		return symbolKey{}, false
	}
	pkgPath := fn.Pkg().Path()
	// Strip the synthetic "[name.test]" variant suffix used when type-checking
	// internal tests so calls from foo_test.go match declarations in foo.go.
	if idx := strings.Index(pkgPath, " ["); idx > 0 {
		pkgPath = pkgPath[:idx]
	}

	recvType := ""
	if sig, ok := fn.Type().(*types.Signature); ok && sig.Recv() != nil {
		recvType = receiverTypeName(sig.Recv().Type())
	}
	return symbolKey{
		pkgPath:  pkgPath,
		recvType: recvType,
		name:     fn.Name(),
	}, true
}

// receiverTypeName extracts the base declared type name from a method receiver
// (unwrapping pointer indirections and generic type instantiations).
//
// # Parameters
//
//   - t: Receiver types.Type from *types.Signature.Recv().
//
// # Returns
//
// Canonical receiver type name string.
//
// # Example
//
//	_ = receiverTypeName(sig.Recv().Type())
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/docrefs/docrefs.go:1705 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func receiverTypeName(t types.Type) string {
	if ptr, ok := t.(*types.Pointer); ok {
		t = ptr.Elem()
	}
	if named, ok := t.(*types.Named); ok && named.Obj() != nil {
		return named.Obj().Name()
	}
	return t.String()
}

// addReference inserts ref into the deduplicated set for key.
//
// # Parameters
//
//   - m: Reference index map.
//   - key: Target symbol identity.
//   - ref: Reference location and classification.
//
// # Returns
//
// None. Mutates m in place.
//
// # Example
//
//	addReference(refs, key, ref)
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/docrefs/docrefs.go:1087 (direct call)
//   - internal/docrefs/docrefs.go:1102 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func addReference(m map[symbolKey]map[Reference]struct{}, key symbolKey, ref Reference) {
	set := m[key]
	if set == nil {
		set = make(map[Reference]struct{})
		m[key] = set
	}
	// Prefer "direct call" when both SelectorExpr and Ident resolve on the same line.
	if ref.Kind == "direct call" {
		delete(set, Reference{RelPath: ref.RelPath, Line: ref.Line, Kind: "function value"})
		delete(set, Reference{RelPath: ref.RelPath, Line: ref.Line, Kind: "method value"})
	} else {
		if _, hasDirect := set[Reference{RelPath: ref.RelPath, Line: ref.Line, Kind: "direct call"}]; hasDirect {
			return
		}
	}
	set[ref] = struct{}{}
}

// sortedRefsFor returns a deterministically sorted slice of references
// excluding the symbol's own declaration line.
//
// # Parameters
//
//   - set: Reference set for a symbolKey.
//   - declRel: Declaration's repo-relative path.
//   - declLine: Declaration's 1-based line number.
//
// # Returns
//
// Sorted slice of Reference values.
//
// # Example
//
//	refs := sortedRefsFor(set, "internal/foo/foo.go", 42)
//	_ = refs
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/docrefs/docrefs.go:1541 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func sortedRefsFor(set map[Reference]struct{}, declRel string, declLine int) []Reference {
	if len(set) == 0 {
		return nil
	}
	out := make([]Reference, 0, len(set))
	for r := range set {
		if r.RelPath == declRel && r.Line == declLine {
			continue
		}
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b Reference) int {
		if c := strings.Compare(a.RelPath, b.RelPath); c != 0 {
			return c
		}
		if a.Line != b.Line {
			return a.Line - b.Line
		}
		return strings.Compare(a.Kind, b.Kind)
	})
	return out
}

// repoRelPath computes a slash-normalized path relative to absRoot and reports
// whether target lies inside absRoot.
//
// # Parameters
//
//   - absRoot: Absolute repository root path.
//   - target: Absolute path of a Go source file or directory.
//
// # Returns
//
// Normalized relative path and true if inside absRoot, or ("", false).
//
// # Example
//
//	rel, ok := repoRelPath("/repo", "/repo/cmd/fleet/main.go")
//	_, _ = rel, ok
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/docrefs/docrefs.go:686 (direct call)
//   - internal/docrefs/docrefs.go:806 (direct call)
//   - internal/docrefs/docrefs.go:1067 (direct call)
//   - internal/docrefs/docrefs.go:1181 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func repoRelPath(absRoot, target string) (string, bool) {
	if target == "" {
		return "", false
	}
	rel, err := filepath.Rel(absRoot, target)
	if err != nil {
		return "", false
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", false
	}
	return filepath.ToSlash(rel), true
}

// writeFilePreservingMode atomically replaces path with content while
// preserving existing file permissions.
//
// # Parameters
//
//   - path: Target Go source file path.
//   - content: Formatted file bytes to write.
//
// # Returns
//
// Any filesystem error encountered during temp creation, write, sync, or rename.
//
// # Example
//
//	err := writeFilePreservingMode("internal/foo/foo.go", formatted)
//	_ = err
//
// # Used By
//
// Generated from repository symbol references; do not edit these lines.
//
//   - internal/docrefs/docrefs.go:133 (direct call)
//
// Scope: current module including tests (default build tags; non-host build-tagged files excluded); runtime/interface/external uses are not exhaustive.
func writeFilePreservingMode(path string, content []byte) (err error) {
	perm := os.FileMode(0o644)
	if fi, statErr := os.Stat(path); statErr == nil {
		perm = fi.Mode().Perm()
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".docrefs-*")
	if err != nil {
		return fmt.Errorf("create temp file in %q: %w", dir, err)
	}
	tmpName := tmp.Name()
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if _, err = tmp.Write(content); err != nil {
		return fmt.Errorf("write temp file %q: %w", tmpName, err)
	}
	if err = tmp.Chmod(perm); err != nil {
		return fmt.Errorf("chmod temp file %q: %w", tmpName, err)
	}
	if err = tmp.Sync(); err != nil {
		return fmt.Errorf("sync temp file %q: %w", tmpName, err)
	}
	if err = tmp.Close(); err != nil {
		return fmt.Errorf("close temp file %q: %w", tmpName, err)
	}
	if err = os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("replace %q: %w", path, err)
	}
	return nil
}
