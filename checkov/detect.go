package checkov

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// iacSkipDirs are directories never worth descending into when looking for
// IaC files: nothing Checkov has rules for lives there, and skipping them
// keeps HasIaCFiles cheap even on large repos with big dependency trees.
var iacSkipDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"vendor":       true,
	".terraform":   true,
	"dist":         true,
	"build":        true,
	".next":        true,
	"__pycache__":  true,
}

// iacScanCap bounds how many directory entries HasIaCFiles will visit before
// giving up and reporting "nothing found" -- a safety valve for
// pathologically large repos, not a limit expected to matter in practice.
const iacScanCap = 50000

// manifestSniffBytes caps how much of a candidate YAML file
// looksLikeKubernetesManifest reads: apiVersion/kind always sit near the top
// of a real manifest, so there is no reason to read a large file in full.
const manifestSniffBytes = 4096

// HasIaCFiles reports whether workDir contains any file Checkov has rules
// for: Terraform (.tf/.tf.json), a Helm chart (a Chart.yaml/Chart.yml at any
// level), a Dockerfile, or a Kubernetes manifest. A bare .yaml/.yml
// extension alone is not enough evidence for that last case -- CI workflow
// files, docker-compose files, and plenty of other non-Kubernetes YAML live
// in most repos -- so those are confirmed by sniffing the file for the
// "apiVersion:"/"kind:" keys every Kubernetes manifest has.
//
// It stops at the first qualifying file, so a repo with nothing for Checkov
// to check only pays the cost of walking the tree once, and a repo with
// plenty pays only the cost of finding the first hit.
func HasIaCFiles(workDir string) (bool, error) {
	found := false
	visited := 0

	err := filepath.WalkDir(workDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if d == nil {
				return err // the walk root itself couldn't be stat'd -- a real problem
			}
			if d.IsDir() {
				return fs.SkipDir // an unreadable subdirectory; skip it, don't fail the whole scan
			}
			return nil
		}
		if found || visited > iacScanCap {
			return fs.SkipAll
		}
		visited++

		name := d.Name()
		if d.IsDir() {
			if path != workDir && (iacSkipDirs[name] || strings.HasPrefix(name, ".")) {
				return fs.SkipDir
			}
			return nil
		}

		switch {
		case strings.HasSuffix(name, ".tf"), strings.HasSuffix(name, ".tf.json"):
			found = true
		case name == "Chart.yaml" || name == "Chart.yml":
			found = true
		case name == "Dockerfile" || strings.HasPrefix(name, "Dockerfile."):
			found = true
		case strings.HasSuffix(name, ".yaml") || strings.HasSuffix(name, ".yml"):
			if looksLikeKubernetesManifest(path) {
				found = true
			}
		}
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("checkov: scan %s for IaC files: %w", workDir, err)
	}
	return found, nil
}

// looksLikeKubernetesManifest sniffs the start of a YAML file for the two
// keys every Kubernetes manifest has. It never returns an error: a file it
// can't open or read is just not treated as a manifest.
func looksLikeKubernetesManifest(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()

	buf := make([]byte, manifestSniffBytes)
	n, _ := f.Read(buf)
	content := string(buf[:n])
	return strings.Contains(content, "apiVersion:") && strings.Contains(content, "kind:")
}
