package checkov

import (
	"os"
	"path/filepath"
	"testing"
)

func writeFile(t *testing.T, dir, name, content string) {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestHasIaCFiles(t *testing.T) {
	tests := []struct {
		name  string
		setup func(t *testing.T, dir string)
		want  bool
	}{
		{
			name:  "empty dir",
			setup: func(t *testing.T, dir string) {},
			want:  false,
		},
		{
			name: "unrelated files only",
			setup: func(t *testing.T, dir string) {
				writeFile(t, dir, "main.go", "package main\n")
				writeFile(t, dir, "README.md", "# hi\n")
			},
			want: false,
		},
		{
			name: "terraform file",
			setup: func(t *testing.T, dir string) {
				writeFile(t, dir, "main.tf", `resource "aws_s3_bucket" "x" {}`)
			},
			want: true,
		},
		{
			name: "terraform json file",
			setup: func(t *testing.T, dir string) {
				writeFile(t, dir, "main.tf.json", `{}`)
			},
			want: true,
		},
		{
			name: "dockerfile",
			setup: func(t *testing.T, dir string) {
				writeFile(t, dir, "Dockerfile", "FROM scratch\n")
			},
			want: true,
		},
		{
			name: "suffixed dockerfile",
			setup: func(t *testing.T, dir string) {
				writeFile(t, dir, "Dockerfile.prod", "FROM scratch\n")
			},
			want: true,
		},
		{
			name: "helm chart",
			setup: func(t *testing.T, dir string) {
				writeFile(t, dir, filepath.Join("chart", "Chart.yaml"), "apiVersion: v2\nname: x\n")
			},
			want: true,
		},
		{
			name: "plain yaml alone is not enough",
			setup: func(t *testing.T, dir string) {
				writeFile(t, dir, "ci.yml", "name: CI\non: push\njobs: {}\n")
			},
			want: false,
		},
		{
			name: "kubernetes manifest",
			setup: func(t *testing.T, dir string) {
				writeFile(t, dir, "deploy.yaml", "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: x\n")
			},
			want: true,
		},
		{
			name: "tf file only inside a skipped dir does not count",
			setup: func(t *testing.T, dir string) {
				writeFile(t, dir, filepath.Join(".git", "main.tf"), `resource "x" "y" {}`)
				writeFile(t, dir, filepath.Join("node_modules", "pkg", "main.tf"), `resource "x" "y" {}`)
			},
			want: false,
		},
		{
			name: "tf file alongside a skipped dir still counts",
			setup: func(t *testing.T, dir string) {
				writeFile(t, dir, filepath.Join(".git", "ignored.tf"), `resource "x" "y" {}`)
				writeFile(t, dir, "main.tf", `resource "x" "y" {}`)
			},
			want: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			tc.setup(t, dir)
			got, err := HasIaCFiles(dir)
			if err != nil {
				t.Fatalf("HasIaCFiles: %v", err)
			}
			if got != tc.want {
				t.Fatalf("HasIaCFiles = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestHasIaCFilesNonexistentDir(t *testing.T) {
	_, err := HasIaCFiles(filepath.Join(t.TempDir(), "does-not-exist"))
	if err == nil {
		t.Fatal("want an error for a nonexistent directory, got nil")
	}
}
