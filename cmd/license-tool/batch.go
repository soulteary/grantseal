package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/soulteary/grantseal/v2/internal/issuer"
	"github.com/soulteary/grantseal/v2/pkg/license"
)

const (
	maxBatchItems = 1000
	maxBatchBytes = 1 << 20
)

type batchItem struct {
	Config  string `json:"config"`
	Request string `json:"request,omitempty"`
	Out     string `json:"out"`
}

type batchJob struct {
	out string
	req issuer.IssueRequest
}

func cmdBatch(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("batch", flag.ContinueOnError)
	fs.SetOutput(stderr)
	algorithm := algorithmFlag(fs)
	manifest := fs.String("manifest", "", "path to a JSON manifest of config, optional request and out entries")
	key := fs.String("key", "", "private key shared by every item")
	outDir := fs.String("out-dir", "", "new output directory under an existing parent")
	jsonOut := fs.Bool("json", false, "print a JSON summary")
	if err := parseFlags(fs, args); err != nil {
		return commandError(stdout, *jsonOut, err)
	}
	files, err := issueBatch(*manifest, *key, *outDir, fs.NArg(), *algorithm)
	if err != nil {
		return commandError(stdout, *jsonOut, err)
	}
	if *jsonOut {
		return writeJSON(stdout, map[string]any{
			"status": "issued", "code": license.CodeOK, "count": len(files), "out_dir": *outDir, "files": files,
		})
	}
	return writeLine(stdout, fmt.Sprintf("issued %d licenses -> %s", len(files), *outDir))
}

// issueBatch validates every input before loading the private key. Signing uses
// the same in-memory requests, even if a source file is subsequently edited.
func issueBatch(manifest, key, outDir string, extraArgs int, algorithm license.Algorithm) ([]string, error) {
	if extraArgs != 0 || manifest == "" || key == "" || outDir == "" {
		return nil, usageErrorf("batch: expected -manifest, -key and -out-dir with no positional arguments")
	}
	outDir = filepath.Clean(outDir)
	if _, err := os.Lstat(outDir); err == nil {
		return nil, fmt.Errorf("batch: output %q already exists", outDir)
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("batch: check output: %w", err)
	}
	keyID, jobs, err := prepareBatch(manifest, algorithm)
	if err != nil {
		return nil, err
	}
	signer, err := issuer.LoadDocumentSigner(algorithm, keyID, key)
	if err != nil {
		return nil, err
	}
	return publishBatch(outDir, signer, jobs)
}

func prepareBatch(path string, algorithm license.Algorithm) (string, []batchJob, error) {
	data, err := readFileBounded(path, "manifest", maxBatchBytes)
	if err != nil {
		return "", nil, err
	}
	var manifest struct {
		Items []batchItem `json:"items"`
	}
	if err := license.DecodeStrictJSON(data, &manifest, maxBatchBytes); err != nil {
		return "", nil, &usageError{msg: "batch: parse manifest", err: err}
	}
	if len(manifest.Items) == 0 || len(manifest.Items) > maxBatchItems {
		return "", nil, usageErrorf("batch: expected 1 to %d items", maxBatchItems)
	}

	var keyID string
	jobs := make([]batchJob, len(manifest.Items))
	names, ids := make(map[string]bool), make(map[string]bool)
	for i, item := range manifest.Items {
		name := strings.ToLower(item.Out)
		if !validBatchName(item.Out) || names[name] {
			return "", nil, usageErrorf("batch: item %d: invalid or duplicate output filename %q", i+1, item.Out)
		}
		names[name] = true
		kid, req, err := loadBatchItem(filepath.Dir(path), item, algorithm)
		if err != nil {
			return "", nil, fmt.Errorf("batch: item %d: %w", i+1, err)
		}
		if i > 0 && kid != keyID {
			return "", nil, usageErrorf("batch: item %d: all configs must use the same key_id", i+1)
		}
		keyID = kid
		if req.LicenseID != "" {
			if ids[req.LicenseID] {
				return "", nil, usageErrorf("batch: item %d: duplicate license_id", i+1)
			}
			ids[req.LicenseID] = true
		}
		jobs[i] = batchJob{out: item.Out, req: req}
	}
	return keyID, jobs, nil
}

func validBatchName(name string) bool {
	return filepath.IsLocal(name) && !strings.ContainsAny(name, `/\:*?"<>|`) &&
		strings.TrimSpace(name) == name && !strings.HasSuffix(name, ".") &&
		strings.IndexFunc(name, unicode.IsControl) < 0
}

func loadBatchItem(dir string, item batchItem, algorithm license.Algorithm) (string, issuer.IssueRequest, error) {
	if !filepath.IsLocal(item.Config) || (item.Request != "" && !filepath.IsLocal(item.Request)) {
		return "", issuer.IssueRequest{}, usageErrorf("config and request paths must be relative to the manifest directory")
	}
	request := ""
	if item.Request != "" {
		request = filepath.Join(dir, item.Request)
	}
	return loadIssueRequest(filepath.Join(dir, item.Config), "", request, algorithm)
}

// Keep the staging directory on the same filesystem as the destination.
// Only the completed directory is renamed into place. A parent sync failure
// after the rename cannot be rolled back and is reported as such.
func publishBatch(outDir string, signer *issuer.DocumentSigner, jobs []batchJob) ([]string, error) {
	parent := filepath.Dir(outDir)
	stage, err := os.MkdirTemp(parent, ".grantseal-batch-*")
	if err != nil {
		return nil, fmt.Errorf("batch: create staging directory: %w", err)
	}
	published := false
	defer func() {
		if !published {
			_ = os.RemoveAll(stage)
		}
	}()

	files := make([]string, len(jobs))
	for i, job := range jobs {
		data, err := signIssueRequest(signer, job.req)
		if err != nil {
			return nil, fmt.Errorf("batch: sign item %d: %w", i+1, err)
		}
		if err := writeExclusive(filepath.Join(stage, job.out), data, 0o644); err != nil {
			return nil, fmt.Errorf("batch: write item %d: %w", i+1, err)
		}
		files[i] = job.out
	}
	if err := fsRename(stage, outDir); err != nil {
		return nil, fmt.Errorf("batch: publish directory: %w", err)
	}
	published = true
	if err := fsyncDir(parent); err != nil {
		return nil, fmt.Errorf("batch: directory published, parent sync failed: %w", err)
	}
	return files, nil
}
