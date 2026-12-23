package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"cloud-security-scanner/internal/collect/fixture"
	k8scol "cloud-security-scanner/internal/collect/k8s"
	"cloud-security-scanner/internal/domain"
)

// LabelFile is a set of expected verdicts on named Kubernetes objects, written
// from the manifests before the scanner runs (lab/external/kubernetes-goat, lab/kubernetes).
type LabelFile struct {
	Version   string            `json:"version"`
	Source    map[string]string `json:"source"`
	WrittenAt string            `json:"written_at"`
	Method    string            `json:"method"`
	Files     []string          `json:"files"`
	Labels    []Label           `json:"labels"`
}

// Label is one expected verdict.
type Label struct {
	CaseID         string        `json:"case_id"`
	File           string        `json:"file"`
	Kind           string        `json:"kind"`
	Namespace      string        `json:"namespace"`
	Name           string        `json:"name"`
	PolicyID       string        `json:"policy_id"`
	ExpectedStatus domain.Status `json:"expected_status"`
	Reason         string        `json:"reason"`
}

// LabelReport compares one scan with a label file.
type LabelReport struct {
	Labels      string                   `json:"labels"`
	LabelsHash  string                   `json:"labels_sha256"`
	Input       string                   `json:"input"`
	Policy      string                   `json:"policy_bundle"`
	Overall     LabelMetrics             `json:"overall"`
	PerRule     map[string]*LabelMetrics `json:"per_rule"`
	Mismatches  []LabelMismatch          `json:"mismatches"`
	Unlabelled  int                      `json:"unlabelled_evaluations"`
	GeneratedAt time.Time                `json:"generated_at"`
}

// LabelMetrics follow SPEC §17 (UNKNOWN/ERROR on an expected FAIL count as FN).
type LabelMetrics struct {
	Cases     int      `json:"cases"`
	Agreement int      `json:"status_agreement"`
	TP        int      `json:"tp"`
	FP        int      `json:"fp"`
	FN        int      `json:"fn"`
	Precision *float64 `json:"precision"`
	Recall    *float64 `json:"recall"`
}

// LabelMismatch is a disagreement between the scanner and a label.
type LabelMismatch struct {
	CaseID   string        `json:"case_id"`
	PolicyID string        `json:"policy_id"`
	Object   string        `json:"object"`
	Expected domain.Status `json:"expected"`
	Got      domain.Status `json:"got"`
	Code     string        `json:"reason_code"`
}

func (m *LabelMetrics) add(exp, got domain.Status) {
	m.Cases++
	if exp == got {
		m.Agreement++
	}
	switch {
	case exp == domain.StatusFail && got == domain.StatusFail:
		m.TP++
	case exp != domain.StatusFail && got == domain.StatusFail:
		m.FP++
	case exp == domain.StatusFail:
		m.FN++
	}
}

func (m *LabelMetrics) finish() {
	if d := m.TP + m.FP; d > 0 {
		v := float64(m.TP) / float64(d)
		m.Precision = &v
	}
	if d := m.TP + m.FN; d > 0 {
		v := float64(m.TP) / float64(d)
		m.Recall = &v
	}
}

// objectID identifies a Kubernetes object by region (namespace or "global") and kind/name.
func objectID(kind, namespace, name string) string {
	switch kind {
	case "Namespace", "ClusterRole", "ClusterRoleBinding":
		namespace = k8scol.Global
	}
	return namespace + "|" + kind + "/" + name
}

func readLabels(path string) (*LabelFile, string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(b)
	hash := hex.EncodeToString(sum[:])
	if want, err := os.ReadFile(strings.TrimSuffix(path, ".json") + ".sha256"); err == nil {
		if f := strings.Fields(string(want)); len(f) > 0 && f[0] != hash {
			return nil, hash, fmt.Errorf("labels %s changed after they were frozen", path)
		}
	}
	var lf LabelFile
	if err := json.Unmarshal(b, &lf); err != nil {
		return nil, hash, err
	}
	return &lf, hash, nil
}

func cmdLabels(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("labels", flag.ContinueOnError)
	labelsPath := fs.String("labels", "", "label file (JSON with a .sha256 next to it)")
	root := fs.String("root", "", "directory the label file's \"files\" are relative to (offline manifests)")
	kubeContext := fs.String("kube-context", "", "compare a live cluster instead (read-only)")
	kubeconfig := fs.String("kubeconfig", "", "kubeconfig for --kube-context")
	namespaces := fs.String("namespaces", "", "namespace allow list for --kube-context")
	out := fs.String("out", "", "write the JSON report here (and a .md next to it)")
	strict := fs.Bool("strict", false, "exit with an error when any verdict disagrees with its label")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *labelsPath == "" || (*root == "") == (*kubeContext == "") {
		return errors.New("--labels and exactly one of --root or --kube-context are required")
	}
	lf, hash, err := readLabels(*labelsPath)
	if err != nil {
		return err
	}
	at := time.Now().UTC()
	var loaded *fixture.Loaded
	if *root != "" {
		files := make([]k8scol.File, 0, len(lf.Files))
		for _, f := range lf.Files {
			b, err := os.ReadFile(filepath.Join(*root, filepath.FromSlash(f)))
			if err != nil {
				return err
			}
			files = append(files, k8scol.File{Name: f, Data: b})
		}
		m, err := k8scol.LoadManifests(files, "labels/"+lf.Version, at, k8scol.DefaultManifestLimits)
		if err != nil {
			return err
		}
		loaded = &fixture.Loaded{Provider: k8scol.Provider, Scope: "labels/" + lf.Version, Label: fmt.Sprintf("manifests (%d files)", m.Files),
			Records: m.Records, Coverage: m.Coverage, ObservedAt: at, InputHash: m.Hash}
	} else {
		loaded, err = collectKubernetes(ctx, *kubeconfig, k8scol.Scope{Context: *kubeContext, Namespaces: splitList(*namespaces)})
		if err != nil {
			return err
		}
	}
	res, _, err := runLoaded(ctx, loaded, "", loaded.Scope, at)
	if err != nil {
		return err
	}
	keyToObject := map[string]string{}
	for _, r := range res.Resources {
		keyToObject[r.Key] = r.Region + "|" + r.NativeID
	}
	got := map[string]domain.Evaluation{}
	for _, ev := range res.Evaluations {
		if ev.CoverageRule {
			continue
		}
		got[keyToObject[ev.ResourceKey]+"|"+ev.PolicyID] = ev
	}
	rep := &LabelReport{Labels: lf.Version, LabelsHash: hash, Input: loaded.Label, Policy: res.PolicyVersion,
		PerRule: map[string]*LabelMetrics{}, Mismatches: []LabelMismatch{}, GeneratedAt: at}
	seen := map[string]bool{}
	for _, l := range lf.Labels {
		id := objectID(l.Kind, l.Namespace, l.Name) + "|" + l.PolicyID
		seen[id] = true
		ev, ok := got[id]
		status, code := ev.Status, ev.ReasonCode
		if !ok {
			status, code = domain.StatusError, "NOT_EVALUATED"
		}
		m := rep.PerRule[l.PolicyID]
		if m == nil {
			m = &LabelMetrics{}
			rep.PerRule[l.PolicyID] = m
		}
		m.add(l.ExpectedStatus, status)
		rep.Overall.add(l.ExpectedStatus, status)
		if status != l.ExpectedStatus {
			rep.Mismatches = append(rep.Mismatches, LabelMismatch{CaseID: l.CaseID, PolicyID: l.PolicyID,
				Object: objectID(l.Kind, l.Namespace, l.Name), Expected: l.ExpectedStatus, Got: status, Code: code})
		}
	}
	for id := range got {
		if !seen[id] {
			rep.Unlabelled++
		}
	}
	rep.Overall.finish()
	for _, m := range rep.PerRule {
		m.finish()
	}
	if *out == "" {
		if _, err := fmt.Fprint(stdout, rep.markdown()); err != nil {
			return err
		}
	} else {
		b, _ := json.MarshalIndent(rep, "", "  ")
		if err := writeOut(*out, stdout, append(b, '\n')); err != nil {
			return err
		}
		if err := writeOut(strings.TrimSuffix(*out, ".json")+".md", stdout, []byte(rep.markdown())); err != nil {
			return err
		}
	}
	if *strict && len(rep.Mismatches) > 0 {
		return fmt.Errorf("%d verdicts disagree with their labels", len(rep.Mismatches))
	}
	return nil
}

func (r *LabelReport) markdown() string {
	var b strings.Builder
	f := func(p *float64) string {
		if p == nil {
			return "N/A"
		}
		return fmt.Sprintf("%.3f", *p)
	}
	o := r.Overall
	fmt.Fprintf(&b, "# Labels %s vs scanner\n\nLabels sha256 `%s`; input: %s; policy bundle `%s`.\n\n", r.Labels, r.LabelsHash, r.Input, r.Policy)
	fmt.Fprintf(&b, "Overall: %d labelled verdicts, status agreement %d/%d, TP %d, FP %d, FN %d, precision %s, recall %s. Evaluations without a label: %d.\n\n",
		o.Cases, o.Agreement, o.Cases, o.TP, o.FP, o.FN, f(o.Precision), f(o.Recall), r.Unlabelled)
	b.WriteString("| rule | cases | agreement | TP | FP | FN | precision | recall |\n|---|---|---|---|---|---|---|---|\n")
	ids := make([]string, 0, len(r.PerRule))
	for id := range r.PerRule {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		m := r.PerRule[id]
		fmt.Fprintf(&b, "| %s | %d | %d/%d | %d | %d | %d | %s | %s |\n", id, m.Cases, m.Agreement, m.Cases, m.TP, m.FP, m.FN, f(m.Precision), f(m.Recall))
	}
	b.WriteString("\n## Mismatches\n\n")
	if len(r.Mismatches) == 0 {
		b.WriteString("None.\n")
	}
	for _, m := range r.Mismatches {
		fmt.Fprintf(&b, "- %s %s %s: expected %s, got %s (%s)\n", m.CaseID, m.PolicyID, m.Object, m.Expected, m.Got, m.Code)
	}
	return b.String()
}
