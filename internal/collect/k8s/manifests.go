package k8s

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/yaml"

	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/redact"
)

// ManifestLimits bound what the importer reads.
type ManifestLimits struct {
	MaxFiles     int
	MaxFileBytes int64
	MaxTotal     int64
	MaxDocuments int
}

// DefaultManifestLimits suit a repository of manifests on a laptop.
var DefaultManifestLimits = ManifestLimits{MaxFiles: 2000, MaxFileBytes: 4 << 20, MaxTotal: 64 << 20, MaxDocuments: 20000}

// removedAPIs maps kinds still found in manifests under API versions the API
// server no longer serves to the current version with the same pod template or
// rules; such documents are read as the current version and counted in coverage.
var removedAPIs = map[string]map[string]string{
	"CronJob":            {"batch/v1beta1": "batch/v1", "batch/v2alpha1": "batch/v1"},
	"Deployment":         {"extensions/v1beta1": "apps/v1", "apps/v1beta1": "apps/v1", "apps/v1beta2": "apps/v1"},
	"DaemonSet":          {"extensions/v1beta1": "apps/v1", "apps/v1beta2": "apps/v1"},
	"ReplicaSet":         {"extensions/v1beta1": "apps/v1", "apps/v1beta2": "apps/v1"},
	"StatefulSet":        {"apps/v1beta1": "apps/v1", "apps/v1beta2": "apps/v1"},
	"NetworkPolicy":      {"extensions/v1beta1": "networking.k8s.io/v1"},
	"Ingress":            {"extensions/v1beta1": "networking.k8s.io/v1", "networking.k8s.io/v1beta1": "networking.k8s.io/v1"}, // hosts and tls keep their shape
	"Role":               {"rbac.authorization.k8s.io/v1beta1": "rbac.authorization.k8s.io/v1", "rbac.authorization.k8s.io/v1alpha1": "rbac.authorization.k8s.io/v1"},
	"ClusterRole":        {"rbac.authorization.k8s.io/v1beta1": "rbac.authorization.k8s.io/v1", "rbac.authorization.k8s.io/v1alpha1": "rbac.authorization.k8s.io/v1"},
	"RoleBinding":        {"rbac.authorization.k8s.io/v1beta1": "rbac.authorization.k8s.io/v1", "rbac.authorization.k8s.io/v1alpha1": "rbac.authorization.k8s.io/v1"},
	"ClusterRoleBinding": {"rbac.authorization.k8s.io/v1beta1": "rbac.authorization.k8s.io/v1", "rbac.authorization.k8s.io/v1alpha1": "rbac.authorization.k8s.io/v1"},
}

// SkippedKinds are never decoded: their payload may hold secrets.
var SkippedKinds = map[string]bool{"Secret": true, "ConfigMap": true}

// ErrTooLarge is returned when a manifest set exceeds the limits.
var ErrTooLarge = redact.NewSafe("MANIFESTS_TOO_LARGE", "manifest set exceeds the import limits", false, nil)

// Manifests is the result of an import.
type Manifests struct {
	Records   []domain.RawRecord
	Coverage  domain.Coverage
	Files     int
	Hash      string // sha256 over the file names and contents, in sorted order
	converted int    // documents read under the current version of a removed API version
}

var decoder runtime.Decoder

func init() {
	sch := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{appsv1.AddToScheme, batchv1.AddToScheme, corev1.AddToScheme, networkingv1.AddToScheme, rbacv1.AddToScheme} {
		if err := add(sch); err != nil {
			panic(err) // static scheme registration; cannot fail at run time
		}
	}
	decoder = serializer.NewCodecFactory(sch).UniversalDeserializer()
}

// LoadManifestDir imports every .yaml, .yml and .json file under root (no symlinks followed).
func LoadManifestDir(root, workspace string, at time.Time, lim ManifestLimits) (*Manifests, error) {
	var names []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			if strings.HasPrefix(d.Name(), ".") && p != root {
				return filepath.SkipDir
			}
			return nil
		}
		switch strings.ToLower(filepath.Ext(p)) {
		case ".yaml", ".yml", ".json":
			names = append(names, p)
		}
		if len(names) > lim.MaxFiles {
			return ErrTooLarge
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk manifests: %w", err)
	}
	sort.Strings(names)
	files := make([]File, 0, len(names))
	var total int64
	for _, n := range names {
		st, err := os.Stat(n)
		if err != nil {
			return nil, err
		}
		if st.Size() > lim.MaxFileBytes {
			return nil, ErrTooLarge
		}
		total += st.Size()
		if total > lim.MaxTotal {
			return nil, ErrTooLarge
		}
		b, err := os.ReadFile(n)
		if err != nil {
			return nil, err
		}
		rel, _ := filepath.Rel(root, n)
		files = append(files, File{Name: filepath.ToSlash(rel), Data: b})
	}
	return LoadManifests(files, workspace, at, lim)
}

// File is one manifest file.
type File struct {
	Name string
	Data []byte
}

type parsed struct {
	namespaces map[string]*metav1.ObjectMeta // declared Namespace objects
	referenced map[string]bool               // namespaces used by namespaced objects
	policies   map[string][]networkingv1.NetworkPolicy
}

// LoadManifests maps a set of manifest files. Secrets and ConfigMaps are skipped
// before decoding; unsupported kinds and unparsable documents are reported in coverage.
// Namespaces are evaluated against the manifests provided (the set is treated as the
// desired state, like a Terraform plan).
func LoadManifests(files []File, workspace string, at time.Time, lim ManifestLimits) (*Manifests, error) {
	if workspace == "" {
		workspace = "manifests/default"
	}
	m := Mapper{Cluster: workspace, Collector: "manifests", ObservedAt: at, Manifest: true}
	out := &Manifests{Files: len(files)}
	p := parsed{namespaces: map[string]*metav1.ObjectMeta{}, referenced: map[string]bool{}, policies: map[string][]networkingv1.NetworkPolicy{}}
	unsupported := map[string]int{}
	skipped := map[string]int{}
	var parseErrors []string
	docs := 0
	h := newHasher()
	for _, f := range files {
		h.add(f.Name, f.Data)
		rd := utilyaml.NewYAMLReader(bufio.NewReader(bytes.NewReader(f.Data)))
		for idx := 0; ; idx++ {
			doc, err := rd.Read()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				parseErrors = append(parseErrors, fmt.Sprintf("%s#%d", f.Name, idx))
				break
			}
			if len(bytes.TrimSpace(doc)) == 0 || isComment(doc) {
				continue
			}
			docs++
			if docs > lim.MaxDocuments {
				return nil, ErrTooLarge
			}
			if err := m.document(doc, &p, out, unsupported, skipped); err != nil {
				parseErrors = append(parseErrors, fmt.Sprintf("%s#%d", f.Name, idx))
			}
		}
	}
	// Namespaces: declared ones with their metadata, referenced ones by name only.
	names := map[string]bool{}
	for n := range p.namespaces {
		names[n] = true
	}
	for n := range p.referenced {
		names[n] = true
	}
	for _, n := range sortedKeys(names) {
		out.Records = append(out.Records, m.Namespace(n, p.namespaces[n], p.policies[n], true))
	}
	out.Coverage = append(out.Coverage, domain.CoverageEntry{Collector: "manifests:" + workspace, Region: "-", Status: domain.CoverageComplete,
		Count: len(out.Records), Detail: fmt.Sprintf("%d files, %d documents; namespaces evaluated against the manifests provided", len(files), docs)})
	if len(parseErrors) > 0 {
		sort.Strings(parseErrors)
		out.Coverage = append(out.Coverage, domain.CoverageEntry{Collector: "manifests:parse", Region: "-", Status: domain.CoverageError,
			Count: len(parseErrors), ErrorCode: "MANIFEST_UNPARSABLE", Detail: redact.Truncate("documents not imported (templates or invalid YAML): "+strings.Join(parseErrors, ", "), 1000)})
	}
	if out.converted > 0 {
		out.Coverage = append(out.Coverage, domain.CoverageEntry{Collector: "manifests:removed-api-version", Region: "-", Status: domain.CoverageComplete,
			Count: out.converted, Detail: "documents with an API version the API server no longer serves, read as the current version of their kind"})
	}
	for _, k := range sortedKeys(skipped) {
		out.Coverage = append(out.Coverage, domain.CoverageEntry{Collector: "manifests:" + k, Region: "-", Status: domain.CoverageSkipped,
			Count: skipped[k], Detail: "never decoded: the payload may hold secrets"})
	}
	for _, k := range sortedKeys(unsupported) {
		out.Coverage = append(out.Coverage, domain.CoverageEntry{Collector: "manifests:" + k, Region: "-", Status: domain.CoverageUnsupported,
			Count: unsupported[k], Detail: "kind not evaluated"})
	}
	out.Hash = h.sum()
	return out, nil
}

func isComment(doc []byte) bool {
	for _, line := range strings.Split(string(doc), "\n") {
		t := strings.TrimSpace(line)
		if t != "" && !strings.HasPrefix(t, "#") && t != "---" {
			return false
		}
	}
	return true
}

func (m Mapper) document(doc []byte, p *parsed, out *Manifests, unsupported, skipped map[string]int) error {
	var tm metav1.TypeMeta
	if err := yaml.Unmarshal(doc, &tm); err != nil {
		return err
	}
	if tm.Kind == "" {
		return errors.New("document without kind")
	}
	if SkippedKinds[tm.Kind] {
		skipped[tm.Kind]++
		return nil
	}
	if tm.Kind == "List" {
		var l corev1.List
		if err := yaml.Unmarshal(doc, &l); err != nil {
			return err
		}
		for _, it := range l.Items {
			raw := it.Raw
			if len(raw) == 0 {
				continue
			}
			if err := m.document(raw, p, out, unsupported, skipped); err != nil {
				return err
			}
		}
		return nil
	}
	obj, _, err := decoder.Decode(doc, nil, nil)
	if err != nil && runtime.IsNotRegisteredError(err) {
		if current, ok := removedAPIs[tm.Kind][tm.APIVersion]; ok {
			var generic map[string]any
			if yerr := yaml.Unmarshal(doc, &generic); yerr != nil {
				return yerr
			}
			generic["apiVersion"] = current
			converted, merr := json.Marshal(generic)
			if merr != nil {
				return merr
			}
			if obj, _, err = decoder.Decode(converted, nil, nil); err == nil {
				out.converted++
			}
		}
	}
	if err != nil {
		if runtime.IsNotRegisteredError(err) {
			unsupported[tm.Kind]++
			return nil
		}
		return err
	}
	add := func(ns string, r domain.RawRecord) {
		p.referenced[ns] = true
		out.Records = append(out.Records, r)
	}
	switch o := obj.(type) {
	case *appsv1.Deployment:
		add(namespaceOf(o.ObjectMeta), m.Deployment(o))
	case *appsv1.StatefulSet:
		add(namespaceOf(o.ObjectMeta), m.StatefulSet(o))
	case *appsv1.DaemonSet:
		add(namespaceOf(o.ObjectMeta), m.DaemonSet(o))
	case *appsv1.ReplicaSet:
		add(namespaceOf(o.ObjectMeta), m.ReplicaSet(o))
	case *batchv1.Job:
		add(namespaceOf(o.ObjectMeta), m.Job(o))
	case *batchv1.CronJob:
		add(namespaceOf(o.ObjectMeta), m.CronJob(o))
	case *corev1.Pod:
		add(namespaceOf(o.ObjectMeta), m.Pod(o))
	case *corev1.Service:
		add(namespaceOf(o.ObjectMeta), m.Service(o))
	case *corev1.ServiceAccount:
		add(namespaceOf(o.ObjectMeta), m.ServiceAccount(o))
	case *rbacv1.Role:
		add(namespaceOf(o.ObjectMeta), m.Role(o))
	case *rbacv1.RoleBinding:
		add(namespaceOf(o.ObjectMeta), m.RoleBinding(o))
	case *rbacv1.ClusterRole:
		out.Records = append(out.Records, m.ClusterRole(o))
	case *rbacv1.ClusterRoleBinding:
		out.Records = append(out.Records, m.ClusterRoleBinding(o))
	case *networkingv1.Ingress:
		add(namespaceOf(o.ObjectMeta), m.Ingress(o))
	case *networkingv1.NetworkPolicy:
		ns := namespaceOf(o.ObjectMeta)
		p.policies[ns] = append(p.policies[ns], *o)
		add(ns, m.NetworkPolicy(o))
	case *corev1.Namespace:
		meta := o.ObjectMeta
		p.namespaces[o.Name] = &meta
	default:
		unsupported[tm.Kind]++
	}
	return nil
}

type hasher struct{ h hash.Hash }

func newHasher() *hasher { return &hasher{h: sha256.New()} }

func (h *hasher) add(name string, data []byte) {
	h.h.Write([]byte(name))
	h.h.Write([]byte{0})
	h.h.Write(data)
	h.h.Write([]byte{0})
}

func (h *hasher) sum() string { return hex.EncodeToString(h.h.Sum(nil)) }

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
