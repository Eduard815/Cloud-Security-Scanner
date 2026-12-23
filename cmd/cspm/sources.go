package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	azcol "cloud-security-scanner/internal/collect/azure"
	"cloud-security-scanner/internal/collect/fixture"
	k8scol "cloud-security-scanner/internal/collect/k8s"
	"cloud-security-scanner/internal/domain"
)

// loadManifests imports a directory of Kubernetes manifests (offline, E1).
func loadManifests(dir, workspace string, at time.Time) (*fixture.Loaded, error) {
	if workspace == "" {
		workspace = "manifests/" + strings.Trim(strings.ReplaceAll(dir, "\\", "/"), "./")
	}
	m, err := k8scol.LoadManifestDir(dir, workspace, at, k8scol.DefaultManifestLimits)
	if err != nil {
		return nil, err
	}
	return &fixture.Loaded{Provider: k8scol.Provider, Scope: workspace, Label: fmt.Sprintf("kubernetes manifests (%d files)", m.Files),
		Records: m.Records, Coverage: m.Coverage, ObservedAt: at, InputHash: m.Hash}, nil
}

// collectKubernetes reads a cluster with list/get only (E1).
func collectKubernetes(ctx context.Context, kubeconfig string, scope k8scol.Scope) (*fixture.Loaded, error) {
	if err := scope.Validate(); err != nil {
		return nil, err
	}
	cs, err := k8scol.NewClient(kubeconfig, scope.Context, "cspm-readonly/"+version)
	if err != nil {
		return nil, err
	}
	sink := &recordSink{}
	cov, err := k8scol.New(cs).Collect(ctx, scope, sink)
	if err != nil {
		return nil, err
	}
	return loadedFrom(k8scol.Provider, scope.Context, "kubernetes cluster "+scope.Context, sink.recs, cov), nil
}

// collectAzure reads Resource Graph for the scoped subscriptions (E2; LIVE_NOT_VALIDATED until run on a subscription).
func collectAzure(ctx context.Context, scope azcol.Scope) (*fixture.Loaded, error) {
	if err := scope.Validate(); err != nil {
		return nil, err
	}
	q, err := azcol.NewDefaultQuerier()
	if err != nil {
		return nil, err
	}
	recs, cov, err := azcol.New(q).Collect(ctx, scope)
	if err != nil {
		return nil, err
	}
	return loadedFrom(azcol.Provider, strings.ToLower(strings.Join(scope.Subscriptions, ",")), "azure subscriptions", recs, cov), nil
}

func loadedFrom(provider, scope, label string, recs []domain.RawRecord, cov domain.Coverage) *fixture.Loaded {
	b, _ := json.Marshal(recs)
	now := time.Now().UTC()
	return &fixture.Loaded{Provider: provider, Scope: scope, Label: label, Records: recs, Coverage: cov, ObservedAt: now, InputHash: domain.HashBytes(b)}
}

type recordSink struct{ recs []domain.RawRecord }

func (s *recordSink) Put(_ context.Context, b []domain.RawRecord) error {
	s.recs = append(s.recs, b...)
	return nil
}

func splitList(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}
