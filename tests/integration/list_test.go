//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"

	"cloud-security-scanner/internal/service"
	"cloud-security-scanner/internal/store"
)

// The scan list carries the same coverage as the scan detail (the overview and scans
// pages read it from the list; it used to be null there and the pages failed).
func TestScanListCarriesCoverage(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	p := store.Principal{WorkspaceID: store.DefaultWorkspace, Role: "operator", Name: "it"}
	demo, err := e.svc.CreateSource(ctx, p, service.CreateSourceRequest{Name: "list-" + store.NewID()[:8], Provider: "aws", Mode: "DEMO",
		Scope: json.RawMessage(`{"account_id":"111122223333","regions":["eu-central-1"]}`)})
	if err != nil {
		t.Fatal(err)
	}
	sc, _, err := e.svc.CreateScan(ctx, p, service.CreateScanRequest{SourceID: demo.ID}, store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	e.drain(t, func() bool { s, _ := e.st.GetScan(ctx, p.WorkspaceID, sc.ID); return s.Status == "PARTIAL" })

	type scan struct {
		ID       string            `json:"id"`
		Coverage []json.RawMessage `json:"coverage"`
	}
	_, body := e.call(t, "GET", "/api/v1/scans/"+sc.ID, "/api/v1/scans/{id}", nil, nil)
	detail := decodeJSON[scan](t, body)
	_, body = e.call(t, "GET", "/api/v1/scans?limit=100", "/api/v1/scans", nil, nil) // strict contract: coverage never null
	list := decodeJSON[struct {
		Items []scan `json:"items"`
	}](t, body)
	var listed *scan
	for i := range list.Items {
		if list.Items[i].Coverage == nil {
			t.Errorf("scan %s: coverage missing or null in the list", list.Items[i].ID)
		}
		if list.Items[i].ID == sc.ID {
			listed = &list.Items[i]
		}
	}
	if listed == nil || len(detail.Coverage) == 0 || !reflect.DeepEqual(listed.Coverage, detail.Coverage) {
		t.Fatalf("list coverage differs from detail coverage:\nlist   %s\ndetail %s", raw(listed), raw(&detail))
	}
}

func raw(s any) string { b, _ := json.Marshal(s); return string(b) }
