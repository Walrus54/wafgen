package templater

import (
	"context"
	"sort"
	"testing"

	"github.com/walrus/wafcurs/internal/domain/model"
)

func TestTemplaterMergesSlugs(t *testing.T) {
	in := make(chan *model.EndpointProfile, 8)
	for _, ep := range []string{
		"/products/red-widget",
		"/products/blue-thing",
		"/products/green-gadget",
		"/products/yellow-bauble",
		"/about",
	} {
		p := model.NewEndpointProfile(model.EndpointKey{Method: "GET", Endpoint: ep})
		p.Hits = 1
		in <- p
	}
	close(in)

	tpl := New()
	out, err := tpl.Template(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	var got []model.EndpointKey
	for p := range out {
		got = append(got, p.Key)
	}
	sort.Slice(got, func(i, j int) bool { return got[i].Endpoint < got[j].Endpoint })

	wantSlug := false
	wantAbout := false
	for _, k := range got {
		if k.Endpoint == "/products/{slug}" {
			wantSlug = true
		}
		if k.Endpoint == "/about" {
			wantAbout = true
		}
	}
	if !wantSlug {
		t.Errorf("expected /products/{slug} in output, got %v", got)
	}
	if !wantAbout {
		t.Errorf("/about should pass through unmerged, got %v", got)
	}
	if len(got) != 2 {
		t.Errorf("expected 2 profiles after merge, got %d: %v", len(got), got)
	}
}

func TestTemplaterMergesHexHashes(t *testing.T) {
	in := make(chan *model.EndpointProfile, 8)
	hashes := []string{"abc123", "def456", "789abc", "111222", "333444"}
	for _, h := range hashes {
		p := model.NewEndpointProfile(model.EndpointKey{Method: "GET", Endpoint: "/objects/" + h})
		p.Hits = 1
		in <- p
	}
	close(in)

	out, _ := New().Template(context.Background(), in)
	var endpoints []string
	for p := range out {
		endpoints = append(endpoints, p.Key.Endpoint)
	}
	if len(endpoints) != 1 || endpoints[0] != "/objects/{hash}" {
		t.Fatalf("expected single /objects/{hash}, got %v", endpoints)
	}
}

func TestTemplaterCollapsesISODates(t *testing.T) {
	in := make(chan *model.EndpointProfile, 8)
	dates := []string{
		"/events/2024-01-15",
		"/events/2024-06-30",
		"/events/2025-03-21",
		"/events/2025-12-01T08:30:00Z",
	}
	for _, ep := range dates {
		p := model.NewEndpointProfile(model.EndpointKey{Method: "GET", Endpoint: ep})
		p.Hits = 1
		in <- p
	}
	close(in)

	out, _ := New().Template(context.Background(), in)
	var endpoints []string
	for p := range out {
		endpoints = append(endpoints, p.Key.Endpoint)
	}
	if len(endpoints) != 1 || endpoints[0] != "/events/{date}" {
		t.Fatalf("expected single /events/{date}, got %v", endpoints)
	}
}

func TestTemplaterCollapsesBase64(t *testing.T) {
	in := make(chan *model.EndpointProfile, 8)
	// Mix of padded standard base64 and unpadded URL-safe base64.
	tokens := []string{
		"/tokens/iVBORw0KGgo=",
		"/tokens/R0lGODlhEAAQAA==",
		"/tokens/JVBERi0xLjQKJQ==",
	}
	for _, ep := range tokens {
		p := model.NewEndpointProfile(model.EndpointKey{Method: "GET", Endpoint: ep})
		p.Hits = 1
		in <- p
	}
	close(in)

	out, _ := New().Template(context.Background(), in)
	var endpoints []string
	for p := range out {
		endpoints = append(endpoints, p.Key.Endpoint)
	}
	if len(endpoints) != 1 || endpoints[0] != "/tokens/{base64}" {
		t.Fatalf("expected single /tokens/{base64}, got %v", endpoints)
	}
}

func TestTemplaterRespectsMinGroupSize(t *testing.T) {
	in := make(chan *model.EndpointProfile, 4)
	for _, ep := range []string{
		"/items/foo-bar",
		"/items/baz-qux",
	} {
		in <- model.NewEndpointProfile(model.EndpointKey{Method: "GET", Endpoint: ep})
	}
	close(in)

	tpl := &Templater{MinGroupSize: 3}
	out, _ := tpl.Template(context.Background(), in)
	count := 0
	for range out {
		count++
	}
	if count != 2 {
		t.Errorf("expected no merge below MinGroupSize, got %d profiles", count)
	}
}
