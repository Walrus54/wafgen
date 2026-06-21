package inference

import (
	"testing"

	"github.com/Walrus54/wafgen/internal/domain/model"
)

func observeReq(prof *model.EndpointProfile, n int, params []model.Parameter) {
	for i := 0; i < n; i++ {
		prof.Observe(&model.ParsedRequest{
			Method: "POST", Endpoint: "/x", RawPath: "/x", Parameters: params,
		})
	}
}

func TestInferSchemaKnownAndScalar(t *testing.T) {
	prof := model.NewEndpointProfile(model.EndpointKey{Method: "POST", Endpoint: "/x"})
	observeReq(prof, 25, []model.Parameter{
		{Name: "q", Value: "abc", Source: model.ParamQuery},
		{Name: "name", Value: "bob", Source: model.ParamForm},
	})
	sc := inferSchema(prof, 20)
	if sc == nil {
		t.Fatal("schema nil despite hits >= minHits")
	}
	if got := sc.KnownNames[model.ParamQuery]; len(got) != 1 || got[0] != "q" {
		t.Fatalf("query known = %v, want [q]", got)
	}
	if got := sc.KnownNames[model.ParamForm]; len(got) != 1 || got[0] != "name" {
		t.Fatalf("form known = %v, want [name]", got)
	}
	if len(sc.ScalarNames) != 2 {
		t.Fatalf("scalar names = %v, want both q and name", sc.ScalarNames)
	}
}

func TestInferSchemaHPPNotScalar(t *testing.T) {
	prof := model.NewEndpointProfile(model.EndpointKey{Method: "POST", Endpoint: "/x"})
	// `tag` legitimately repeats within a request → must NOT be a scalar/HPP
	// guard; `id` stays scalar.
	observeReq(prof, 25, []model.Parameter{
		{Name: "tag", Value: "a", Source: model.ParamQuery},
		{Name: "tag", Value: "b", Source: model.ParamQuery},
		{Name: "id", Value: "1", Source: model.ParamQuery},
	})
	sc := inferSchema(prof, 20)
	if sc == nil {
		t.Fatal("schema nil")
	}
	if len(sc.ScalarNames) != 1 || sc.ScalarNames[0].Name != "id" {
		t.Fatalf("scalar = %v, want only id (tag repeats)", sc.ScalarNames)
	}
}

func TestInferSchemaBelowThresholdAbstains(t *testing.T) {
	prof := model.NewEndpointProfile(model.EndpointKey{Method: "POST", Endpoint: "/x"})
	observeReq(prof, 5, []model.Parameter{
		{Name: "q", Value: "abc", Source: model.ParamQuery},
	})
	if sc := inferSchema(prof, 20); sc != nil {
		t.Fatalf("schema = %+v, want nil below minHits", sc)
	}
}

func TestInferSchemaWiredThroughEngine(t *testing.T) {
	prof := model.NewEndpointProfile(model.EndpointKey{Method: "POST", Endpoint: "/x"})
	observeReq(prof, 25, []model.Parameter{
		{Name: "q", Value: "abc", Source: model.ParamQuery},
	})
	rules, err := New().Infer(t.Context(), prof)
	if err != nil {
		t.Fatal(err)
	}
	if rules.Schema == nil {
		t.Fatal("engine did not attach schema")
	}
}
