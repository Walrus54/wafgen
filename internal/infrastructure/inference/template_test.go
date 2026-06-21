package inference

import (
	"context"
	"regexp"
	"testing"

	"github.com/Walrus54/wafgen/internal/domain/model"
)

// inferOne observes each value once into a profile and returns the single
// synthesised constraint. Observing routes through the online-stats path, the
// same one the live pipeline uses.
func inferOne(t *testing.T, values []string) model.Constraint {
	t.Helper()
	prof := model.NewEndpointProfile(model.EndpointKey{Method: "GET", Endpoint: "/x"})
	for _, v := range values {
		prof.Observe(&model.ParsedRequest{
			Method:   "GET",
			Endpoint: "/x",
			RawPath:  "/x",
			Parameters: []model.Parameter{
				{Name: "p", Value: v, Source: model.ParamQuery},
			},
		})
	}
	rules, err := New().Infer(context.Background(), prof)
	if err != nil {
		t.Fatalf("Infer: %v", err)
	}
	if len(rules.Constraints) != 1 {
		t.Fatalf("want 1 constraint, got %d", len(rules.Constraints))
	}
	return rules.Constraints[0]
}

func mustMatchAll(t *testing.T, rx string, values []string) {
	t.Helper()
	re := regexp.MustCompile(rx)
	for _, v := range values {
		if !re.MatchString(v) {
			t.Errorf("regex %q rejects training value %q", rx, v)
		}
	}
}

func TestTemplateFixedFormat(t *testing.T) {
	vals := []string{"AB1234", "CD5678", "ZZ0000", "QW1111", "ER2222", "TY3333", "UI4444", "OP5555", "AS6666", "DF7777"}
	c := inferOne(t, vals)
	if c.Kind != model.ConstraintRegex {
		t.Fatalf("kind = %v, want regex", c.Kind)
	}
	if want := `^[A-Z]{2}\d{4}$`; c.Regex != want {
		t.Fatalf("regex = %q, want %q", c.Regex, want)
	}
	mustMatchAll(t, c.Regex, vals)
	if !RejectsAll(c.Regex) {
		t.Errorf("template %q accepts an attack payload", c.Regex)
	}
}

func TestTemplateVariableSegmentLengths(t *testing.T) {
	vals := []string{"id-1", "id-22", "id-333", "id-4", "id-55", "id-666", "id-7", "id-88", "id-999"}
	c := inferOne(t, vals)
	if want := `^[a-z]{2}-\d{1,3}$`; c.Regex != want {
		t.Fatalf("regex = %q, want %q", c.Regex, want)
	}
	mustMatchAll(t, c.Regex, vals)
}

func TestTemplateAlternationAcrossShapes(t *testing.T) {
	good := []string{"A1", "B2", "C3", "D4", "E5", "cd", "ef", "gh", "ij"}
	c := inferOne(t, good)
	mustMatchAll(t, c.Regex, good)
	re := regexp.MustCompile(c.Regex)
	for _, bad := range []string{"AA", "11", "A12", "abc"} {
		if re.MatchString(bad) {
			t.Errorf("alternation %q over-accepts %q", c.Regex, bad)
		}
	}
}

func TestDeterministicAcrossRuns(t *testing.T) {
	vals := []string{"usr_01", "usr_99", "adm_42", "usr_07", "adm_13", "usr_55", "adm_88", "usr_23", "adm_67"}
	first := inferOne(t, vals).Regex
	if want := `^[a-z]{3}_\d{2}$`; first != want {
		t.Fatalf("regex = %q, want %q", first, want)
	}
	for i := 0; i < 20; i++ {
		if got := inferOne(t, vals).Regex; got != first {
			t.Fatalf("non-deterministic: run %d gave %q, first %q", i, got, first)
		}
	}
}

func TestEnumBeatsTemplate(t *testing.T) {
	if c := inferOne(t, []string{"red", "green", "blue"}); c.Kind != model.ConstraintEnum {
		t.Fatalf("kind = %v, want enum", c.Kind)
	}
}

func TestIntegerRecognised(t *testing.T) {
	vals := []string{"1", "22", "333", "4444", "55555", "666666", "7777777", "88888888", "999999999"}
	c := inferOne(t, vals)
	if c.Kind != model.ConstraintInteger {
		t.Fatalf("kind = %v, want integer", c.Kind)
	}
	if c.Regex != `^\d{1,9}$` {
		t.Fatalf("regex = %q", c.Regex)
	}
}

func TestUUIDRecognised(t *testing.T) {
	vals := []string{
		"123e4567-e89b-12d3-a456-426614174000",
		"00000000-0000-0000-0000-000000000000",
		"ffffffff-ffff-ffff-ffff-ffffffffffff",
		"123e4567-e89b-12d3-a456-426614174001",
		"123e4567-e89b-12d3-a456-426614174002",
		"123e4567-e89b-12d3-a456-426614174003",
		"123e4567-e89b-12d3-a456-426614174004",
		"123e4567-e89b-12d3-a456-426614174005",
		"123e4567-e89b-12d3-a456-426614174006",
	}
	if c := inferOne(t, vals); c.Regex != canonicalUUIDRegex {
		t.Fatalf("regex = %q, want canonical UUID", c.Regex)
	}
}

func TestContentAwareHexNarrowing(t *testing.T) {
	// All-hex lowercase words: one shape (single lower run), so the run renders
	// as its observed sub-class [a-f] instead of the blunt [a-z].
	vals := []string{"deface", "efface", "decaf", "beef", "fade", "cafe", "dead", "bead", "face", "beaded"}
	c := inferOne(t, vals)
	if want := `^[a-f]{4,6}$`; c.Regex != want {
		t.Fatalf("regex = %q, want %q (content-aware narrowing)", c.Regex, want)
	}
	mustMatchAll(t, c.Regex, vals)
}

func TestNonASCIIFieldRejectsInjection(t *testing.T) {
	// An i18n field used to collapse to [\s\S]{lo,hi}, which accepts CRLF, NUL
	// and any printable-ASCII payload. After splitting non-ASCII off, the run
	// renders [^\x00-\x7f] — accepts the multibyte runes, rejects all ASCII.
	vals := []string{"Москва", "Питер", "Казань", "Сочи", "Омск", "Тверь", "Уфа", "Пермь", "Тула", "Орёл"}
	c := inferOne(t, vals)
	mustMatchAll(t, c.Regex, vals)
	re := regexp.MustCompile(c.Regex)
	if !RejectsAll(c.Regex) {
		t.Errorf("non-ASCII field regex %q leaks an attack payload", c.Regex)
	}
	for _, bad := range []string{"<script>alert(1)</script>", "value\r\nSet-Cookie: x=y", "a\x00b", "admin'--"} {
		if re.MatchString(bad) {
			t.Errorf("regex %q over-accepts injection %q", c.Regex, bad)
		}
	}
}

// TestEvictionKeepsTemplateSoundViaOnlineBounds guards the online-bounds fix:
// the template's per-segment {min,max} are folded over the FULL stream
// (ParameterProfile.Shapes), not the reservoir sample, so eviction no longer
// forces the engine to abandon the tight template for the class-union. With a
// reservoir far smaller than the stream the engine must STILL emit the template,
// and its bounds must cover every value ever seen — the digit run spans 1..6
// across the stream, so the rendered quantifier is {1,6} regardless of which
// three values the reservoir happened to retain.
func TestEvictionKeepsTemplateSoundViaOnlineBounds(t *testing.T) {
	prof := model.NewEndpointProfileWithSampler(
		model.EndpointKey{Method: "GET", Endpoint: "/x"},
		model.SamplerConfig{ReservoirSize: 3, MaxDistinct: 4},
	)
	// One shape, id-<digits>, with digit runs from 1 to 6 chars. Any 3-value
	// sample necessarily misses some lengths; the online fold must not.
	vals := []string{
		"id-1", "id-22", "id-333", "id-4444", "id-55555", "id-666666",
		"id-7", "id-88", "id-999", "id-1010", "id-20202", "id-303030",
	}
	for _, v := range vals {
		prof.Observe(&model.ParsedRequest{
			Method: "GET", Endpoint: "/x", RawPath: "/x",
			Parameters: []model.Parameter{{Name: "p", Value: v, Source: model.ParamQuery}},
		})
	}
	rules, err := New().Infer(context.Background(), prof)
	if err != nil {
		t.Fatalf("Infer: %v", err)
	}
	c := rules.Constraints[0]
	// A tight template with full-stream bounds, NOT the looser class-union — and
	// not a sample-tight one that would reject the unsampled length extremes.
	if want := `^[a-z]{2}-\d{1,6}$`; c.Regex != want {
		t.Fatalf("regex = %q, want online-bounded template %q", c.Regex, want)
	}
	// Zero false positives on the full observed population, including values the
	// 3-slot reservoir necessarily evicted.
	mustMatchAll(t, c.Regex, vals)
	if !RejectsAll(c.Regex) {
		t.Errorf("template %q accepts an attack payload", c.Regex)
	}
}

func TestSoundnessAgainstCorpus(t *testing.T) {
	c := inferOne(t, []string{"book", "chair", "pen", "lamp", "desk", "mug", "bag", "shoes", "phone", "watch"})
	if !RejectsAll(c.Regex) {
		t.Errorf("constraint %q leaks an attack payload", c.Regex)
	}
}
