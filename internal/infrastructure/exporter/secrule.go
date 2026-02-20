package exporter

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"sort"

	"github.com/walrus/wafcurs/internal/domain/model"
)

// SecRule writes Coraza-compatible SecRule directives. It buffers every
// EndpointRules so it can sort by EndpointKey before emitting — the thesis
// requires byte-identical output across runs, so iteration-order randomness
// from the profiler map must not leak into the file.
type SecRule struct {
	StartID int
}

func New(startID int) *SecRule { return &SecRule{StartID: startID} }

func (s *SecRule) Export(ctx context.Context, in <-chan *model.EndpointRules, dst io.Writer) error {
	var all []*model.EndpointRules
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case r, ok := <-in:
			if !ok {
				return s.write(dst, all)
			}
			all = append(all, r)
		}
	}
}

func (s *SecRule) write(dst io.Writer, rules []*model.EndpointRules) error {
	sort.Slice(rules, func(i, j int) bool {
		if rules[i].Key.Endpoint != rules[j].Key.Endpoint {
			return rules[i].Key.Endpoint < rules[j].Key.Endpoint
		}
		return rules[i].Key.Method < rules[j].Key.Method
	})
	w := bufio.NewWriter(dst)
	defer w.Flush()

	id := s.StartID
	for _, r := range rules {
		fmt.Fprintf(w, "# %s %s\n", r.Key.Method, r.Key.Endpoint)
		for _, c := range r.Constraints {
			fmt.Fprintf(w, "SecRule ARGS:%s \"@rx %s\" \"id:%d,phase:2,deny,log\"\n",
				c.ParamName, c.Regex, id)
			id++
		}
		fmt.Fprintln(w)
	}
	return nil
}
