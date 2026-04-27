package rpni

import (
	"regexp"
	"sort"
	"strings"
)

// dfaToRegex converts a DFA into an anchored Go-compatible regex via
// classical state elimination (Brzozowski-style). The output is anchored
// with ^...$ so the SecRule exporter and the coverage matcher can drop it
// straight into @rx without further wrapping.
//
// State elimination is O(n³) in the worst case and the regex can grow
// exponentially with the number of eliminated states. We bail out early
// when the DFA has too many states (positive-only k-tails on a sample of
// heterogeneous values can produce hundreds of survivors); the produced
// regex length is also capped at 4096 bytes. Both safety belts return a
// printable-ASCII fallback rather than burning CPU on a regex no consumer
// would accept anyway.
func dfaToRegex(d *dfa) string {
	const maxStates = 64
	if len(d.states) > maxStates {
		return `^[\x20-\x7e]*$`
	}
	// 1. Synthetic start (→ original start by ε) and synthetic accept
	//    (← every original accept by ε). Operating on a transition-matrix
	//    representation keeps the elimination logic uniform.
	type matrix struct {
		ids   []int
		edges map[int]map[int]string // src → dst → regex fragment
	}

	idSet := map[int]bool{}
	for id := range d.states {
		idSet[id] = true
	}
	const startID = -1
	const acceptID = -2
	ids := []int{startID, acceptID}
	for id := range idSet {
		ids = append(ids, id)
	}
	sort.Ints(ids)

	m := matrix{ids: ids, edges: map[int]map[int]string{}}
	addEdge := func(src, dst int, frag string) {
		if m.edges[src] == nil {
			m.edges[src] = map[int]string{}
		}
		existing, ok := m.edges[src][dst]
		if !ok {
			m.edges[src][dst] = frag
			return
		}
		// `existing == ""` is a real epsilon path (e.g. an accept state's
		// link to the synthetic accept node), NOT a "no edge" sentinel —
		// short-circuiting `existing == ""` here would drop that
		// alternative and break the produced regex for DFAs where the
		// start state is also an accept state. Always alternate.
		m.edges[src][dst] = alternate(existing, frag)
	}

	addEdge(startID, d.start, "")
	// Walk states in sorted id order, and transitions in sorted byte order.
	// Without this, alternate() folds branches in whatever sequence Go's map
	// iterator picked this run — making the produced regex non-deterministic
	// even though the underlying DFA is identical.
	srcIDs := make([]int, 0, len(d.states))
	for id := range d.states {
		srcIDs = append(srcIDs, id)
	}
	sort.Ints(srcIDs)
	for _, id := range srcIDs {
		st := d.states[id]
		if st.accept {
			addEdge(id, acceptID, "")
		}
		tb := make([]byte, 0, len(st.trans))
		for b := range st.trans {
			tb = append(tb, b)
		}
		sort.Slice(tb, func(i, j int) bool { return tb[i] < tb[j] })
		for _, b := range tb {
			addEdge(id, st.trans[b], escapeByte(b))
		}
	}

	// 2. Eliminate every state except start and accept, in stable order.
	toElim := []int{}
	for id := range idSet {
		toElim = append(toElim, id)
	}
	sort.Ints(toElim)

	for _, q := range toElim {
		self := m.edges[q][q]
		// Collect predecessors / successors snapshots — we'll be mutating m.
		preds := []int{}
		succs := []int{}
		for src, row := range m.edges {
			if src == q {
				continue
			}
			if _, ok := row[q]; ok {
				preds = append(preds, src)
			}
		}
		if row, ok := m.edges[q]; ok {
			for dst := range row {
				if dst != q {
					succs = append(succs, dst)
				}
			}
		}
		sort.Ints(preds)
		sort.Ints(succs)

		selfStar := starOf(self)
		for _, p := range preds {
			in := m.edges[p][q]
			for _, r := range succs {
				out := m.edges[q][r]
				frag := concat(concat(in, selfStar), out)
				addEdge(p, r, frag)
			}
			delete(m.edges[p], q)
		}
		delete(m.edges, q)
	}

	body := m.edges[startID][acceptID]
	if body == "" {
		body = ""
	}
	out := "^" + body + "$"
	// Sanity check + fallback if the produced expression is invalid or
	// hopelessly long for downstream consumers.
	if len(out) > 4096 || !validRegex(out) {
		return `^[\x20-\x7e]*$`
	}
	return out
}

func validRegex(r string) bool {
	_, err := regexp.Compile(r)
	return err == nil
}

// escapeByte produces a regex fragment matching exactly one specific byte.
// Bytes outside the printable ASCII range are emitted as \xHH; regex
// metacharacters are backslash-escaped.
func escapeByte(b byte) string {
	if b < 0x20 || b > 0x7e {
		return "\\x" + hex2(b)
	}
	switch b {
	case '\\', '^', '$', '.', '|', '?', '*', '+', '(', ')', '[', ']', '{', '}':
		return "\\" + string(b)
	}
	return string(b)
}

func hex2(b byte) string {
	const digits = "0123456789abcdef"
	return string(digits[b>>4]) + string(digits[b&0x0f])
}

// concat glues two regex fragments. ε strings drop out. We don't try to
// fight precedence — every alternation already arrived parenthesised via
// alternate(), so concatenation is just string append.
func concat(a, b string) string {
	if a == "" {
		return b
	}
	if b == "" {
		return a
	}
	return a + b
}

// alternate produces a non-capturing alternation of two fragments.
func alternate(a, b string) string {
	if a == b {
		return a
	}
	if a == "" {
		return "(?:" + b + ")?"
	}
	if b == "" {
		return "(?:" + a + ")?"
	}
	return "(?:" + a + "|" + b + ")"
}

// starOf wraps a fragment in Kleene star, choosing a syntactically tight
// form for atomic single-byte fragments.
func starOf(a string) string {
	if a == "" {
		return ""
	}
	if isAtomic(a) {
		return a + "*"
	}
	return "(?:" + a + ")*"
}

func isAtomic(s string) bool {
	if len(s) == 1 {
		return true
	}
	if len(s) == 2 && s[0] == '\\' {
		return true
	}
	if len(s) == 4 && strings.HasPrefix(s, "\\x") {
		return true
	}
	return false
}
