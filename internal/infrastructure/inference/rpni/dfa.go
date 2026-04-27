package rpni

import (
	"sort"
)

// dfa is a deterministic finite automaton with byte-labelled transitions.
// We work over raw bytes (not runes) because parameter values can contain
// arbitrary printable ASCII / UTF-8 fragments and learning per-byte keeps
// the alphabet finite (256 symbols max).
type dfa struct {
	start  int
	states map[int]*dfaState
	next   int
}

type dfaState struct {
	id     int
	accept bool
	trans  map[byte]int
}

func newDFA() *dfa {
	d := &dfa{states: map[int]*dfaState{}}
	d.start = d.newState(false)
	return d
}

func (d *dfa) newState(accept bool) int {
	id := d.next
	d.next++
	d.states[id] = &dfaState{id: id, accept: accept, trans: map[byte]int{}}
	return id
}

// buildPTA constructs a Prefix Tree Acceptor over the sample multiset. Each
// distinct prefix of any sample becomes its own state; final states are the
// ones reached after consuming a complete sample.
func buildPTA(samples []string) *dfa {
	d := newDFA()
	for _, s := range samples {
		cur := d.start
		for i := 0; i < len(s); i++ {
			b := s[i]
			if nxt, ok := d.states[cur].trans[b]; ok {
				cur = nxt
				continue
			}
			nxt := d.newState(false)
			d.states[cur].trans[b] = nxt
			cur = nxt
		}
		d.states[cur].accept = true
	}
	return d
}

// alphabet returns the sorted set of bytes used by any transition.
func (d *dfa) alphabet() []byte {
	seen := map[byte]struct{}{}
	for _, st := range d.states {
		for b := range st.trans {
			seen[b] = struct{}{}
		}
	}
	out := make([]byte, 0, len(seen))
	for b := range seen {
		out = append(out, b)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// clone returns a deep copy of the DFA — state graph + transitions. Used
// by the classical RPNI merge to checkpoint before a candidate merge so
// the speculation can be discarded if it accepts a negative sample.
func (d *dfa) clone() *dfa {
	out := &dfa{start: d.start, next: d.next, states: make(map[int]*dfaState, len(d.states))}
	for id, st := range d.states {
		clone := &dfaState{id: st.id, accept: st.accept, trans: make(map[byte]int, len(st.trans))}
		for b, dst := range st.trans {
			clone.trans[b] = dst
		}
		out.states[id] = clone
	}
	return out
}

// replaceWith mutates d in-place to mirror src. Used as the commit step
// after a candidate clone passes the negative-sample check.
func (d *dfa) replaceWith(src *dfa) {
	d.start = src.start
	d.next = src.next
	d.states = src.states
}

// accepts runs s through the DFA and returns true iff it ends on an
// accepting state. Missing transitions short-circuit to false — there is
// no implicit dead state, so unknown bytes simply reject.
func (d *dfa) accepts(s string) bool {
	cur := d.start
	for i := 0; i < len(s); i++ {
		st, ok := d.states[cur]
		if !ok {
			return false
		}
		nxt, ok := st.trans[s[i]]
		if !ok {
			return false
		}
		cur = nxt
	}
	st, ok := d.states[cur]
	return ok && st.accept
}

// acceptsAny is true if at least one of `samples` is accepted by the DFA.
// Used as the negative-sample veto in classical RPNI merge attempts.
func (d *dfa) acceptsAny(samples []string) bool {
	for _, s := range samples {
		if d.accepts(s) {
			return true
		}
	}
	return false
}

// acceptsAll is true iff every sample is accepted. Used as the positive-
// preservation invariant in RPNI merge attempts.
func (d *dfa) acceptsAll(samples []string) bool {
	for _, s := range samples {
		if !d.accepts(s) {
			return false
		}
	}
	return true
}

// bfsOrder returns the ids of reachable states in deterministic BFS order
// starting at the start state, with transitions visited in sorted byte order.
func (d *dfa) bfsOrder() []int {
	out := []int{}
	seen := map[int]bool{}
	queue := []int{d.start}
	seen[d.start] = true
	for len(queue) > 0 {
		q := queue[0]
		queue = queue[1:]
		out = append(out, q)
		st := d.states[q]
		bytes := make([]byte, 0, len(st.trans))
		for b := range st.trans {
			bytes = append(bytes, b)
		}
		sort.Slice(bytes, func(i, j int) bool { return bytes[i] < bytes[j] })
		for _, b := range bytes {
			nxt := st.trans[b]
			if !seen[nxt] {
				seen[nxt] = true
				queue = append(queue, nxt)
			}
		}
	}
	return out
}
