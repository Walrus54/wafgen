package rpni

import (
	"sort"
	"strings"
)

// ktailsMerge generalises the PTA by merging any pair of states whose
// k-future is identical. The k-future of state q is the set of strings of
// length ≤ k that q accepts; intuitively, two states are equivalent under
// k-tails iff they look the same to any observer who can only feed them at
// most k more bytes.
//
// Pure RPNI requires negative samples to drive the merge schedule. With
// positive samples only, k-tails is the standard substitute — it
// generalises beyond the PTA while remaining sound (every training sample
// is still accepted) and refusing to merge clearly-different futures.
//
// k = 0 → minimise by accept/non-accept partitioning (very aggressive).
// k = ∞ → no generalisation (returns the PTA verbatim).
// k = 2..4 is the useful range for short parameter values.
func ktailsMerge(d *dfa, k int) *dfa {
	if k < 0 {
		k = 0
	}
	// Iterate to a fixed point: each merge can change other states' futures,
	// so re-bucket until no further merges occur.
	for {
		futures := map[int]string{}
		for id := range d.states {
			futures[id] = serializeFuture(d, id, k)
		}
		buckets := map[string][]int{}
		for id, f := range futures {
			buckets[f] = append(buckets[f], id)
		}
		// Process buckets in deterministic order: sort each group, then sort
		// the bucket list by its smallest member. Map iteration would otherwise
		// give the runtime a free hand to vary regex output across runs.
		groups := make([][]int, 0, len(buckets))
		for _, group := range buckets {
			if len(group) < 2 {
				continue
			}
			sort.Ints(group)
			groups = append(groups, group)
		}
		sort.Slice(groups, func(i, j int) bool { return groups[i][0] < groups[j][0] })

		merged := false
		for _, group := range groups {
			target := group[0]
			for _, victim := range group[1:] {
				if _, ok := d.states[victim]; !ok {
					continue // already merged this pass via a recursive determinise
				}
				if _, ok := d.states[target]; !ok {
					// Target was swallowed by a previous recursive merge — fall
					// back to whichever id survives for the equivalence class.
					continue
				}
				mergeStates(d, target, victim)
				merged = true
			}
		}
		if !merged {
			return d
		}
	}
}

// serializeFuture canonicalises the entire k-deep subgraph rooted at the
// given state: every (path, accept?) pair reachable in ≤ k steps. Two
// states merge iff their local k-bounded behaviour is identical — which
// includes outgoing alphabet, accept positions, and whether dead-end
// branches exist.
//
// Encoding just the accepted suffixes (the "classic" k-tail) collapses any
// pair of states whose accept states are deeper than k, because both
// futures degenerate to the empty set. Encoding the local subgraph fixes
// that without losing generalisation: states with the same shape merge,
// states with different shape don't.
func serializeFuture(d *dfa, root int, k int) string {
	type leaf struct {
		path   string
		accept bool
	}
	var entries []leaf
	var walk func(id int, depth int, prefix []byte)
	walk = func(id int, depth int, prefix []byte) {
		st, ok := d.states[id]
		if !ok {
			return
		}
		entries = append(entries, leaf{path: string(prefix), accept: st.accept})
		if depth == k {
			return
		}
		bytes := make([]byte, 0, len(st.trans))
		for b := range st.trans {
			bytes = append(bytes, b)
		}
		sort.Slice(bytes, func(i, j int) bool { return bytes[i] < bytes[j] })
		for _, b := range bytes {
			// Allocate a fresh prefix on every recursion. `append(prefix, b)`
			// reuses the backing array when there is spare capacity, which
			// makes sibling walks observe each other's bytes — non-deterministic
			// nightmare.
			next := make([]byte, len(prefix)+1)
			copy(next, prefix)
			next[len(prefix)] = b
			walk(st.trans[b], depth+1, next)
		}
	}
	walk(root, 0, nil)

	sort.Slice(entries, func(i, j int) bool {
		if entries[i].path != entries[j].path {
			return entries[i].path < entries[j].path
		}
		return !entries[i].accept && entries[j].accept
	})
	var b strings.Builder
	for _, e := range entries {
		if e.accept {
			b.WriteByte('+')
		} else {
			b.WriteByte('-')
		}
		b.WriteString(e.path)
		b.WriteByte('\x00')
	}
	return b.String()
}

// mergeStates folds `victim` into `target` in-place. All transitions
// pointing at `victim` are rewritten to point at `target`, transitions
// originating from `victim` are unioned into `target`, and acceptance is
// or'd. If a conflict appears (target and victim both have a transition on
// the same byte to different states), the two destinations are recursively
// merged — this is the standard "determinise on merge" trick from RPNI.
func mergeStates(d *dfa, target, victim int) {
	if target == victim {
		return
	}
	// Always keep the smaller id as the survivor. Stable invariant makes
	// surviving state-id sets reproducible across runs.
	if target > victim {
		target, victim = victim, target
	}
	t, tok := d.states[target]
	v, vok := d.states[victim]
	if !tok || !vok {
		return
	}
	t.accept = t.accept || v.accept

	// Re-point every incoming edge of victim to target. Iterate states in
	// sorted id order and transitions in sorted byte order so the rewrite
	// graph is reproducible.
	stateIDs := make([]int, 0, len(d.states))
	for id := range d.states {
		stateIDs = append(stateIDs, id)
	}
	sort.Ints(stateIDs)
	for _, id := range stateIDs {
		st, ok := d.states[id]
		if !ok {
			continue
		}
		tBytes := make([]byte, 0, len(st.trans))
		for b := range st.trans {
			tBytes = append(tBytes, b)
		}
		sort.Slice(tBytes, func(i, j int) bool { return tBytes[i] < tBytes[j] })
		for _, b := range tBytes {
			if st.trans[b] == victim {
				st.trans[b] = target
			}
		}
	}

	// Union outgoing edges. Process bytes in sorted order; defer conflict
	// resolution until victim is fully drained so recursion sees a consistent
	// snapshot.
	vBytes := make([]byte, 0, len(v.trans))
	for b := range v.trans {
		vBytes = append(vBytes, b)
	}
	sort.Slice(vBytes, func(i, j int) bool { return vBytes[i] < vBytes[j] })
	type conflict struct{ a, b int }
	var conflicts []conflict
	for _, b := range vBytes {
		vdst := v.trans[b]
		if vdst == victim {
			vdst = target
		}
		if tdst, ok := t.trans[b]; ok {
			if tdst != vdst {
				conflicts = append(conflicts, conflict{tdst, vdst})
			}
			continue
		}
		t.trans[b] = vdst
	}
	delete(d.states, victim)

	for _, c := range conflicts {
		mergeStates(d, c.a, c.b)
	}
}
