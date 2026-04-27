package rpni

import (
	"sort"
)

// rpniMerge is the classical Oncina-García RPNI merge schedule: walk the
// PTA states in BFS order, attempt to merge each `blue` state with each
// already-promoted `red` state, accept the merge only if the resulting
// DFA still rejects every negative sample. States that cannot be merged
// with any red are themselves promoted to red.
//
// Compared to k-tails, RPNI:
//   - identifies the language in the limit given a representative sample;
//   - is parameter-free (no `k`);
//   - produces strictly tighter (or equal) DFAs than k-tails on the same
//     positives, because k-tails will merge any two locally-equivalent
//     subgraphs even when that over-generalises beyond the language —
//     negative samples here are the discriminator that prevents it.
//
// The candidate-merge / rollback step uses a full DFA clone because
// merges are cascading and irreversible in place. Memory cost is one
// extra DFA copy per attempted merge; on caps-sampled inputs (≤256
// values per parameter) this is tractable.
func rpniMerge(d *dfa, positives, negatives []string) *dfa {
	if len(negatives) == 0 {
		return d
	}

	order := d.bfsOrder()
	if len(order) == 0 {
		return d
	}
	red := map[int]struct{}{order[0]: {}}

	for _, blue := range order[1:] {
		if _, alive := d.states[blue]; !alive {
			continue
		}
		// Try to merge `blue` into some red state, smallest id first for
		// deterministic output.
		redIDs := make([]int, 0, len(red))
		for r := range red {
			if _, alive := d.states[r]; alive {
				redIDs = append(redIDs, r)
			}
		}
		sort.Ints(redIDs)

		merged := false
		for _, r := range redIDs {
			if r == blue {
				continue
			}
			cand := d.clone()
			mergeStates(cand, r, blue)
			// Two-sided check: every positive must remain accepted AND no
			// negative may become accepted. mergeStates is supposed to be
			// language-monotone for positives in PTA-merge contexts, but
			// pathological cascades can corrupt accept-state reachability
			// — explicit positive-veto catches it cheaply.
			if cand.acceptsAny(negatives) {
				continue
			}
			if !cand.acceptsAll(positives) {
				continue
			}
			d.replaceWith(cand)
			merged = true
			break
		}
		if !merged {
			red[blue] = struct{}{}
		}
	}
	return d
}
