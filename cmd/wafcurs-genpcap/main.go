// wafcurs-genpcap synthesises a realistic-looking HTTP-traffic pcap on disk.
// Used to feed the benchmark harness with reproducible inputs of arbitrary
// size — same --seed produces byte-identical output across runs.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"log"
	"math/rand"
	"os"
	"strings"

	"github.com/walrus/wafcurs/internal/testutil/pcapgen"
)

func main() {
	var (
		out      = flag.String("out", "synthetic.pcap", "output path")
		requests = flag.Int("requests", 100000, "number of HTTP requests to emit")
		mtu      = flag.Int("mtu", 1400, "TCP MSS / fragmentation cap")
		seed     = flag.Int64("seed", 1, "RNG seed for endpoint / value mix")
		format   = flag.String("format", "pcap", "output format: pcap | lines")
	)
	flag.Parse()

	f, err := os.Create(*out)
	if err != nil {
		log.Fatal(err)
	}
	defer f.Close()

	r := rand.New(rand.NewSource(*seed))

	switch *format {
	case "lines":
		// Tab-separated METHOD\tTARGET\tCONTENT_TYPE\tBODY, consumed by
		// bench-vs-crs -legit. Used to build a held-out legitimate set: same
		// distribution as the training pcap but a *different* seed, so the
		// false-positive measurement never scores requests the whitelist was
		// fitted on. That train/test split is what makes the accept-rate
		// numbers honest rather than a memorisation check.
		w := bufio.NewWriter(f)
		defer w.Flush()
		for i := 0; i < *requests; i++ {
			s := genSample(r)
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", s.method, s.target, s.ct, s.body)
		}
		fmt.Fprintf(os.Stderr, "done: %d legit request lines (seed=%d)\n", *requests, *seed)
		return
	case "pcap":
		// fall through
	default:
		log.Fatalf("unknown -format %q (want pcap|lines)", *format)
	}

	b, err := pcapgen.NewBuilder(f, *mtu)
	if err != nil {
		log.Fatal(err)
	}

	port := uint16(40000)
	for i := 0; i < *requests; i++ {
		raw := genSample(r).raw()
		if err := b.AddRequest(pcapgen.Request{SrcPort: port, Raw: raw}); err != nil {
			log.Fatal(err)
		}
		port++
		if port == 0 { // wrap; collisions are fine — tcpassembly keys on full 4-tuple
			port = 40000
		}
		if i > 0 && i%100000 == 0 {
			fmt.Fprintf(os.Stderr, "  wrote %d / %d requests\n", i, *requests)
		}
	}

	stat, _ := f.Stat()
	fmt.Fprintf(os.Stderr, "done: %d requests, %.1f MiB on disk\n",
		*requests, float64(stat.Size())/(1024*1024))
}

// sample is one synthetic request decoupled from its wire encoding so the
// same generator can drive both the training pcap (raw) and the held-out
// legit line set (line).
type sample struct {
	method, target, ct, body string
}

// genSample picks a random template from a small but representative endpoint
// mix. Endpoints exercise every inference path: enum, integer, UUID-shaped
// IDs, slugs, JSON bodies, form bodies, multiple headers.
func genSample(r *rand.Rand) sample {
	switch r.Intn(8) {
	case 0:
		return sample{"GET", fmt.Sprintf("/users?order=%s&limit=%d",
			pick(r, "asc", "desc"), r.Intn(100)+1), "", ""}
	case 1:
		return sample{"GET", fmt.Sprintf("/users/%d", r.Intn(100000)+1), "", ""}
	case 2:
		return sample{"GET", fmt.Sprintf("/products/%s",
			pick(r, "red-widget", "blue-thing", "green-gadget",
				"yellow-bauble", "purple-rain", "orange-spice", "black-box")), "", ""}
	case 3:
		return sample{"POST", "/api/items", "application/json",
			fmt.Sprintf(`{"name":"item-%d","qty":%d,"tags":["%s","%s"]}`,
				r.Intn(10000), r.Intn(50)+1,
				pick(r, "new", "sale", "promo"), pick(r, "fast", "slow"))}
	case 4:
		return sample{"POST", "/login", "application/x-www-form-urlencoded",
			fmt.Sprintf("username=user%d&password=pw%d", r.Intn(1000), r.Intn(10000))}
	case 5:
		return sample{"GET", fmt.Sprintf("/search?q=%s&page=%d",
			pick(r, "shoes", "books", "phone", "laptop", "lamp"), r.Intn(20)+1), "", ""}
	case 6:
		uuid := fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
			r.Uint32(), r.Intn(0xffff), r.Intn(0xffff), r.Intn(0xffff), r.Uint64()&0xffffffffffff)
		return sample{"DELETE", "/objects/" + uuid, "", ""}
	default:
		return sample{"GET", "/health", "", ""}
	}
}

func (s sample) raw() []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\n", s.method, s.target)
	b.WriteString("Host: bench.example.com\r\n")
	b.WriteString("User-Agent: wafcurs-bench/1.0\r\n")
	if s.ct != "" {
		fmt.Fprintf(&b, "Content-Type: %s\r\n", s.ct)
	}
	if s.body != "" {
		fmt.Fprintf(&b, "Content-Length: %d\r\n", len(s.body))
	}
	b.WriteString("\r\n")
	b.WriteString(s.body)
	return []byte(b.String())
}

func pick(r *rand.Rand, opts ...string) string {
	return opts[r.Intn(len(opts))]
}
