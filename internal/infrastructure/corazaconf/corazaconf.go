// Package corazaconf builds Coraza WAF instances for the comparison configs
// shared by the offline comparator (cmd/bench-vs-crs) and the live test
// server (cmd/waf-serve). Keeping the directive assembly in one place means
// both harnesses test byte-identical WAF configurations.
package corazaconf

import (
	"fmt"
	"os"
	"strings"

	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
)

// Configs is the fixed comparison set, in display order:
//
//	baseline    — SecRuleEngine On, no rules (passes everything; the floor)
//	wafcurs     — wafcurs-generated positive whitelist only
//	crs-pl1..4  — OWASP CRS v4 at paranoia levels 1..4 (signature/negative)
//	both        — wafcurs whitelist first, CRS (PL1) as fallback
var Configs = []string{"baseline", "wafcurs", "crs-pl1", "crs-pl2", "crs-pl3", "crs-pl4", "both"}

// Build assembles a Coraza WAF for the named config. whitelist is the path to
// a wafcurs whitelist.conf; it is required for the wafcurs and both configs
// and ignored otherwise.
func Build(mode, whitelist string) (coraza.WAF, error) {
	cfg := coraza.NewWAFConfig().WithDirectives(`
SecRuleEngine On
SecRequestBodyAccess On
SecRequestBodyLimit 1048576
SecResponseBodyAccess Off
`)
	whitelistDirectives := ""
	if whitelist != "" {
		data, err := os.ReadFile(whitelist)
		if err != nil {
			return nil, fmt.Errorf("read whitelist: %w", err)
		}
		whitelistDirectives = string(data)
	}

	switch {
	case mode == "baseline":
		// no rules
	case mode == "wafcurs":
		if whitelist == "" {
			return nil, fmt.Errorf("config %q requires a whitelist", mode)
		}
		cfg = cfg.WithDirectivesFromFile(whitelist)
	case strings.HasPrefix(mode, "crs-pl"):
		cfg = withCRS(cfg, mode[len("crs-pl"):])
	case mode == "both":
		if whitelist == "" {
			return nil, fmt.Errorf("config %q requires a whitelist", mode)
		}
		// wafcurs whitelist first (positive), CRS PL1 as fallback (negative).
		// Inline the whitelist as directives — WithRootFS swaps the filesystem
		// so a second WithDirectivesFromFile would resolve against the embedded
		// CRS FS, not disk. Inlining sidesteps that.
		cfg = withCRS(cfg.WithDirectives(whitelistDirectives), "1")
	default:
		return nil, fmt.Errorf("unknown config %q", mode)
	}
	return coraza.NewWAF(cfg)
}

// withCRS layers OWASP CRS onto cfg at the given paranoia level. The paranoia
// SecAction is declared before the rule files so it wins over CRS's own
// "default to 1 if unset" initialisation; id:900000 is the slot CRS reserves
// for exactly this override (commented out in crs-setup.conf).
func withCRS(cfg coraza.WAFConfig, paranoia string) coraza.WAFConfig {
	paranoiaAction := fmt.Sprintf(
		`SecAction "id:900000,phase:1,pass,t:none,nolog,setvar:tx.blocking_paranoia_level=%s,setvar:tx.detection_paranoia_level=%s"`,
		paranoia, paranoia)
	return cfg.WithRootFS(coreruleset.FS).
		WithDirectivesFromFile("@coraza.conf-recommended").
		WithDirectivesFromFile("@crs-setup.conf.example").
		WithDirectives(paranoiaAction).
		WithDirectivesFromFile("@owasp_crs/*.conf").
		WithDirectives("SecRuleEngine On") // override CRS DetectionOnly default
}
