package cmd

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/cerberauth/x/cobrax/catalog"
	"github.com/spf13/cobra"

	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scenario"
)

type checkEntry struct {
	ID        string  `json:"id"`
	Name      string  `json:"name"`
	Severity  string  `json:"severity"`
	CVSSScore float64 `json:"cvss_score"`
	// Confidence is the default confidence of the findings of the check.
	Confidence string   `json:"confidence"`
	CWE        []string `json:"cwe"`
	OWASP      []string `json:"owasp"`
	// Aliases are the former IDs of the check, still accepted by --scans and
	// --exclude-scans.
	Aliases []string `json:"aliases"`
}

func checkEntries(registry *scan.Registry) ([]checkEntry, error) {
	engine, err := scenario.NewCatalogEngine(registry)
	if err != nil {
		return nil, err
	}
	data := catalog.New(name, engine)
	findings := map[string]catalog.Finding{}
	for _, f := range data.Findings {
		findings[f.ID] = f
	}

	var entries []checkEntry
	for _, check := range data.Checks {
		if check.Internal {
			continue
		}
		entry := checkEntry{ID: check.ID, Name: check.Name, Severity: check.Severity, CVSSScore: check.CVSSScore, Confidence: check.Confidence, CWE: []string{}, OWASP: []string{}, Aliases: []string{}}
		for _, id := range check.Findings {
			if cwe := findings[id].CWEID; cwe != "" && !slices.Contains(entry.CWE, cwe) {
				entry.CWE = append(entry.CWE, cwe)
			}
			if owasp := findings[id].OWASP; owasp != "" && !slices.Contains(entry.OWASP, owasp) {
				entry.OWASP = append(entry.OWASP, owasp)
			}
		}
		for _, alias := range registry.Aliases(check.ID) {
			if alias != check.ID && !slices.Contains(entry.Aliases, alias) {
				entry.Aliases = append(entry.Aliases, alias)
			}
		}
		slices.Sort(entry.CWE)
		slices.Sort(entry.OWASP)
		slices.Sort(entry.Aliases)
		entries = append(entries, entry)
	}
	return entries, nil
}

func newChecksCmd(registry *scan.Registry) *cobra.Command {
	var format string
	checksCmd := &cobra.Command{
		Use:   "checks",
		Short: "List the check IDs, with their classification and former IDs",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			entries, err := checkEntries(registry)
			if err != nil {
				return err
			}
			switch format {
			case "json":
				encoder := json.NewEncoder(cmd.OutOrStdout())
				encoder.SetIndent("", "  ")
				return encoder.Encode(entries)
			case "table":
				w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
				_, _ = fmt.Fprintln(w, "ID\tNAME\tSEVERITY\tCVSS\tCONFIDENCE\tCWE\tOWASP\tALIASES")
				for _, e := range entries {
					_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%.1f\t%s\t%s\t%s\t%s\n", e.ID, e.Name, e.Severity, e.CVSSScore, e.Confidence, strings.Join(e.CWE, ","), strings.Join(e.OWASP, ","), strings.Join(e.Aliases, ","))
				}
				return w.Flush()
			default:
				return fmt.Errorf("--format must be one of: table, json")
			}
		},
	}
	checksCmd.Flags().StringVar(&format, "format", "table", "Output format: table or json")
	return checksCmd
}
