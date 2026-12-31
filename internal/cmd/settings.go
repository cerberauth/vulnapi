package cmd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/reportx"
	"github.com/cerberauth/vulnapi/config"
	"github.com/cerberauth/vulnapi/scan"
	cobrareportx "github.com/cerberauth/x/cobrax/reportx"
	"github.com/spf13/cobra"
)

// Options holds the settings common to every scan command. RegisterFlags
// binds the flags to them, and Resolve completes them with the configuration
// file: flags override the selected environment of the file, which overrides
// the file, which overrides the defaults.
type Options struct {
	Config *config.Config
	// Registry holds the checks scans choose from.
	Registry *scan.Registry

	ToolVersion             string
	IncludeScans            []string
	ExcludeScans            []string
	ScansFromConfig         bool
	AllowUnsafeMethods      bool
	SeverityThreshold       float64
	OnlyScansAboveThreshold bool
	NoProgress              bool
	Operations              *scan.OperationFilter
	ShortCircuit            harnessx.ShortCircuitMode
	Budget                  int
	JWT                     scan.JWTOptions

	// FailOn and MinSeverityLevel are the --fail-on and --min-severity levels.
	FailOn           string
	MinSeverityLevel string
	FailOnError      bool
	minSeverityScore float64
	DryRun           bool
	// minConfidence is the least confidence of the findings which are shown in
	// the terminal and fail the scan, any when empty.
	minConfidence reportx.Confidence
	// FlagOperations holds the operation filters set with flags.
	FlagOperations *scan.OperationFilter

	// Logger is set by RunScan from the log flags.
	Logger *slog.Logger

	// ReportTarget names the target of the report merging several scans.
	ReportTarget string
}

// Validate checks the flags of cmd and completes the options with what they do
// not bind directly. It does not read the configuration file.
func (o *Options) Validate(cmd *cobra.Command) error {
	o.ToolVersion = Version(cmd)
	o.IncludeScans = FilterScans(o.IncludeScans)
	o.ExcludeScans = FilterScans(o.ExcludeScans)

	switch o.ShortCircuit {
	case harnessx.ShortCircuitOff, harnessx.ShortCircuitShadow, harnessx.ShortCircuitOn:
	default:
		return errors.New("--short-circuit must be one of: off, shadow, on")
	}

	if o.FailOn != "" {
		if cmd.Flags().Changed("severity-threshold") {
			return errors.New("use --fail-on or --severity-threshold, not both")
		}
		threshold, err := ParseFailOn(o.FailOn)
		if err != nil {
			return err
		}
		o.SeverityThreshold = threshold
	}
	minSeverity, err := ParseMinSeverity(o.MinSeverityLevel)
	if err != nil {
		return err
	}
	o.minSeverityScore = minSeverity

	if cmd.Flags().Lookup(cobrareportx.MinConfidenceFlag) != nil {
		if o.minConfidence, err = cobrareportx.MinConfidenceFromFlags(cmd); err != nil {
			return err
		}
	}

	// only the scan commands take --jwt-public-key
	if location, _ := cmd.Flags().GetString("jwt-public-key"); location != "" && !o.DryRun {
		publicKeyPEM, err := readKey(location)
		if err != nil {
			return fmt.Errorf("reading --jwt-public-key: %w", err)
		}
		o.JWT.PublicKeyPEM = publicKeyPEM
	}
	return nil
}

// Resolve validates the flags of cmd and applies the configuration file.
func (o *Options) Resolve(cmd *cobra.Command) error {
	cfg, err := LoadConfig(cmd)
	if err != nil {
		return err
	}
	if err := o.Validate(cmd); err != nil {
		return err
	}
	o.Config = cfg
	if cfg != nil {
		if err := o.applyConfig(cmd, cfg); err != nil {
			return err
		}
	}
	o.applyOperationFlags(cmd)
	return nil
}

// RegisterOperationFlags registers the flags selecting the operations to scan.
func RegisterOperationFlags(cmd *cobra.Command) {
	cmd.Flags().StringArray("include-path", nil, "Only scan the operations whose path matches this pattern, e.g. /users/** (repeatable)")
	cmd.Flags().StringArray("exclude-path", nil, "Do not scan the operations whose path matches this pattern (repeatable)")
	cmd.Flags().StringArray("tag", nil, "Only scan the operations with this tag (repeatable)")
	cmd.Flags().StringArray("operation-id", nil, "Only scan the operation with this ID (repeatable)")
	cmd.Flags().StringArray("method", nil, "Only scan the operations with this method (repeatable)")
}

// applyOperationFlags overrides the operation filters of the configuration
// file with the ones set by flags, kind by kind.
func (o *Options) applyOperationFlags(cmd *cobra.Command) {
	var flags scan.OperationFilter
	for name, values := range map[string]*[]string{
		"include-path": &flags.Paths, "exclude-path": &flags.ExcludePaths, "tag": &flags.Tags,
		"operation-id": &flags.OperationIDs, "method": &flags.Methods,
	} {
		flagValues, _ := cmd.Flags().GetStringArray(name)
		*values = FilterScans(flagValues)
	}
	if flags.String() == "" {
		return
	}

	o.FlagOperations = &flags
	if o.Operations == nil {
		o.Operations = &scan.OperationFilter{}
	}
	override := func(target *[]string, values []string) {
		if len(values) > 0 {
			*target = values
		}
	}
	override(&o.Operations.Paths, flags.Paths)
	override(&o.Operations.ExcludePaths, flags.ExcludePaths)
	override(&o.Operations.Tags, flags.Tags)
	override(&o.Operations.OperationIDs, flags.OperationIDs)
	override(&o.Operations.Methods, flags.Methods)
}

func (s *Options) applyConfig(cmd *cobra.Command, cfg *config.Config) error {
	flags := cmd.Flags()
	if c := cfg.Scan; c != nil {
		if c.Checks != nil {
			if !flags.Changed("scans") && len(c.Checks.Include) > 0 {
				s.IncludeScans = c.Checks.Include
				s.ScansFromConfig = true
			}
			if !flags.Changed("exclude-scans") {
				s.ExcludeScans = c.Checks.Exclude
			}
		}
		if c.AllowUnsafeMethods != nil && !flags.Changed("allow-unsafe-methods") {
			s.AllowUnsafeMethods = *c.AllowUnsafeMethods
		}
		if o := c.Operations; o != nil {
			s.Operations = &scan.OperationFilter{Paths: o.Paths, ExcludePaths: o.ExcludePaths, Tags: o.Tags, OperationIDs: o.OperationIDs, Methods: o.Methods}
		}
		if c.Rate != "" && !flags.Changed("rate") && !flags.Changed("rate-limit") && flags.Lookup("rate") != nil {
			if err := flags.Set("rate", c.Rate); err != nil {
				return fmt.Errorf("scan.rate: %w", err)
			}
		}
		if c.Timeout != "" && !flags.Changed("max-time") && flags.Lookup("max-time") != nil {
			timeout, _ := time.ParseDuration(c.Timeout)
			if err := flags.Set("max-time", strconv.FormatFloat(timeout.Seconds(), 'f', -1, 64)); err != nil {
				return fmt.Errorf("scan.timeout: %w", err)
			}
		}
	}
	if r := cfg.Report; r != nil && r.FailOn != "" && !flags.Changed("severity-threshold") && !flags.Changed("fail-on") {
		threshold, err := config.ParseFailOn(r.FailOn)
		if err != nil {
			return err
		}
		s.SeverityThreshold = threshold
	}
	selected := flags.Changed("scans") && len(FilterScans(s.IncludeScans)) > 0 && !s.ScansFromConfig
	if r := cfg.Report; r != nil && r.MinConfidence != "" && !flags.Changed(cobrareportx.MinConfidenceFlag) && !selected {
		s.minConfidence = reportx.Confidence(r.MinConfidence)
	}
	return nil
}

func (s *Options) MinSeverity() *float64 {
	if !s.OnlyScansAboveThreshold {
		return nil
	}
	threshold := s.SeverityThreshold
	return &threshold
}

// ScansFiltered reports whether the user selected the checks to run, in
// which case any finding fails the scan.
func (s *Options) ScansFiltered(cmd *cobra.Command) bool {
	return (cmd.Flags().Changed("scans") && len(s.IncludeScans) > 0) || s.OnlyScansAboveThreshold
}

func (s *Options) Target() *config.Target {
	if s == nil || s.Config == nil {
		return nil
	}
	return s.Config.Target
}

// TargetHeaders resolves the headers of the configuration file target.
// Headers set with -H take precedence.
func (s *Options) TargetHeaders(ctx context.Context, flagHeaders http.Header) (http.Header, error) {
	headers := http.Header{}
	if target := s.Target(); target != nil {
		for name, value := range target.Headers {
			if flagHeaders.Get(name) != "" {
				continue
			}
			resolved, err := value.Resolve(ctx)
			if err != nil {
				return nil, fmt.Errorf("target.headers.%s: %w", name, err)
			}
			headers.Set(name, resolved)
		}
	}
	for name, values := range flagHeaders {
		headers[name] = values
	}
	return headers, nil
}

func (s *Options) PrintUnknownScans(cmd *cobra.Command, unknown []string) {
	for _, pattern := range unknown {
		cmd.PrintErrln("Info: scan " + pattern + " of the configuration file is not available in this build and is skipped")
	}
}
