package cmd

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/opentdf/platform/service/policy/filestore"
	"github.com/spf13/cobra"
)

// NewPolicyRegisterCmd builds the offline `policy register` command tree for
// validating, exporting, and checking lifecycle invariants on declarative
// policy files without requiring a database.
func NewPolicyRegisterCmd() *cobra.Command {
	registerCmd := &cobra.Command{
		Use:   "register",
		Short: "Validate, export, and check lifecycle rules for the attribute register",
	}
	registerCmd.AddCommand(
		newPolicyRegisterValidateCmd(),
		newPolicyRegisterExportCmd(),
		newPolicyRegisterCheckLifecycleCmd(),
		newPolicyRegisterCheckValuesCmd(),
	)
	return registerCmd
}

func newPolicyRegisterValidateCmd() *cobra.Command {
	var (
		policyFile string
		strict     bool
	)
	cmd := &cobra.Command{
		Use:          "validate",
		Short:        "Validate a policy file and its attribute register metadata",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if policyFile == "" {
				return errors.New("--policy-file is required")
			}
			store, err := filestore.NewStoreFromFile(policyFile)
			if err != nil {
				return fmt.Errorf("load policy file: %w", err)
			}
			reg := store.Register()
			if strict {
				if errs := reg.ValidateStrict(); len(errs) > 0 {
					return formatErrorList("register validation failed", errs)
				}
			}
			cmd.Printf("register valid: %d namespaces, %d attributes, %d policy markers\n",
				len(reg.Namespaces), len(reg.Attributes), len(reg.PolicyMarkers))
			return nil
		},
	}
	cmd.Flags().StringVar(&policyFile, "policy-file", "", "Path to the declarative policy YAML/JSON file")
	cmd.Flags().BoolVar(&strict, "strict", true, "Require complete Attribute Practice Statement fields")
	return cmd
}

func newPolicyRegisterExportCmd() *cobra.Command {
	var (
		policyFile string
		outFile    string
		strict     bool
	)
	cmd := &cobra.Command{
		Use:          "export",
		Short:        "Export the canonical attribute register as deterministic JSON",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if policyFile == "" {
				return errors.New("--policy-file is required")
			}
			store, err := filestore.NewStoreFromFile(policyFile)
			if err != nil {
				return fmt.Errorf("load policy file: %w", err)
			}
			reg := store.Register()
			if strict {
				if errs := reg.ValidateStrict(); len(errs) > 0 {
					return formatErrorList("register validation failed", errs)
				}
			}
			data, err := reg.MarshalJSONIndent()
			if err != nil {
				return err
			}
			if outFile == "" || outFile == "-" {
				_, err = cmd.OutOrStdout().Write(data)
				return err
			}
			if err := os.WriteFile(outFile, data, 0o600); err != nil {
				return fmt.Errorf("write %q: %w", outFile, err)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&policyFile, "policy-file", "", "Path to the declarative policy YAML/JSON file")
	cmd.Flags().StringVar(&outFile, "out", "", "Output JSON path (defaults to stdout)")
	cmd.Flags().BoolVar(&strict, "strict", true, "Require complete Attribute Practice Statement fields")
	return cmd
}

func newPolicyRegisterCheckLifecycleCmd() *cobra.Command {
	var (
		baselinePath  string
		candidatePath string
	)
	cmd := &cobra.Command{
		Use:          "check-lifecycle",
		Short:        "Verify a candidate policy obeys append-only / never-reuse rules against a baseline",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if baselinePath == "" || candidatePath == "" {
				return errors.New("--baseline and --candidate are both required")
			}
			baseline, err := filestore.LoadRegister(baselinePath)
			if err != nil {
				return fmt.Errorf("load baseline: %w", err)
			}
			candidate, err := filestore.LoadRegister(candidatePath)
			if err != nil {
				return fmt.Errorf("load candidate: %w", err)
			}
			violations := filestore.CheckLifecycle(baseline, candidate)
			if len(violations) > 0 {
				var lines []string
				for _, v := range violations {
					lines = append(lines, "  - "+v.String())
				}
				return fmt.Errorf("lifecycle check failed (%d violation(s)):\n%s", len(violations), strings.Join(lines, "\n"))
			}
			cmd.Printf("lifecycle check passed: %d baseline attributes preserved\n", len(baseline.Attributes))
			return nil
		},
	}
	cmd.Flags().StringVar(&baselinePath, "baseline", "", "Path to the baseline policy YAML or exported register JSON")
	cmd.Flags().StringVar(&candidatePath, "candidate", "", "Path to the candidate policy YAML or exported register JSON")
	return cmd
}

func newPolicyRegisterCheckValuesCmd() *cobra.Command {
	var (
		registerPath    string
		allowDeprecated bool
	)
	cmd := &cobra.Command{
		Use:          "check-values <fqn> [<fqn>...]",
		Short:        "Verify candidate attribute value FQNs against the register",
		SilenceUsage: true,
		Args:         cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if registerPath == "" {
				return errors.New("--register is required")
			}
			reg, err := filestore.LoadRegister(registerPath)
			if err != nil {
				return fmt.Errorf("load register: %w", err)
			}
			var errs []error
			for _, fqn := range args {
				if err := reg.ValidateValueFQN(fqn, allowDeprecated); err != nil {
					errs = append(errs, err)
				}
			}
			if len(errs) > 0 {
				return formatErrorList("value FQN check failed", errs)
			}
			cmd.Printf("verified %d value FQN(s)\n", len(args))
			return nil
		},
	}
	cmd.Flags().StringVar(&registerPath, "register", "", "Path to a policy YAML or exported register JSON file")
	cmd.Flags().BoolVar(&allowDeprecated, "allow-deprecated", false, "Allow deprecated or inert attributes/values (reader mode)")
	return cmd
}

func formatErrorList(prefix string, errs []error) error {
	lines := make([]string, 0, len(errs))
	for _, err := range errs {
		lines = append(lines, "  - "+err.Error())
	}
	return fmt.Errorf("%s (%d issue(s)):\n%s", prefix, len(errs), strings.Join(lines, "\n"))
}

func init() {
	policyCmd.AddCommand(NewPolicyRegisterCmd())
}
