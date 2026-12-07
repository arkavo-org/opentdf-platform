package composite

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/go-viper/mapstructure/v2"
	"github.com/opentdf/platform/service/entityresolution/source"
)

const typeFixed = "fixed"

// fixedOptions are a fixed source's own keys.
type fixedOptions struct {
	// Values are the values of its one definition every trusted person reads.
	Values []string `mapstructure:"values"`
	// Publishers are the values, each an account ID, that their own account
	// may also publish under (the official account's value).
	Publishers []string `mapstructure:"publishers"`
}

// fixedSource grants every trusted person with an account read on a fixed
// set of values of one definition (the official account's catalog value,
// content categories), and an account named in publishers publish on its own
// value. It reads no claim: a value carried in a token never grants through
// it, and as the definition's one owner it is the only grantor of its values.
type fixedSource struct {
	definition string
	values     []string
	publishers []string
}

func newFixedSource(definition string, opts fixedOptions) source.Source {
	key, _ := definitionKey(definition)
	return &fixedSource{
		definition: key,
		values:     lowerAll(opts.Values),
		publishers: lowerAll(opts.Publishers),
	}
}

// Resolve serves a person whose claims are trusted and carry a canonical UUID
// account ID, as own-account does; anyone else gets nothing.
func (s *fixedSource) Resolve(_ context.Context, subject source.Subject, _ source.Query) (source.Resolution, error) {
	if subject.Kind != source.KindPerson || subject.Trust == source.TrustNone ||
		!accountIDPattern.MatchString(subject.AccountID) {
		return source.Resolution{Outcome: source.OutcomeNotApplicable}, nil
	}
	own := strings.ToLower(subject.AccountID)
	grants := make([]source.Grant, 0, len(s.values))
	for _, v := range s.values {
		actions := []string{defaultAction}
		if v == own && slices.Contains(s.publishers, v) {
			actions = append(actions, actionPublish)
		}
		grants = append(grants, source.Grant{FQN: s.definition + "/value/" + v, Actions: actions})
	}
	return source.Resolution{Grants: grants, Outcome: source.OutcomeComplete}, nil
}

// decodeFixedOptions reads a fixed source's options, refusing a key it does
// not read.
func decodeFixedOptions(opts map[string]any) (fixedOptions, error) {
	var out fixedOptions
	dec, err := mapstructure.NewDecoder(&mapstructure.DecoderConfig{ErrorUnused: true, Result: &out})
	if err != nil {
		return out, err
	}
	if err := dec.Decode(opts); err != nil {
		return out, fmt.Errorf("fixed source options: %w", err)
	}
	return out, nil
}

// validateFixed checks a fixed source: one definition, at least one value,
// each a single lowercase path segment, read always granted, and publish
// exactly when publishers are named, each an account ID among its values.
func (sc SourceConfig) validateFixed(owned map[string]bool) error {
	if len(owned) != 1 {
		return errors.New("a fixed source's grants must be exactly one definition")
	}
	var def string
	for d := range owned {
		def = d
	}
	opts, err := decodeFixedOptions(sc.Options)
	if err != nil {
		return err
	}
	if len(opts.Values) == 0 {
		return errors.New("a fixed source needs at least one value")
	}
	seen := map[string]bool{}
	for _, v := range opts.Values {
		if v != strings.ToLower(v) {
			return fmt.Errorf("value %q must be lowercase", v)
		}
		if _, ok := source.ParseFQN(def + "/value/" + v); !ok || strings.ContainsAny(v, " /?#") {
			return fmt.Errorf("value %q is not a single attribute value segment", v)
		}
		if seen[v] {
			return fmt.Errorf("duplicate value %q", v)
		}
		seen[v] = true
	}
	publish := slices.Contains(sc.Actions, actionPublish)
	if len(sc.Actions) > 0 && !slices.Contains(sc.Actions, defaultAction) {
		return errors.New("a fixed source always grants read: actions must include read")
	}
	for _, a := range sc.Actions {
		if a != defaultAction && a != actionPublish {
			return fmt.Errorf("a fixed source grants only %s and %s, not %q", defaultAction, actionPublish, a)
		}
	}
	if publish != (len(opts.Publishers) > 0) {
		return errors.New("a fixed source grants publish exactly when it names publishers")
	}
	for _, p := range opts.Publishers {
		if !accountIDPattern.MatchString(p) || p != strings.ToLower(p) {
			return fmt.Errorf("publisher %q is not a lowercase account ID", p)
		}
		if !seen[p] {
			return fmt.Errorf("publisher %q is not one of the source's values", p)
		}
	}
	for _, k := range sc.Subjects {
		if k != source.KindPerson {
			return fmt.Errorf("a fixed source serves only %s subjects, not %q", source.KindPerson, k)
		}
	}
	return nil
}

func lowerAll(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = strings.ToLower(s)
	}
	return out
}
