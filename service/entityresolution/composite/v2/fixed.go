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

const (
	typeFixed = "fixed"
	// officialDefinition means "everyone signed in": the one definition the
	// every_account switches may open.
	officialDefinition = "https://arkavo.net/attr/official"
)

var errEveryAccountPublishNeedsArks = errors.New("every_account_publish needs constraints.publishing_status: without it nobody is asked whether a creator is suspended")

// fixedOptions are a fixed source's own keys.
type fixedOptions struct {
	// Values are the values of its one definition every trusted person reads.
	Values []string `mapstructure:"values"`
	// Publishers are the values, each an account ID, that their own account
	// may also publish under (the official account's value).
	Publishers []string `mapstructure:"publishers"`
	// EveryAccountRead widens Values to every account: any requested value
	// that is an account ID is read by every trusted person.
	EveryAccountRead bool `mapstructure:"every_account_read"`
	// EveryAccountPublish widens Publishers to every account, each under its
	// own value. It needs EveryAccountRead. Apart, so that publishing can be
	// stopped while what is published stays readable.
	EveryAccountPublish bool `mapstructure:"every_account_publish"`
}

// fixedSource grants every trusted person with an account read on a fixed
// set of values of one definition (the official account's catalog value,
// content categories), and an account named in publishers publish on its own
// value. everyRead and everyPublish widen the two lists to every account. It
// reads no claim: a value carried in a token never grants through
// it, and as the definition's one owner it is the only grantor of its values.
type fixedSource struct {
	definition   string
	values       []string
	publishers   []string
	everyRead    bool
	everyPublish bool
}

func newFixedSource(definition string, opts fixedOptions) source.Source {
	key, _ := definitionKey(definition)
	return &fixedSource{
		definition:   key,
		values:       lowerAll(opts.Values),
		publishers:   lowerAll(opts.Publishers),
		everyRead:    opts.EveryAccountRead,
		everyPublish: opts.EveryAccountPublish,
	}
}

// Resolve serves a person whose claims are trusted and carry a canonical UUID
// account ID, as own-account does; anyone else gets nothing. Who reads a value
// never depends on the account it names: a creator who lapses or is suspended
// stops publishing, and what they published stays readable.
func (s *fixedSource) Resolve(_ context.Context, subject source.Subject, q source.Query) (source.Resolution, error) {
	if subject.Kind != source.KindPerson || subject.Trust == source.TrustNone ||
		!accountIDPattern.MatchString(subject.AccountID) {
		return source.Resolution{Outcome: source.OutcomeNotApplicable}, nil
	}
	own := strings.ToLower(subject.AccountID)
	values := s.values
	if s.everyRead {
		values = s.withAccounts(own, q.Resources)
	}
	grants := make([]source.Grant, 0, len(values))
	for _, v := range values {
		actions := []string{defaultAction}
		if v == own && (s.everyPublish || slices.Contains(s.publishers, v)) {
			actions = append(actions, actionPublish)
		}
		grants = append(grants, source.Grant{FQN: s.definition + "/value/" + v, Actions: actions})
	}
	return source.Resolution{Grants: grants, Outcome: source.OutcomeComplete}, nil
}

// withAccounts returns the configured values, own, and each account ID among
// the requested values of the definition, every one once. requestedFQNs has
// lowercased them.
func (s *fixedSource) withAccounts(own string, resources []string) []string {
	out := slices.Clone(s.values)
	seen := make(map[string]bool, len(out)+1+len(resources))
	for _, v := range out {
		seen[v] = true
	}
	add := func(account string) {
		if !seen[account] {
			seen[account] = true
			out = append(out, account)
		}
	}
	add(own)
	for _, raw := range resources {
		fqn, ok := source.ParseFQN(raw)
		if ok && fqn.DefinitionFQN() == s.definition && accountIDPattern.MatchString(fqn.Value) {
			add(fqn.Value)
		}
	}
	return out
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
// The every_account switches are only for officialDefinition;
// every_account_read needs a source of account IDs, and every_account_publish
// needs every_account_read and a source that grants publish (and
// constraints.publishing_status, which Config.Validate checks). The lists stay
// required beside them, so turning either off leaves a valid config.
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
	if (opts.EveryAccountRead || opts.EveryAccountPublish) && def != officialDefinition {
		return fmt.Errorf("every_account_read and every_account_publish are only for %s, not %s", officialDefinition, def)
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
		if opts.EveryAccountRead && !accountIDPattern.MatchString(v) {
			return fmt.Errorf("every_account_read needs every value to be an account ID, not %q", v)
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
	if opts.EveryAccountPublish && !opts.EveryAccountRead {
		return errors.New("every_account_publish needs every_account_read: nobody else could read what is published")
	}
	if opts.EveryAccountPublish && !publish {
		return errors.New("every_account_publish needs publish in the source's actions, and publishers")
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

// everyAccountPublishes reports whether sc is a fixed source with
// every_account_publish on. validateFixed has refused options that do not
// decode.
func (sc SourceConfig) everyAccountPublishes() bool {
	if sc.Type != typeFixed {
		return false
	}
	opts, err := decodeFixedOptions(sc.Options)
	return err == nil && opts.EveryAccountPublish
}

func lowerAll(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = strings.ToLower(s)
	}
	return out
}
