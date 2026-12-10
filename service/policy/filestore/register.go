package filestore

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/opentdf/platform/lib/identifier"
	"github.com/opentdf/platform/protocol/go/policy"
)

// Register is the canonical, machine-readable attribute register exported from
// a policy Schema. Downstream services, SDKs, and CI checks compare compiled
// attribute prefixes, value patterns, and policy markers against this file.
type Register struct {
	SchemaVersion   int                 `json:"schema_version"`
	LifecyclePolicy string              `json:"lifecycle_policy,omitempty"`
	Namespaces      []RegisterNamespace `json:"namespaces"`
	Attributes      []RegisterAttribute `json:"attributes"`
	PolicyMarkers   []RegisterMarker    `json:"policy_markers,omitempty"`

	// compiledPatterns caches compiled value_pattern regexes keyed by attribute FQN.
	compiledPatterns map[string]*regexp.Regexp
}

// RegisterNamespace describes one attribute namespace in the register.
type RegisterNamespace struct {
	Name        string `json:"name"`
	FQN         string `json:"fqn"`
	Status      string `json:"status"`
	Authority   string `json:"authority,omitempty"`
	Description string `json:"description,omitempty"`
}

// RegisterAttribute describes one attribute definition in the register.
type RegisterAttribute struct {
	FQN           string          `json:"fqn"`
	Namespace     string          `json:"namespace"`
	NamespaceFQN  string          `json:"namespace_fqn"`
	Name          string          `json:"name"`
	Rule          string          `json:"rule"`
	Status        string          `json:"status"`
	Description   string          `json:"description,omitempty"`
	Dynamic       bool            `json:"dynamic"`
	ValuePrefix   string          `json:"value_prefix"`
	ValuePattern  string          `json:"value_pattern,omitempty"`
	CanonicalForm string          `json:"canonical_form,omitempty"`
	Grantor       string          `json:"grantor,omitempty"`
	Actions       []string        `json:"actions,omitempty"`
	Freshness     *FreshnessDef   `json:"freshness,omitempty"`
	Values        []RegisterValue `json:"values"`
	Notes         string          `json:"notes,omitempty"`
}

// RegisterValue describes one enumerated attribute value. For hierarchy rules,
// slice order is authoritative (index 0 is highest rank).
type RegisterValue struct {
	Value       string `json:"value"`
	FQN         string `json:"fqn"`
	Status      string `json:"status"`
	Description string `json:"description,omitempty"`
}

// RegisterMarker describes a policy-level JSON member carried outside
// body.dataAttributes inside a bound TDF policy.
type RegisterMarker struct {
	Key         string `json:"key"`
	Version     string `json:"version,omitempty"`
	Status      string `json:"status"`
	Owner       string `json:"owner,omitempty"`
	Description string `json:"description,omitempty"`
	Schema      string `json:"schema,omitempty"`
	Notes       string `json:"notes,omitempty"`
}

// LifecycleViolation reports a breaking taxonomy change between a baseline
// register and a candidate register.
type LifecycleViolation struct {
	Code    string `json:"code"`
	Target  string `json:"target"`
	Message string `json:"message"`
}

const (
	// RegisterSchemaVersion is the current exported register JSON schema version.
	RegisterSchemaVersion = 1

	// StatusActive marks a definition, value, or marker in active use for tagging and grants.
	StatusActive = "active"
	// StatusInert marks a declared definition or marker that is not currently granted or enforced.
	StatusInert = "inert"
	// StatusDeprecated marks a retired name that must not be tagged on new data, deleted, renamed, or reused.
	StatusDeprecated = "deprecated"

	// FreshnessRouteTokenClaim indicates subject facts arrive in a signed token claim.
	FreshnessRouteTokenClaim = "token-claim"
	// FreshnessRouteLiveLookup indicates subject facts are resolved by a live service lookup.
	FreshnessRouteLiveLookup = "live-lookup"
	// FreshnessRouteFixedConfig indicates grants come from static platform configuration.
	FreshnessRouteFixedConfig = "fixed-config"
	// FreshnessRouteNone indicates nothing currently grants the definition.
	FreshnessRouteNone = "none"

	// GrantorNone marks an attribute with no active grantor (inert or deprecated).
	GrantorNone = "none"

	ruleAnyOf     = "anyOf"
	ruleAllOf     = "allOf"
	ruleHierarchy = "hierarchy"
)

// BuildRegister validates register fields on s and builds a deterministic
// Register snapshot. All register metadata fields are optional here so minimal
// policy files keep loading; call ValidateStrict to enforce full register
// completeness.
func BuildRegister(s *Schema) (*Register, error) {
	if s == nil {
		return nil, errors.New("filestore: nil schema")
	}

	reg := &Register{
		SchemaVersion:    RegisterSchemaVersion,
		LifecyclePolicy:  strings.TrimSpace(s.LifecyclePolicy),
		Namespaces:       make([]RegisterNamespace, 0, len(s.Namespaces)),
		Attributes:       make([]RegisterAttribute, 0, len(s.Attributes)),
		PolicyMarkers:    make([]RegisterMarker, 0, len(s.PolicyMarkers)),
		compiledPatterns: map[string]*regexp.Regexp{},
	}

	nsByName, err := buildRegisterNamespaces(s.Namespaces, reg)
	if err != nil {
		return nil, err
	}
	if err := buildRegisterAttributes(s.Attributes, nsByName, reg); err != nil {
		return nil, err
	}
	if err := buildRegisterMarkers(s.PolicyMarkers, reg); err != nil {
		return nil, err
	}

	sort.Slice(reg.Namespaces, func(i, j int) bool {
		return reg.Namespaces[i].FQN < reg.Namespaces[j].FQN
	})
	sort.Slice(reg.Attributes, func(i, j int) bool {
		return reg.Attributes[i].FQN < reg.Attributes[j].FQN
	})
	sort.Slice(reg.PolicyMarkers, func(i, j int) bool {
		return reg.PolicyMarkers[i].Key < reg.PolicyMarkers[j].Key
	})

	return reg, nil
}

// LoadRegister loads a Register from either a policy file (.yaml/.yml/.json)
// or an exported register JSON file (identified by schema_version > 0).
func LoadRegister(path string) (*Register, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("filestore: read %q: %w", path, err)
	}

	if strings.EqualFold(filepath.Ext(path), ".json") {
		var probe struct {
			SchemaVersion int `json:"schema_version"`
		}
		if err := json.Unmarshal(data, &probe); err == nil && probe.SchemaVersion > 0 {
			return unmarshalExportedRegister(path, data)
		}
	}

	schema, err := LoadSchema(path)
	if err != nil {
		return nil, err
	}
	return BuildRegister(schema)
}

// CheckLifecycle compares baseline against candidate and returns every
// violation of the append-only / never-rename / never-delete / never-reuse
// lifecycle rule for sealed TDF data.
func CheckLifecycle(baseline, candidate *Register) []LifecycleViolation {
	if baseline == nil || candidate == nil {
		return nil
	}
	var violations []LifecycleViolation
	violations = append(violations, checkNamespaceLifecycle(baseline.Namespaces, candidate.Namespaces)...)
	violations = append(violations, checkAttributeLifecycle(baseline.Attributes, candidate.Attributes)...)
	violations = append(violations, checkMarkerLifecycle(baseline.PolicyMarkers, candidate.PolicyMarkers)...)

	sort.Slice(violations, func(i, j int) bool {
		if violations[i].Target != violations[j].Target {
			return violations[i].Target < violations[j].Target
		}
		return violations[i].Code < violations[j].Code
	})
	return violations
}

// String formats a LifecycleViolation for human and CI output.
func (v LifecycleViolation) String() string {
	return fmt.Sprintf("[%s] %s: %s", v.Code, v.Target, v.Message)
}

// Clone returns a deep copy of r so callers cannot mutate shared Store state.
func (r *Register) Clone() *Register {
	if r == nil {
		return nil
	}
	out := &Register{
		SchemaVersion:    r.SchemaVersion,
		LifecyclePolicy:  r.LifecyclePolicy,
		Namespaces:       slices.Clone(r.Namespaces),
		Attributes:       make([]RegisterAttribute, len(r.Attributes)),
		PolicyMarkers:    slices.Clone(r.PolicyMarkers),
		compiledPatterns: make(map[string]*regexp.Regexp, len(r.compiledPatterns)),
	}
	for i, a := range r.Attributes {
		cp := a
		cp.Actions = slices.Clone(a.Actions)
		cp.Values = slices.Clone(a.Values)
		if a.Freshness != nil {
			f := *a.Freshness
			cp.Freshness = &f
		}
		out.Attributes[i] = cp
	}
	for k, re := range r.compiledPatterns {
		out.compiledPatterns[k] = re
	}
	return out
}

// MarshalJSONIndent encodes r as deterministic 2-space indented JSON with a
// trailing newline suitable for committing to source control.
func (r *Register) MarshalJSONIndent() ([]byte, error) {
	if r == nil {
		return nil, errors.New("filestore: nil register")
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(r); err != nil {
		return nil, fmt.Errorf("filestore: marshal register: %w", err)
	}
	return buf.Bytes(), nil
}

// ValidateStrict enforces full Attribute Practice Statement completeness on r.
func (r *Register) ValidateStrict() []error {
	if r == nil {
		return []error{errors.New("filestore: nil register")}
	}
	var errs []error
	if strings.TrimSpace(r.LifecyclePolicy) == "" {
		errs = append(errs, errors.New("register missing lifecycle_policy"))
	}
	for _, ns := range r.Namespaces {
		if strings.TrimSpace(ns.Authority) == "" {
			errs = append(errs, fmt.Errorf("namespace %q missing authority", ns.FQN))
		}
		if strings.TrimSpace(ns.Description) == "" {
			errs = append(errs, fmt.Errorf("namespace %q missing description", ns.FQN))
		}
	}
	for i := range r.Attributes {
		errs = append(errs, validateStrictAttribute(&r.Attributes[i])...)
	}
	for _, m := range r.PolicyMarkers {
		if strings.TrimSpace(m.Version) == "" {
			errs = append(errs, fmt.Errorf("policy_marker %q missing version", m.Key))
		}
		if strings.TrimSpace(m.Owner) == "" {
			errs = append(errs, fmt.Errorf("policy_marker %q missing owner", m.Key))
		}
		if strings.TrimSpace(m.Description) == "" {
			errs = append(errs, fmt.Errorf("policy_marker %q missing description", m.Key))
		}
	}
	return errs
}

// ValidateValueFQN checks that rawFQN is structurally valid for the PDP, names
// a defined attribute, and carries a valid value under this register. When
// allowDeprecated is false, deprecated and inert namespaces, definitions, or
// values are rejected (appropriate for sealers).
func (r *Register) ValidateValueFQN(rawFQN string, allowDeprecated bool) error {
	if r == nil {
		return errors.New("filestore: nil register")
	}
	parsed, err := identifier.Parse[*identifier.FullyQualifiedAttribute](rawFQN)
	if err != nil {
		return fmt.Errorf("value FQN %q is not a valid OpenTDF attribute value FQN: %w", rawFQN, err)
	}
	if parsed.Value == "" {
		return fmt.Errorf("value FQN %q must have form https://<namespace>/attr/<name>/value/<value>", rawFQN)
	}

	canonicalAttrFQN := "https://" + parsed.Namespace + "/attr/" + parsed.Name
	canonicalPrefix := canonicalAttrFQN + "/value/"
	if !strings.HasPrefix(rawFQN, canonicalPrefix) {
		return fmt.Errorf("value FQN %q attribute prefix must be canonical lowercase %q", rawFQN, canonicalPrefix)
	}
	val := rawFQN[len(canonicalPrefix):]

	attr := r.findAttribute(canonicalAttrFQN)
	if attr == nil {
		return fmt.Errorf("value FQN %q references unknown attribute %q", rawFQN, canonicalAttrFQN)
	}
	if !allowDeprecated {
		if ns := r.findNamespace(attr.NamespaceFQN); ns != nil && ns.Status != StatusActive {
			return fmt.Errorf("value FQN %q uses %s namespace %q (not active for new sealing)", rawFQN, ns.Status, ns.FQN)
		}
		if attr.Status != StatusActive {
			return fmt.Errorf("value FQN %q uses %s attribute %q (not active for new sealing)", rawFQN, attr.Status, attr.FQN)
		}
	}

	if attr.Dynamic {
		return r.validateDynamicValue(rawFQN, attr, val)
	}
	return validateEnumeratedValue(rawFQN, attr, allowDeprecated)
}

func (r *Register) findNamespace(fqn string) *RegisterNamespace {
	for i := range r.Namespaces {
		if r.Namespaces[i].FQN == fqn {
			return &r.Namespaces[i]
		}
	}
	return nil
}

func (r *Register) findAttribute(fqn string) *RegisterAttribute {
	for i := range r.Attributes {
		if r.Attributes[i].FQN == fqn {
			return &r.Attributes[i]
		}
	}
	return nil
}

func (r *Register) validateDynamicValue(rawFQN string, attr *RegisterAttribute, val string) error {
	if attr.ValuePattern == "" {
		return nil
	}
	re, ok := r.compiledPatterns[attr.FQN]
	if !ok {
		compiled, err := regexp.Compile(attr.ValuePattern)
		if err != nil {
			return fmt.Errorf("attribute %q has invalid value_pattern %q: %w", attr.FQN, attr.ValuePattern, err)
		}
		re = compiled
	}
	if !re.MatchString(val) {
		if attr.CanonicalForm != "" {
			return fmt.Errorf("value FQN %q value %q does not match pattern %q (canonical form: %s)", rawFQN, val, attr.ValuePattern, attr.CanonicalForm)
		}
		return fmt.Errorf("value FQN %q value %q does not match pattern %q", rawFQN, val, attr.ValuePattern)
	}
	return nil
}

func validateEnumeratedValue(rawFQN string, attr *RegisterAttribute, allowDeprecated bool) error {
	for _, v := range attr.Values {
		if rawFQN == v.FQN {
			if !allowDeprecated && v.Status != StatusActive {
				return fmt.Errorf("value FQN %q uses %s value %q (not active for new sealing)", rawFQN, v.Status, v.FQN)
			}
			return nil
		}
		if strings.EqualFold(rawFQN, v.FQN) {
			return fmt.Errorf("value FQN %q must match canonical FQN %q", rawFQN, v.FQN)
		}
	}
	return fmt.Errorf("value FQN %q is not in attribute %q allowed values", rawFQN, attr.FQN)
}

func buildRegisterNamespaces(defs []NamespaceDef, reg *Register) (map[string]RegisterNamespace, error) {
	nsByName := make(map[string]RegisterNamespace, len(defs))
	for i, def := range defs {
		if err := checkIdentifier(fmt.Sprintf("namespace at index %d name", i), def.Name); err != nil {
			return nil, err
		}
		if def.FQN != "" && def.FQN != strings.TrimSpace(def.FQN) {
			return nil, fmt.Errorf("filestore: namespace %q fqn %q must not have leading or trailing whitespace", def.Name, def.FQN)
		}
		name := strings.ToLower(def.Name)
		if _, dup := nsByName[name]; dup {
			return nil, fmt.Errorf("filestore: duplicate namespace %q", name)
		}
		status, err := normalizeStatus(def.Status)
		if err != nil {
			return nil, fmt.Errorf("filestore: namespace %q: %w", def.Name, err)
		}
		fqn := strings.ToLower(def.FQN)
		if fqn == "" {
			fqn = "https://" + name
		}
		rn := RegisterNamespace{
			Name:        name,
			FQN:         fqn,
			Status:      status,
			Authority:   strings.TrimSpace(def.Authority),
			Description: strings.TrimSpace(def.Description),
		}
		nsByName[name] = rn
		reg.Namespaces = append(reg.Namespaces, rn)
	}
	return nsByName, nil
}

func buildRegisterAttributes(defs []AttributeDef, nsByName map[string]RegisterNamespace, reg *Register) error {
	seenAttrs := make(map[string]bool, len(defs))
	for i := range defs {
		ra, re, err := buildSingleRegisterAttribute(&defs[i], nsByName, seenAttrs)
		if err != nil {
			return err
		}
		if re != nil {
			reg.compiledPatterns[ra.FQN] = re
		}
		reg.Attributes = append(reg.Attributes, ra)
	}
	return nil
}

func buildSingleRegisterAttribute(
	def *AttributeDef,
	nsByName map[string]RegisterNamespace,
	seenAttrs map[string]bool,
) (RegisterAttribute, *regexp.Regexp, error) {
	var zero RegisterAttribute
	if err := checkIdentifier(fmt.Sprintf("attribute in namespace %q name", def.Namespace), def.Name); err != nil {
		return zero, nil, err
	}
	if err := checkIdentifier(fmt.Sprintf("attribute %q namespace", def.Name), def.Namespace); err != nil {
		return zero, nil, err
	}
	name := def.Name
	ns, ok := nsByName[strings.ToLower(def.Namespace)]
	if !ok {
		return zero, nil, fmt.Errorf("filestore: attribute %q references unknown namespace %q", def.Name, def.Namespace)
	}
	ruleEnum, err := parseAttributeRule(def.Rule)
	if err != nil {
		return zero, nil, fmt.Errorf("filestore: attribute %q/%q: %w", def.Namespace, def.Name, err)
	}
	ruleName := canonicalRuleName(ruleEnum)
	attrFQN := strings.ToLower(ns.FQN + "/attr/" + name)
	if seenAttrs[attrFQN] {
		return zero, nil, fmt.Errorf("filestore: duplicate attribute %q", attrFQN)
	}
	seenAttrs[attrFQN] = true

	status, err := normalizeStatus(def.Status)
	if err != nil {
		return zero, nil, fmt.Errorf("filestore: attribute %q: %w", attrFQN, err)
	}
	if def.Dynamic && len(def.Values) > 0 {
		return zero, nil, fmt.Errorf("filestore: attribute %q is marked dynamic but also declares %d static values", attrFQN, len(def.Values))
	}
	isDynamic := def.Dynamic || len(def.Values) == 0
	if isDynamic && ruleName == ruleHierarchy {
		return zero, nil, fmt.Errorf("filestore: attribute %q has rule hierarchy and cannot be dynamic", attrFQN)
	}

	var re *regexp.Regexp
	if def.ValuePattern != "" {
		compiled, err := regexp.Compile(def.ValuePattern)
		if err != nil {
			return zero, nil, fmt.Errorf("filestore: attribute %q invalid value_pattern %q: %w", attrFQN, def.ValuePattern, err)
		}
		re = compiled
	}

	values, err := buildRegisterValues(attrFQN, def.Values, re)
	if err != nil {
		return zero, nil, err
	}
	actions, err := normalizeActions(attrFQN, def.Actions)
	if err != nil {
		return zero, nil, err
	}
	var freshness *FreshnessDef
	if def.Freshness != nil {
		normalized, err := normalizeFreshness(attrFQN, *def.Freshness)
		if err != nil {
			return zero, nil, err
		}
		freshness = &normalized
	}

	return RegisterAttribute{
		FQN:           attrFQN,
		Namespace:     ns.Name,
		NamespaceFQN:  ns.FQN,
		Name:          strings.ToLower(name),
		Rule:          ruleName,
		Status:        status,
		Description:   strings.TrimSpace(def.Description),
		Dynamic:       isDynamic,
		ValuePrefix:   attrFQN + "/value/",
		ValuePattern:  def.ValuePattern,
		CanonicalForm: strings.TrimSpace(def.CanonicalForm),
		Grantor:       strings.TrimSpace(def.Grantor),
		Actions:       actions,
		Freshness:     freshness,
		Values:        values,
		Notes:         strings.TrimSpace(def.Notes),
	}, re, nil
}

func buildRegisterValues(attrFQN string, defs []AttrValueDef, pattern *regexp.Regexp) ([]RegisterValue, error) {
	out := make([]RegisterValue, 0, len(defs))
	seen := make(map[string]bool, len(defs))
	for i, v := range defs {
		if err := checkIdentifier(fmt.Sprintf("attribute %q value at index %d", attrFQN, i), v.Value); err != nil {
			return nil, err
		}
		val := v.Value
		lowerVal := strings.ToLower(val)
		if seen[lowerVal] {
			return nil, fmt.Errorf("filestore: attribute %q duplicate value %q", attrFQN, val)
		}
		seen[lowerVal] = true

		status, err := normalizeStatus(v.Status)
		if err != nil {
			return nil, fmt.Errorf("filestore: attribute %q value %q: %w", attrFQN, val, err)
		}
		if pattern != nil && !pattern.MatchString(val) {
			return nil, fmt.Errorf("filestore: attribute %q value %q does not match value_pattern %q", attrFQN, val, pattern.String())
		}
		out = append(out, RegisterValue{
			Value:       val,
			FQN:         strings.ToLower(attrFQN + "/value/" + val),
			Status:      status,
			Description: strings.TrimSpace(v.Description),
		})
	}
	return out, nil
}

func buildRegisterMarkers(defs []PolicyMarkerDef, reg *Register) error {
	seen := make(map[string]bool, len(defs))
	for i, def := range defs {
		if err := checkIdentifier(fmt.Sprintf("policy_marker at index %d key", i), def.Key); err != nil {
			return err
		}
		key := def.Key
		lowerKey := strings.ToLower(key)
		if seen[lowerKey] {
			return fmt.Errorf("filestore: duplicate policy_marker %q", key)
		}
		seen[lowerKey] = true

		status, err := normalizeStatus(def.Status)
		if err != nil {
			return fmt.Errorf("filestore: policy_marker %q: %w", key, err)
		}
		reg.PolicyMarkers = append(reg.PolicyMarkers, RegisterMarker{
			Key:         key,
			Version:     strings.TrimSpace(def.Version),
			Status:      status,
			Owner:       strings.TrimSpace(def.Owner),
			Description: strings.TrimSpace(def.Description),
			Schema:      strings.TrimSpace(def.Schema),
			Notes:       strings.TrimSpace(def.Notes),
		})
	}
	return nil
}

func checkIdentifier(kind, raw string) error {
	if raw == "" {
		return fmt.Errorf("filestore: %s missing", kind)
	}
	if raw != strings.TrimSpace(raw) {
		return fmt.Errorf("filestore: %s %q must not have leading or trailing whitespace", kind, raw)
	}
	return nil
}

func unmarshalExportedRegister(path string, data []byte) (*Register, error) {
	var reg Register
	if err := json.Unmarshal(data, &reg); err != nil {
		return nil, fmt.Errorf("filestore: parse register json %q: %w", path, err)
	}
	if reg.SchemaVersion != RegisterSchemaVersion {
		return nil, fmt.Errorf("filestore: register %q has unsupported schema_version %d (want %d)", path, reg.SchemaVersion, RegisterSchemaVersion)
	}
	reg.compiledPatterns = map[string]*regexp.Regexp{}
	for i := range reg.Attributes {
		a := &reg.Attributes[i]
		if _, err := normalizeStatus(a.Status); err != nil {
			return nil, fmt.Errorf("filestore: register %q attribute %q: %w", path, a.FQN, err)
		}
		if a.ValuePattern != "" {
			re, err := regexp.Compile(a.ValuePattern)
			if err != nil {
				return nil, fmt.Errorf("filestore: register %q attribute %q invalid value_pattern: %w", path, a.FQN, err)
			}
			reg.compiledPatterns[a.FQN] = re
		}
	}
	return &reg, nil
}

func validateStrictAttribute(a *RegisterAttribute) []error {
	var errs []error
	if strings.TrimSpace(a.Description) == "" {
		errs = append(errs, fmt.Errorf("attribute %q missing description", a.FQN))
	}
	if strings.TrimSpace(a.Grantor) == "" {
		errs = append(errs, fmt.Errorf("attribute %q missing grantor (use %q when ungranted)", a.FQN, GrantorNone))
	}
	if a.Freshness == nil || strings.TrimSpace(a.Freshness.Route) == "" {
		errs = append(errs, fmt.Errorf("attribute %q missing freshness.route", a.FQN))
	}
	if a.Status == StatusActive {
		if strings.EqualFold(strings.TrimSpace(a.Grantor), GrantorNone) {
			errs = append(errs, fmt.Errorf("active attribute %q must name an authoritative grantor, not %q", a.FQN, GrantorNone))
		}
		if len(a.Actions) == 0 {
			errs = append(errs, fmt.Errorf("active attribute %q missing actions", a.FQN))
		}
		if a.Freshness != nil && a.Freshness.Route == FreshnessRouteNone {
			errs = append(errs, fmt.Errorf("active attribute %q cannot have freshness.route %q", a.FQN, FreshnessRouteNone))
		}
	}
	if a.Dynamic {
		if strings.TrimSpace(a.ValuePattern) == "" {
			errs = append(errs, fmt.Errorf("dynamic attribute %q missing value_pattern", a.FQN))
		}
		if strings.TrimSpace(a.CanonicalForm) == "" {
			errs = append(errs, fmt.Errorf("dynamic attribute %q missing canonical_form", a.FQN))
		}
	} else if len(a.Values) == 0 {
		errs = append(errs, fmt.Errorf("enumerated attribute %q must declare at least one value", a.FQN))
	}
	return errs
}

func checkNamespaceLifecycle(baseline, candidate []RegisterNamespace) []LifecycleViolation {
	candByFQN := make(map[string]RegisterNamespace, len(candidate))
	for _, ns := range candidate {
		candByFQN[ns.FQN] = ns
	}
	var out []LifecycleViolation
	for _, oldNS := range baseline {
		newNS, ok := candByFQN[oldNS.FQN]
		if !ok {
			out = append(out, LifecycleViolation{
				Code:    "namespace_removed",
				Target:  oldNS.FQN,
				Message: "namespace was removed or renamed; deprecate instead so sealed items remain defined",
			})
			continue
		}
		if oldNS.Status == StatusDeprecated && newNS.Status != StatusDeprecated {
			out = append(out, LifecycleViolation{
				Code:    "namespace_reused",
				Target:  oldNS.FQN,
				Message: fmt.Sprintf("deprecated namespace transitioned to %q; deprecation is terminal and retired names must never be reused", newNS.Status),
			})
		}
	}
	return out
}

func checkAttributeLifecycle(baseline, candidate []RegisterAttribute) []LifecycleViolation {
	candByFQN := make(map[string]RegisterAttribute, len(candidate))
	for i := range candidate {
		candByFQN[candidate[i].FQN] = candidate[i]
	}
	var out []LifecycleViolation
	for i := range baseline {
		oldAttr := &baseline[i]
		newAttr, ok := candByFQN[oldAttr.FQN]
		if !ok {
			out = append(out, LifecycleViolation{
				Code:    "attribute_removed",
				Target:  oldAttr.FQN,
				Message: "attribute was removed or renamed; deprecate instead so sealed items are never stranded or reopened",
			})
			continue
		}
		if oldAttr.Status == StatusDeprecated && newAttr.Status != StatusDeprecated {
			out = append(out, LifecycleViolation{
				Code:    "attribute_reused",
				Target:  oldAttr.FQN,
				Message: fmt.Sprintf("deprecated attribute transitioned to %q; deprecation is terminal and retired names must never be reused", newAttr.Status),
			})
		}
		if oldAttr.Rule != newAttr.Rule {
			out = append(out, LifecycleViolation{
				Code:    "attribute_rule_changed",
				Target:  oldAttr.FQN,
				Message: fmt.Sprintf("rule changed from %q to %q; changing a rule retroactively alters access to sealed items", oldAttr.Rule, newAttr.Rule),
			})
		}
		if oldAttr.Dynamic != newAttr.Dynamic {
			out = append(out, LifecycleViolation{
				Code:    "attribute_dynamic_changed",
				Target:  oldAttr.FQN,
				Message: fmt.Sprintf("dynamic changed from %t to %t", oldAttr.Dynamic, newAttr.Dynamic),
			})
		}
		if oldAttr.Dynamic && newAttr.Dynamic && oldAttr.ValuePattern != "" && oldAttr.ValuePattern != newAttr.ValuePattern {
			out = append(out, LifecycleViolation{
				Code:    "value_pattern_changed",
				Target:  oldAttr.FQN,
				Message: fmt.Sprintf("dynamic value_pattern changed from %q to %q; changing an established pattern can reject previously sealed values (introduce a new definition instead)", oldAttr.ValuePattern, newAttr.ValuePattern),
			})
		}
		out = append(out, checkValueLifecycle(oldAttr, &newAttr)...)
	}
	return out
}

func checkValueLifecycle(oldAttr, newAttr *RegisterAttribute) []LifecycleViolation {
	newIdx := make(map[string]int, len(newAttr.Values))
	for i, v := range newAttr.Values {
		newIdx[v.FQN] = i
	}
	var out []LifecycleViolation
	lastNewPos := -1
	hierarchyReordered := false
	for _, oldVal := range oldAttr.Values {
		pos, ok := newIdx[oldVal.FQN]
		if !ok {
			out = append(out, LifecycleViolation{
				Code:    "value_removed",
				Target:  oldVal.FQN,
				Message: "attribute value was removed or renamed; deprecate instead so sealed items remain defined",
			})
			continue
		}
		if oldVal.Status == StatusDeprecated && newAttr.Values[pos].Status != StatusDeprecated {
			out = append(out, LifecycleViolation{
				Code:    "value_reused",
				Target:  oldVal.FQN,
				Message: fmt.Sprintf("deprecated value transitioned to %q; deprecation is terminal and retired names must never be reused", newAttr.Values[pos].Status),
			})
		}
		if oldAttr.Rule == ruleHierarchy && newAttr.Rule == ruleHierarchy {
			if pos < lastNewPos {
				hierarchyReordered = true
			}
			lastNewPos = pos
		}
	}
	if hierarchyReordered {
		out = append(out, LifecycleViolation{
			Code:    "hierarchy_reordered",
			Target:  oldAttr.FQN,
			Message: "existing hierarchy values were reordered, which changes rank for already-sealed items",
		})
	}
	return out
}

func checkMarkerLifecycle(baseline, candidate []RegisterMarker) []LifecycleViolation {
	// Compare exact JSON member spelling: a case-only rename produces a
	// different JSON key on sealed policies.
	candByKey := make(map[string]RegisterMarker, len(candidate))
	for _, m := range candidate {
		candByKey[m.Key] = m
	}
	var out []LifecycleViolation
	for _, oldM := range baseline {
		newM, ok := candByKey[oldM.Key]
		if !ok {
			out = append(out, LifecycleViolation{
				Code:    "marker_removed",
				Target:  oldM.Key,
				Message: "policy marker was removed or renamed; deprecate instead so existing sealed policies remain documented",
			})
			continue
		}
		if oldM.Status == StatusDeprecated && newM.Status != StatusDeprecated {
			out = append(out, LifecycleViolation{
				Code:    "marker_reused",
				Target:  oldM.Key,
				Message: fmt.Sprintf("deprecated policy marker transitioned to %q; deprecation is terminal and retired marker keys must never be reused", newM.Status),
			})
		}
	}
	return out
}

func normalizeStatus(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", StatusActive:
		return StatusActive, nil
	case StatusInert:
		return StatusInert, nil
	case StatusDeprecated:
		return StatusDeprecated, nil
	default:
		return "", fmt.Errorf("unknown status %q (expected active|inert|deprecated)", raw)
	}
}

func normalizeActions(attrFQN string, actions []string) ([]string, error) {
	if len(actions) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(actions))
	seen := make(map[string]bool, len(actions))
	for _, raw := range actions {
		a := strings.ToLower(strings.TrimSpace(raw))
		if a == "" {
			return nil, fmt.Errorf("filestore: attribute %q contains empty action", attrFQN)
		}
		if seen[a] {
			return nil, fmt.Errorf("filestore: attribute %q contains duplicate action %q", attrFQN, a)
		}
		seen[a] = true
		out = append(out, a)
	}
	sort.Strings(out)
	return out, nil
}

func normalizeFreshness(attrFQN string, f FreshnessDef) (FreshnessDef, error) {
	route := strings.ToLower(strings.TrimSpace(f.Route))
	switch route {
	case "", FreshnessRouteTokenClaim, FreshnessRouteLiveLookup, FreshnessRouteFixedConfig, FreshnessRouteNone:
	default:
		return FreshnessDef{}, fmt.Errorf("filestore: attribute %q unknown freshness.route %q (expected token-claim|live-lookup|fixed-config|none)", attrFQN, f.Route)
	}
	return FreshnessDef{
		Route:           route,
		Source:          strings.TrimSpace(f.Source),
		Refresh:         strings.TrimSpace(f.Refresh),
		Expiry:          strings.TrimSpace(f.Expiry),
		RevocationDelay: strings.TrimSpace(f.RevocationDelay),
	}, nil
}

func canonicalRuleName(rule policy.AttributeRuleTypeEnum) string {
	switch rule {
	case policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF:
		return ruleAllOf
	case policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY:
		return ruleHierarchy
	case policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF,
		policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_UNSPECIFIED:
		return ruleAnyOf
	default:
		return ruleAnyOf
	}
}
