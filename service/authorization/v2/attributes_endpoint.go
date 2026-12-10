package authorization

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/opentdf/platform/service/policy/filestore"
)

// AttributesEndpoint publicly serves the attribute definitions the PDP
// evaluates against — the single source of truth for attribute discovery.
// Attribute FQNs (https://<namespace>/attr/<name>[/value/<v>]) dereference
// when the namespace host points at this platform (directly or via the
// arks reverse proxy):
//
//   - GET /attributes                 → every attribute definition
//   - GET /attributes/register        → public attribute register discovery JSON
//   - GET /attr/{name}                → one attribute definition
//   - GET /attr/{name}/value/{value}  → one attribute value
//
// Only wired for the file-backed policy provider (`policy_file`), where the
// served definitions are byte-for-byte the snapshot decisions use. Because
// the snapshot is immutable for the process lifetime, every response body is
// marshaled ONCE at construction: the public, unauthenticated handlers do no
// cloning, no marshaling, and no store access per request, and a 404 always
// means "genuinely not defined" — there is no backend error to mask.
type AttributesEndpoint struct {
	// Marshaled {"attributes":[...]} listing.
	listJSON []byte
	// Marshaled publicRegister projection of filestore.Register.
	registerJSON []byte
	// FQN path component ("/attr/<name>") → precomputed entry.
	bySuffix map[string][]attributeEntry
}

type attributeEntry struct {
	// Namespace FQN prefix ("https://<host>") for Host disambiguation.
	namespacePrefix string
	attrJSON        []byte
	// value → marshaled policy.Value.
	valueJSON map[string][]byte
}

// publicRegister is the unauthenticated discovery projection served at
// GET /attributes/register. It intentionally omits internal operator metadata
// (lifecycle_policy, authority, descriptions, grantor, actions, freshness
// timings/endpoints, notes, and marker owner/schema/notes), which remain in
// the policy file and offline `policy register export` output.
type publicRegister struct {
	SchemaVersion int               `json:"schema_version"`
	Namespaces    []publicNamespace `json:"namespaces"`
	Attributes    []publicAttribute `json:"attributes"`
	PolicyMarkers []publicMarker    `json:"policy_markers,omitempty"`
}

type publicNamespace struct {
	Name   string `json:"name"`
	FQN    string `json:"fqn"`
	Status string `json:"status"`
}

type publicAttribute struct {
	FQN           string        `json:"fqn"`
	Namespace     string        `json:"namespace"`
	NamespaceFQN  string        `json:"namespace_fqn"`
	Name          string        `json:"name"`
	Rule          string        `json:"rule"`
	Status        string        `json:"status"`
	Dynamic       bool          `json:"dynamic"`
	ValuePrefix   string        `json:"value_prefix"`
	ValuePattern  string        `json:"value_pattern,omitempty"`
	CanonicalForm string        `json:"canonical_form,omitempty"`
	Values        []publicValue `json:"values"`
}

type publicValue struct {
	Value  string `json:"value"`
	FQN    string `json:"fqn"`
	Status string `json:"status"`
}

type publicMarker struct {
	Key     string `json:"key"`
	Version string `json:"version,omitempty"`
	Status  string `json:"status"`
}

// Definitions are static for the process lifetime (the snapshot loads at
// startup), but keep the cache window modest so a redeploy propagates.
const attributesCacheControl = "public, max-age=300"

// NewAttributesEndpoint precomputes all responses from the snapshot.
func NewAttributesEndpoint(store *filestore.Store) (*AttributesEndpoint, error) {
	attrs, err := store.ListAllAttributes(context.Background())
	if err != nil {
		return nil, fmt.Errorf("list attributes: %w", err)
	}

	e := &AttributesEndpoint{
		bySuffix: map[string][]attributeEntry{},
	}

	parts := make([]string, 0, len(attrs))
	for _, a := range attrs {
		j, err := protojson.Marshal(a)
		if err != nil {
			return nil, fmt.Errorf("marshal attribute %q: %w", a.GetFqn(), err)
		}
		parts = append(parts, string(j))

		fqn := a.GetFqn()
		idx := strings.Index(fqn, "/attr/")
		if idx < 0 {
			continue
		}
		entry := attributeEntry{
			namespacePrefix: fqn[:idx],
			attrJSON:        j,
			valueJSON:       map[string][]byte{},
		}
		for _, v := range a.GetValues() {
			vj, err := protojson.Marshal(v)
			if err != nil {
				return nil, fmt.Errorf("marshal value %q: %w", v.GetFqn(), err)
			}
			entry.valueJSON[v.GetValue()] = vj
		}
		suffix := fqn[idx:]
		e.bySuffix[suffix] = append(e.bySuffix[suffix], entry)
	}
	e.listJSON = []byte(fmt.Sprintf(`{"attributes":[%s]}`, strings.Join(parts, ",")))
	regJSON, err := marshalPublicRegister(store.Register())
	if err != nil {
		return nil, fmt.Errorf("marshal attribute register: %w", err)
	}
	e.registerJSON = regJSON
	return e, nil
}

func (e *AttributesEndpoint) Mount(mux *http.ServeMux) {
	mux.HandleFunc("GET /attributes", e.handleList)
	mux.HandleFunc("GET /attributes/register", e.handleRegister)
	mux.HandleFunc("GET /attr/{name}", e.handleAttribute)
	mux.HandleFunc("GET /attr/{name}/value/{value}", e.handleValue)
}

func (e *AttributesEndpoint) handleList(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, e.listJSON)
}

func (e *AttributesEndpoint) handleRegister(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, e.registerJSON)
}

// attributeByName matches on the FQN path component `/attr/<name>` so the
// lookup works regardless of which host the request arrived on
// (platform.arkavo.net or the namespace host itself). When the same
// attribute name exists in several namespaces, the request Host picks the
// namespace; an unresolvable ambiguity is a 404.
func (e *AttributesEndpoint) attributeByName(r *http.Request, name string) *attributeEntry {
	matches := e.bySuffix["/attr/"+name]
	switch len(matches) {
	case 0:
		return nil
	case 1:
		return &matches[0]
	}
	host := strings.Split(r.Host, ":")[0]
	for i := range matches {
		if matches[i].namespacePrefix == "https://"+host {
			return &matches[i]
		}
	}
	return nil
}

func (e *AttributesEndpoint) handleAttribute(w http.ResponseWriter, r *http.Request) {
	entry := e.attributeByName(r, r.PathValue("name"))
	if entry == nil {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, entry.attrJSON)
}

func (e *AttributesEndpoint) handleValue(w http.ResponseWriter, r *http.Request) {
	entry := e.attributeByName(r, r.PathValue("name"))
	if entry == nil {
		http.NotFound(w, r)
		return
	}
	vj, ok := entry.valueJSON[r.PathValue("value")]
	if !ok {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, vj)
}

func writeJSON(w http.ResponseWriter, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", attributesCacheControl)
	_, _ = w.Write(body)
}

func marshalPublicRegister(reg *filestore.Register) ([]byte, error) {
	pub := projectPublicRegister(reg)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(pub); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func projectPublicRegister(reg *filestore.Register) publicRegister {
	if reg == nil {
		return publicRegister{
			SchemaVersion: filestore.RegisterSchemaVersion,
			Namespaces:    []publicNamespace{},
			Attributes:    []publicAttribute{},
		}
	}
	pub := publicRegister{
		SchemaVersion: reg.SchemaVersion,
		Namespaces:    make([]publicNamespace, 0, len(reg.Namespaces)),
		Attributes:    make([]publicAttribute, 0, len(reg.Attributes)),
		PolicyMarkers: make([]publicMarker, 0, len(reg.PolicyMarkers)),
	}
	for _, ns := range reg.Namespaces {
		pub.Namespaces = append(pub.Namespaces, publicNamespace{
			Name:   ns.Name,
			FQN:    ns.FQN,
			Status: ns.Status,
		})
	}
	for i := range reg.Attributes {
		a := &reg.Attributes[i]
		vals := make([]publicValue, 0, len(a.Values))
		for _, v := range a.Values {
			vals = append(vals, publicValue{
				Value:  v.Value,
				FQN:    v.FQN,
				Status: v.Status,
			})
		}
		pub.Attributes = append(pub.Attributes, publicAttribute{
			FQN:           a.FQN,
			Namespace:     a.Namespace,
			NamespaceFQN:  a.NamespaceFQN,
			Name:          a.Name,
			Rule:          a.Rule,
			Status:        a.Status,
			Dynamic:       a.Dynamic,
			ValuePrefix:   a.ValuePrefix,
			ValuePattern:  a.ValuePattern,
			CanonicalForm: a.CanonicalForm,
			Values:        vals,
		})
	}
	for _, m := range reg.PolicyMarkers {
		pub.PolicyMarkers = append(pub.PolicyMarkers, publicMarker{
			Key:     m.Key,
			Version: m.Version,
			Status:  m.Status,
		})
	}
	return pub
}
