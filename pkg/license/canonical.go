package license

import (
	"bytes"
	"encoding/json"
	"sort"
)

// CanonicalBytes returns the deterministic, sorted-key JSON encoding of the
// payload. This exact byte sequence is what gets signed and verified, so it
// MUST be stable regardless of Go map iteration order or struct field order.
//
// Determinism is achieved by:
//   - marshaling into a generic value tree,
//   - recursively sorting every object's keys,
//   - re-encoding with HTML escaping disabled and no extra whitespace.
//
// The signature covers this complete canonical payload (security red line).
func CanonicalBytes(p *Payload) ([]byte, error) {
	if p == nil {
		return nil, newError(CodeMalformed, "nil payload", nil)
	}
	// Marshal to bytes first so time.Time etc. use their canonical JSON form.
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, newError(CodeMalformed, "marshal payload", err)
	}
	var tree any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber() // preserve number fidelity; avoid float re-formatting
	if err := dec.Decode(&tree); err != nil {
		return nil, newError(CodeMalformed, "decode payload tree", err)
	}
	var buf bytes.Buffer
	if err := encodeCanonical(&buf, tree); err != nil {
		return nil, newError(CodeMalformed, "encode canonical", err)
	}
	return buf.Bytes(), nil
}

// encodeCanonical writes v to buf as canonical JSON: object keys sorted,
// no insignificant whitespace, HTML escaping disabled.
func encodeCanonical(buf *bytes.Buffer, v any) error {
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	return encodeNode(buf, enc, v)
}

func encodeNode(buf *bytes.Buffer, enc *json.Encoder, v any) error {
	switch val := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := encodeElement(buf, enc, k); err != nil {
				return err
			}
			buf.WriteByte(':')
			if err := encodeNode(buf, enc, val[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
		return nil
	case []any:
		buf.WriteByte('[')
		for i, item := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := encodeNode(buf, enc, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
		return nil
	default:
		return encodeScalar(buf, enc, v)
	}
}

func encodeScalar(buf *bytes.Buffer, enc *json.Encoder, v any) error {
	switch s := v.(type) {
	case string:
		return encodeElement(buf, enc, s)
	case json.Number:
		buf.WriteString(s.String())
		return nil
	case bool:
		if s {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
		return nil
	case nil:
		buf.WriteString("null")
		return nil
	default:
		return encodeElement(buf, enc, v)
	}
}

// A single encoder and destination are reused for one traversal. Encode adds
// exactly one LF, outside the encoded string. Remove only this terminator.
func encodeElement(buf *bytes.Buffer, enc *json.Encoder, value any) error {
	if err := enc.Encode(value); err != nil {
		return err
	}
	buf.Truncate(buf.Len() - 1)
	return nil
}
