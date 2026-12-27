package pkcs7

import "testing"

// buildNestedOctetString wraps a tiny OCTET STRING in `depth` levels of
// SEQUENCE, each one's declared length exactly matching its real content
// (fully legitimate BER, no overlap or truncation).
func buildNestedOctetString(depth int) []byte {
	cur := []byte{0x04, 0x04, 0xAA, 0xBB, 0xCC, 0xDD}
	for i := 0; i < depth; i++ {
		l := len(cur)
		var hdr []byte
		switch {
		case l < 128:
			hdr = []byte{0x30, byte(l)}
		case l < 256:
			hdr = []byte{0x30, 0x81, byte(l)}
		default:
			hdr = []byte{0x30, 0x82, byte(l >> 8), byte(l)}
		}
		cur = append(append([]byte{}, hdr...), cur...)
	}
	return cur
}

// A deeply (but validly) nested BER structure must be rejected rather than
// accepted: without a nesting-depth bound, ber2der's recursive
// asn1Structured.EncodeTo re-copies the shrinking-by-one-header remainder
// of the buffer at every level, so total allocation grows quadratically
// (and worse) with nesting depth alone, on an input of only a few KB.
func TestBer2Der_RejectsExcessiveNestingDepth(t *testing.T) {
	// within the bound: must still succeed
	if _, err := ber2der(buildNestedOctetString(maxNestingDepth - 5)); err != nil {
		t.Errorf("legitimate nesting within the bound was rejected: %v", err)
	}
	// past the bound: must be rejected, not silently allowed to blow up
	_, err := ber2der(buildNestedOctetString(maxNestingDepth + 10))
	if err == nil {
		t.Fatal("expected an error for nesting past the depth bound, got nil")
	}
}
