package pkcs7

import "testing"

// Parse must never panic on malformed/truncated input: it should return an
// error instead. Regression test for a BER length/tag parser that indexed
// past the end of a too-short buffer.
func TestParse_ShortInputDoesNotPanic(t *testing.T) {
	inputs := [][]byte{
		{0x30},       // SEQUENCE tag with no length byte at all
		{0x1f},       // extended-form tag with no continuation byte
		{0x3f},       // extended-form constructed tag, same issue
		{0x1f, 0x80}, // extended-form tag, continuation byte present but no final byte
	}
	for _, in := range inputs {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("Parse panicked on % X: %v", in, r)
				}
			}()
			if _, err := Parse(in); err == nil {
				t.Errorf("Parse(% X): expected an error, got nil", in)
			}
		}()
	}
}
