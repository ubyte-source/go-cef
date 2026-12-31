package cef

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

// refUnescape decodes each escape pair of table left to right and keeps any other
// backslash as a literal byte.
func refUnescape(raw []byte, table map[byte]byte) []byte {
	out := []byte{}
	for i := 0; i < len(raw); i++ {
		if raw[i] == '\\' && i+1 < len(raw) {
			if r, ok := table[raw[i+1]]; ok {
				out = append(out, r)
				i++
				continue
			}
		}
		out = append(out, raw[i])
	}
	return out
}

// Escape tables of the reference: the byte after a backslash and the byte the pair
// stands for.
func refHeaderEscapes() map[byte]byte { return map[byte]byte{'|': '|', '\\': '\\'} }

func refValueEscapes() map[byte]byte {
	return map[byte]byte{'=': '=', '\\': '\\', 'n': '\n', 'r': '\r'}
}

func TestUnescapeCleanRawIsACappedView(t *testing.T) {
	raw := []byte("clean value and more")[:11]
	for name, f := range map[string]func(raw, dst []byte) []byte{
		"UnescapeHeader": UnescapeHeader, "UnescapeExtValue": UnescapeExtValue,
	} {
		if got := f(raw, make([]byte, 0, 64)); &got[0] != &raw[0] || len(got) != 11 || cap(got) != 11 {
			t.Errorf("%s(%q) = len %d cap %d, want raw itself with capacity 11", name, raw, len(got), cap(got))
		}
		if got := f(raw[:0], nil); got == nil {
			t.Errorf("%s of no bytes = nil, want raw itself", name)
		}
	}
}

func TestUnescapeAllocs(t *testing.T) {
	clean, raw := []byte("clean"), []byte(`\x1234567`) // raw decodes to as many bytes
	for name, f := range map[string]func(raw, dst []byte) []byte{
		"UnescapeHeader": UnescapeHeader, "UnescapeExtValue": UnescapeExtValue,
	} {
		dst, own := append(make([]byte, 0, len(raw)+1), "held"...), bytes.Clone(raw)
		over, inPlace, grown := clean, clean, clean
		assertAllocs(t, 0, func() { _ = f(clean, nil) })
		assertAllocs(t, 0, func() { over, inPlace = f(raw, dst), f(own, own[:0]) })
		assertAllocs(t, 1, func() { grown = f(raw, nil) })
		if !bytes.Equal(over, raw) || &over[0] != &dst[0] || cap(over) != cap(dst) || !bytes.Equal(grown, raw) {
			t.Errorf("%s(%q) = %q over dst with room for %d, %q grown, want %q in both and room for %d",
				name, raw, over, cap(over), grown, raw, cap(dst))
		}
		if !bytes.Equal(inPlace, raw) || &inPlace[0] != &own[0] {
			t.Errorf("%s(%q) in place = %q, want it in raw itself", name, raw, inPlace)
		}
	}
}

func TestUnescapeCostIsLinear(t *testing.T) {
	for _, tc := range []struct {
		name, unit string
		decode     func(raw, dst []byte) []byte
	}{
		{"UnescapeHeader", `\\`, UnescapeHeader},
		{"UnescapeHeader", "plain", UnescapeHeader},
		{"UnescapeExtValue", `\x`, UnescapeExtValue},
	} {
		small := []byte(`\\` + strings.Repeat(tc.unit, 4096) + `\\`)
		large := []byte(`\\` + strings.Repeat(tc.unit, 4096*costScale) + `\\`)
		dst := make([]byte, 0, len(large))
		var out []byte
		assertCost(t, func() { out = tc.decode(small, dst) }, func() { out = tc.decode(large, dst) })
		if len(out) == 0 || t.Failed() {
			t.Fatalf("%s(%d x %q) = %d bytes, failed %t, want some and a linear cost",
				tc.name, 4096*costScale, tc.unit, len(out), t.Failed())
		}
	}
}

func FuzzUnescapeHeader(f *testing.F) {
	for _, s := range []string{`a\|b\\c\\\|\`, "\\n\\=\\\n"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		checkUnescape(t, "UnescapeHeader", UnescapeHeader, raw, refHeaderEscapes())
	})
}

func FuzzUnescapeExtValue(f *testing.F) {
	for _, s := range []string{`a\=b\\c\n\r\\\=\`, `C:\\new\\run \x\|`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		checkUnescape(t, "UnescapeExtValue", UnescapeExtValue, raw, refValueEscapes())
	})
}

// checkUnescape checks f against the reference on raw: out of place, in place and the
// capped view of clean input.
func checkUnescape(t *testing.T, name string, f func(raw, dst []byte) []byte, raw []byte, table map[byte]byte) {
	t.Helper()
	want := refUnescape(raw, table)
	got := f(raw, nil)
	if !bytes.Equal(got, want) {
		t.Fatalf("%s(%q) = %q, want %q", name, raw, got, want)
	}
	if bytes.IndexByte(raw, '\\') < 0 && (len(got) != len(raw) || cap(got) != len(raw)) {
		t.Fatalf("%s(%q) of clean input = len %d cap %d, want raw capped", name, raw, len(got), cap(got))
	}
	inPlace := bytes.Clone(raw)
	if got := f(inPlace, inPlace[:0]); !bytes.Equal(got, want) {
		t.Fatalf("%s(%q) in place = %q, want %q", name, raw, got, want)
	}
}

func BenchmarkUnescapeHeader(b *testing.B) {
	benchUnescape(b, UnescapeHeader, refHeaderEscapes())
}

func BenchmarkUnescapeExtValue(b *testing.B) {
	benchUnescape(b, UnescapeExtValue, refValueEscapes())
}

// benchUnescape measures f on a clean value, a typical escaped one and dense escapes.
func benchUnescape(b *testing.B, f func(raw, dst []byte) []byte, table map[byte]byte) {
	b.Helper()
	for _, s := range []struct {
		name string
		raw  []byte
	}{
		{"Clean", []byte("Suspicious network activity detected on OT segment")},
		{"Typical", []byte(`test\=value\nwith escapes and a \\ backslash \| pipe`)},
		{"Dense", []byte(strings.Repeat(`\\`, 512))},
	} {
		b.Run(s.name, func(b *testing.B) {
			dst := make([]byte, 0, len(s.raw))
			if got := f(s.raw, dst); !bytes.Equal(got, refUnescape(s.raw, table)) {
				b.Fatalf("unescape(%q) = %q, want the reference", s.raw, got)
			}
			b.ReportAllocs()
			b.SetBytes(int64(len(s.raw)))
			for b.Loop() {
				_ = f(s.raw, dst)
			}
		})
	}
}

func ExampleUnescapeHeader() {
	fmt.Println(string(UnescapeHeader([]byte(`detected a \| in message`), nil)))
	// Output: detected a | in message
}

func ExampleUnescapeExtValue() {
	fmt.Printf("%q\n", UnescapeExtValue([]byte(`a\=b\nc`), nil))
	// Output: "a=b\nc"
}
