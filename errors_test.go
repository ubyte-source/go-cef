package cef

import (
	"errors"
	"fmt"
	"strconv"
	"testing"
)

// sentinels returns every sentinel of the package with its documented text.
func sentinels() []struct {
	err  error
	text string
} {
	return []struct {
		err  error
		text string
	}{
		{ErrEmpty, "cef: empty input"},
		{ErrPrefix, "cef: expecting CEF: prefix"},
		{ErrVersion, "cef: version is not 1 to 4 digits without a leading zero"},
		{ErrIncompleteHeader, "cef: incomplete CEF header"},
		{ErrExtKey, "cef: invalid extension key"},
		{ErrExtOverflow, "cef: extension count exceeds maximum"},
		{ErrInputTooLarge, "cef: input longer than 4294967295 bytes"},
		{ErrInvalidUTF8, "cef: event text is not UTF-8"},
	}
}

func TestParseErrorAllocs(t *testing.T) {
	pe := &ParseError{Err: strconv.ErrSyntax, Position: 4294967295}
	var text string
	var err error
	assertAllocs(t, 1, func() { text = pe.Error() })
	assertAllocs(t, 0, func() { err = pe.Unwrap() })
	if text != "invalid syntax at byte 4294967295" || !errors.Is(err, strconv.ErrSyntax) {
		t.Errorf("Error() = %q, Unwrap() = %v, want the text of ErrSyntax with the offset, and ErrSyntax", text, err)
	}
}

func FuzzParseErrorError(f *testing.F) {
	f.Add(uint32(0), 0)
	for i := range sentinels() {
		f.Add(uint32(4294967295), i)
	}
	f.Fuzz(func(t *testing.T, pos uint32, which int) {
		all := sentinels()
		s := all[uint(which)%uint(len(all))]
		pe := &ParseError{Err: s.err, Position: pos}
		want := s.text + " at byte " + strconv.FormatUint(uint64(pos), 10)
		if got := pe.Error(); got != want {
			t.Fatalf("Error() = %q, want %q", got, want)
		}
		if !errors.Is(pe, s.err) || !errors.Is(pe.Unwrap(), s.err) {
			t.Fatalf("ParseError{%v}: Is = %t, Unwrap() = %v, want true and %v", s.err, errors.Is(pe, s.err),
				pe.Unwrap(), s.err)
		}
	})
}

func BenchmarkParseErrorError(b *testing.B) {
	pe := &ParseError{Err: ErrIncompleteHeader, Position: 19}
	if got := pe.Error(); got != "cef: incomplete CEF header at byte 19" {
		b.Fatalf("Error() = %q, want the documented text", got)
	}
	out := heapCell[string](b)
	b.ReportAllocs()
	for b.Loop() {
		*out = pe.Error()
	}
}

func BenchmarkParseErrorUnwrap(b *testing.B) {
	pe := &ParseError{Err: ErrIncompleteHeader, Position: 19}
	if !errors.Is(pe.Unwrap(), ErrIncompleteHeader) {
		b.Fatalf("Unwrap() = %v, want %v", pe.Unwrap(), ErrIncompleteHeader)
	}
	out := heapCell[error](b)
	b.ReportAllocs()
	for b.Loop() {
		*out = pe.Unwrap()
	}
}

func BenchmarkConstErrorError(b *testing.B) {
	if ErrEmpty.Error() != "cef: empty input" {
		b.Fatalf("ErrEmpty.Error() = %q, want %q", ErrEmpty.Error(), "cef: empty input")
	}
	b.ReportAllocs()
	for b.Loop() {
		_ = ErrEmpty.Error()
	}
}

func ExampleParseError() {
	var e Event
	err := e.Parse([]byte("CEF:0|Vendor|Product"), MaxExtensions)
	fmt.Println(err, errors.Is(err, ErrIncompleteHeader))
	// Output: cef: incomplete CEF header at byte 20 true
}
