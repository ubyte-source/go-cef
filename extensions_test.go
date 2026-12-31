package cef

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// extPairs parses testHeaderOnly followed by ext under MaxExtensions and returns the
// pairs as key=value texts, with the error.
func extPairs(t *testing.T, ext string) ([]string, error) {
	t.Helper()
	var e Event
	err := e.Parse([]byte(testHeaderOnly+ext), MaxExtensions)
	pairs := make([]string, 0, e.ExtCount())
	for k, v := range e.All() {
		pairs = append(pairs, e.Text(k)+"="+e.Text(v))
	}
	if !e.HeaderComplete() {
		t.Fatalf("Parse of extension %q: HeaderComplete() = %t, want true", ext, e.HeaderComplete())
	}
	return pairs, err
}

func TestEventParseExtensionsReadsThePairs(t *testing.T) {
	for _, tc := range []struct {
		ext  string
		want []string
	}{
		{"\r\n", nil},
		{"a=1 b=2 \r \n", []string{"a=1", "b=2"}},
		{"a=1\t", []string{"a=1\t"}},
		{"msg=x\nc=d", []string{"msg=x\nc=d"}},
		{"a==b c=d", []string{"a==b", "c=d"}},
		{"k=v " + strings.Repeat("a", 200) + "=x", []string{"k=v", strings.Repeat("a", 200) + "=x"}},
	} {
		got, err := extPairs(t, tc.ext)
		if err != nil || strings.Join(got, "|") != strings.Join(tc.want, "|") {
			t.Errorf("extension %q = %q, %v, want %q, nil", tc.ext, got, err, tc.want)
		}
	}
}

func TestEventParseExtensionsKeyFaults(t *testing.T) {
	first := len(testHeaderOnly)
	for _, tc := range []struct {
		ext string
		pos int
	}{
		{"  junk  ", first + 2},
		{"\ta=1", first},
		{"\na=1", first},
	} {
		var e Event
		err := e.Parse([]byte(testHeaderOnly+tc.ext), MaxExtensions)
		if pe := asParseError(err); pe == nil || !errors.Is(err, ErrExtKey) || int(pe.Position) != tc.pos {
			t.Errorf("extension %q = %v, want ErrExtKey at byte %d", tc.ext, err, tc.pos)
		}
		if !e.HeaderComplete() || e.ExtCount() != 0 || e.Text(e.Name()) != "Name" {
			t.Errorf("extension %q: HeaderComplete %t, ExtCount %d, Name %q, want the header kept and no pair",
				tc.ext, e.HeaderComplete(), e.ExtCount(), e.Text(e.Name()))
		}
	}
}

func TestEventGrowPairsDoublesUpToTheLimit(t *testing.T) {
	var e Event
	for i, step := range []struct{ limit, want int }{{1, 1}, {100, 16}, {100, 32}, {40, 40}} {
		e.growPairs(step.limit)
		if cap(e.pairs) != step.want {
			t.Errorf("growth %d under the limit %d = %d pairs, want %d", i, step.limit, cap(e.pairs), step.want)
		}
	}
	if got := reflect.TypeFor[pair]().Size(); got != 16 {
		t.Errorf("pair record = %d bytes, want 16", got)
	}
}

func BenchmarkClassStart(b *testing.B) {
	benchForms(b, benchTexts("Denied TCP connection", " ", ""),
		func(text []byte) int { return classStart(text, classTrailing) },
		func(text []byte) int { return len(bytes.TrimRight(text, " \r\n")) })
}
