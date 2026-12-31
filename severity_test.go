package cef

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
	"testing"
)

func TestEventSeverityLevelAllocs(t *testing.T) {
	var e Event
	if err := e.Parse([]byte("CEF:0|V|P|1|C|N|Very-High|"), MaxExtensions); err != nil {
		t.Fatalf("Parse = %v, want nil", err)
	}
	assertAllocs(t, 0, func() { _, _, _ = e.SeverityLevel() })
	var name string
	assertAllocs(t, 0, func() { name = LevelVeryHigh.String() })
	assertAllocs(t, 1, func() { name = Level(200).String() })
	_ = name
}

// refSeverityLevel classifies a severity field by the documented table: the level name,
// the number and the validity.
func refSeverityLevel(field string) (name string, num int, ok bool) {
	if n, err := strconv.Atoi(field); err == nil && n >= 0 && n <= 10 && strconv.Itoa(n) == field {
		names := [...]string{"Unknown", "Low", "Low", "Low", "Medium", "Medium", "Medium", "High", "High",
			"Very-High", "Very-High"}
		return names[n], n, true
	}
	for _, named := range []struct {
		name string
		num  int
	}{{"Unknown", 0}, {"Low", 3}, {"Medium", 6}, {"High", 8}, {"Very-High", 10}} {
		if strings.EqualFold(field, named.name) && isASCII(field) {
			return named.name, named.num, true
		}
	}
	return "Unknown", 0, false
}

// isASCII reports whether s holds only ASCII bytes.
func isASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func FuzzEventSeverityLevel(f *testing.F) {
	for _, field := range []string{
		"uNKNOWN", "lOW", "mEDIUM", "hIGH", "vERY-hIGH", "/", ":", "05", "11", "+5", " 5", "5 ",
		"Very\rHigh", "VeryHigh", "Un\u212anown",
	} {
		f.Add(field)
	}
	for _, name := range []string{"Unknown", "Low", "Medium", "High", "Very-High"} {
		for i := range len(name) {
			f.Add(name[:i] + string(name[i]-1) + name[i+1:])
			f.Add(name[:i] + string(name[i]+1) + name[i+1:])
		}
	}
	f.Fuzz(func(t *testing.T, field string) {
		if strings.ContainsAny(field, `|\`) {
			return
		}
		var e Event
		line := "CEF:0|V|P|1|C|N|" + field + "|"
		if err := e.Parse([]byte(line), MaxExtensions); err != nil {
			t.Fatalf("Parse(%q) = %v, want nil", line, err)
		}
		level, num, ok := e.SeverityLevel()
		name, wantNum, wantOK := refSeverityLevel(field)
		if level.String() != name || num != wantNum || ok != wantOK {
			t.Fatalf("SeverityLevel() of %q = %v, %d, %t, want %s, %d, %t",
				field, level, num, ok, name, wantNum, wantOK)
		}
	})
}

func FuzzLevelString(f *testing.F) {
	for _, n := range []uint8{0, 1, 2, 3, 4, 5, 255} {
		f.Add(n)
	}
	f.Fuzz(func(t *testing.T, n uint8) {
		names := [...]string{"Unknown", "Low", "Medium", "High", "Very-High"}
		want := "Level(" + strconv.Itoa(int(n)) + ")"
		if int(n) < len(names) {
			want = names[n]
		}
		if got := Level(n).String(); got != want {
			t.Fatalf("Level(%d).String() = %q, want %q", n, got, want)
		}
	})
}

func BenchmarkEventSeverityLevel(b *testing.B) {
	for _, field := range []string{"7", "0", "High", "Very-High", "bogus"} {
		b.Run(field, func(b *testing.B) {
			var e Event
			if err := e.Parse([]byte("CEF:0|V|P|1|C|N|"+field+"|"), MaxExtensions); err != nil {
				b.Fatalf("Parse = %v, want nil", err)
			}
			name, num, ok := refSeverityLevel(field)
			if level, n, valid := e.SeverityLevel(); level.String() != name || n != num || valid != ok {
				b.Fatalf("SeverityLevel() = %v, %d, %t, want %s, %d, %t", level, n, valid, name, num, ok)
			}
			b.ReportAllocs()
			for b.Loop() {
				_, _, _ = e.SeverityLevel()
			}
		})
	}
}

func BenchmarkFoldMatch(b *testing.B) {
	benchForms(b, bytes.Fields([]byte("Medium medium MEDIUM Podium Medius")),
		func(text []byte) bool { return foldMatch(text, "medium") },
		func(text []byte) bool { return bytes.EqualFold(text, []byte("medium")) })
}

func BenchmarkIsLow(b *testing.B) {
	benchForms(b, bytes.Fields([]byte("Low low LOW Row Law Lov")), isLow,
		func(text []byte) bool { return bytes.EqualFold(text, []byte("low")) })
}

func BenchmarkLevelString(b *testing.B) {
	if LevelVeryHigh.String() != "Very-High" {
		b.Fatalf("LevelVeryHigh.String() = %q, want %q", LevelVeryHigh, "Very-High")
	}
	out := heapCell[string](b)
	b.ReportAllocs()
	for b.Loop() {
		*out = LevelVeryHigh.String()
	}
}

func ExampleEvent_SeverityLevel() {
	var e Event
	if err := e.Parse([]byte("CEF:0|Vendor|Product|1.0|100|Name|very-high|"), MaxExtensions); err != nil {
		fmt.Println(err)
		return
	}
	level, num, ok := e.SeverityLevel()
	fmt.Println(level, num, ok)
	// Output: Very-High 10 true
}
