package cef

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

// fieldText and fieldBytes are named types, which the escapers and ValidKey take as
// they take a string and a byte slice.
type (
	fieldText  string
	fieldBytes []byte
)

// escapeTexts returns "" and texts of 1 to 17 bytes, each one byte among fillers at
// each place: every byte a field or a value escapes, and bytes beside them.
func escapeTexts() []string {
	texts := []string{""}
	for n := 1; n <= 17; n++ {
		for k := range n {
			for _, fill := range []byte("az0 \x7f\xff") {
				for _, c := range []byte("\\|=\r\n\x00\t\x1f !~\x80\xa0") {
					b := bytes.Repeat([]byte{fill}, n)
					b[k] = c
					texts = append(texts, string(b))
				}
			}
		}
	}
	return texts
}

func TestAppendEscapedHeaderMarksEachLane(t *testing.T) {
	for _, s := range escapeTexts() {
		if got, want := AppendEscapedHeader(nil, s), refEscapeHeader(s); string(got) != want {
			t.Fatalf("AppendEscapedHeader(%q) = %q, want %q", s, got, want)
		}
	}
}

func TestAppendEscapedExtValueMarksEachLane(t *testing.T) {
	for _, s := range escapeTexts() {
		if got, want := AppendEscapedExtValue(nil, s), refEscapeValue(s); string(got) != want {
			t.Fatalf("AppendEscapedExtValue(%q) = %q, want %q", s, got, want)
		}
	}
}

func TestValidKeyBytes(t *testing.T) {
	long := strings.Repeat("k", 300)
	for key, want := range map[string]bool{long: true, long + " ": false, "é": false} {
		if got := ValidKey(key); got != want {
			t.Errorf("ValidKey(%q) = %t, want %t", key, got, want)
		}
	}
	for c := range 256 {
		want := strings.IndexByte(refKeyBytes, byte(c)) >= 0
		if got := ValidKey([]byte{byte(c)}); got != want {
			t.Errorf("ValidKey(%q) = %t, want %t", byte(c), got, want)
		}
	}
}

func TestAppendEscapedAllocs(t *testing.T) {
	const text, header, value = "Palo Alto Networks | PAN-OS = \\ fw\r\nx",
		`Palo Alto Networks \| PAN-OS = \\ fw  x`, `Palo Alto Networks | PAN-OS \= \\ fw\r\nx`
	raw := []byte(text)
	for _, tc := range []struct {
		f    func(dst []byte) []byte
		want string
	}{
		{func(dst []byte) []byte { return AppendEscapedHeader(dst, text) }, header},
		{func(dst []byte) []byte { return AppendEscapedHeader(dst, raw) }, header},
		{func(dst []byte) []byte { return AppendEscapedExtValue(dst, text) }, value},
		{func(dst []byte) []byte { return AppendEscapedExtValue(dst, raw) }, value},
	} {
		dst := make([]byte, 0, len(tc.want))
		var got []byte
		assertAllocs(t, 0, func() { got = tc.f(dst) })
		if string(got) != tc.want {
			t.Errorf("escaping %q = %q, want %q", text, got, tc.want)
		}
	}
	key, ofText, ofBytes := strings.Repeat("k", 40), false, false
	keyBytes := []byte(key)
	assertAllocs(t, 0, func() { ofText, ofBytes = ValidKey(key), ValidKey(keyBytes) })
	if !ofText || !ofBytes {
		t.Errorf("ValidKey(%q) = %t, of bytes %t, want true, true", key, ofText, ofBytes)
	}
}

func TestAppendEscapedCostIsLinear(t *testing.T) {
	for _, tc := range []struct {
		name, unit string
		encode     func(dst []byte, s string) []byte
	}{
		{"AppendEscapedHeader", "|", AppendEscapedHeader[string]},
		{"AppendEscapedExtValue", "a", AppendEscapedExtValue[string]},
	} {
		small, large := strings.Repeat(tc.unit, 4096), strings.Repeat(tc.unit, 4096*costScale)
		dst := make([]byte, 0, 2*len(large))
		var out []byte
		assertCost(t, func() { out = tc.encode(dst, small) }, func() { out = tc.encode(dst, large) })
		if len(out) < len(large) || t.Failed() {
			t.Fatalf("%s(%d x %q) = %d bytes, failed %t, want %d or more and a linear cost",
				tc.name, len(large), tc.unit, len(out), t.Failed(), len(large))
		}
	}
}

func TestByteClassesMatchTheirSets(t *testing.T) {
	for _, tc := range []struct {
		class byte
		set   string
	}{
		{classHeaderEscape, `|\`},
		{classValueEscape, `=\nr`},
		{classHeaderSpecial, "\\|\r\n"},
		{classValueSpecial, "\\=\r\n"},
		{classTrailing, " \r\n"},
	} {
		for c := range 256 {
			want := strings.IndexByte(tc.set, byte(c)) >= 0
			if got := byteClasses[c]&tc.class != 0; got != want {
				t.Errorf("byte %q in class %#x = %t, want %t", byte(c), tc.class, got, want)
			}
		}
	}
}

// refEscapeHeader returns field escaped by literal replacement: '\' and '|' behind a
// backslash, CR and LF as spaces.
func refEscapeHeader(field string) string {
	return strings.NewReplacer(`\`, `\\`, "|", `\|`, "\r", " ", "\n", " ").Replace(field)
}

// refEscapeValue returns value escaped by literal replacement: '\' and '=' behind a
// backslash, CR and LF as \r and \n.
func refEscapeValue(value string) string {
	return strings.NewReplacer(`\`, `\\`, "=", `\=`, "\r", `\r`, "\n", `\n`).Replace(value)
}

func FuzzAppendEscapedHeader(f *testing.F) {
	f.Add("a|b\\c\r\nd")
	f.Fuzz(func(t *testing.T, field string) {
		got := AppendEscapedHeader(nil, field)
		if want := refEscapeHeader(field); string(got) != want {
			t.Fatalf("AppendEscapedHeader(%q) = %q, want %q", field, got, want)
		}
		want := strings.NewReplacer("\r", " ", "\n", " ").Replace(field)
		if back := UnescapeHeader(got, nil); string(back) != want {
			t.Fatalf("UnescapeHeader(AppendEscapedHeader(%q)) = %q, want %q", field, back, want)
		}
		if fromBytes := AppendEscapedHeader(nil, fieldBytes(field)); !bytes.Equal(fromBytes, got) {
			t.Fatalf("AppendEscapedHeader(nil, fieldBytes(%q)) = %q, want %q", field, fromBytes, got)
		}
	})
}

func FuzzAppendEscapedExtValue(f *testing.F) {
	f.Add("a=b\\c\r\n")
	f.Fuzz(func(t *testing.T, value string) {
		got := AppendEscapedExtValue(nil, value)
		if want := refEscapeValue(value); string(got) != want {
			t.Fatalf("AppendEscapedExtValue(%q) = %q, want %q", value, got, want)
		}
		if back := UnescapeExtValue(got, nil); string(back) != value {
			t.Fatalf("UnescapeExtValue(AppendEscapedExtValue(%q)) = %q, want it back", value, back)
		}
		if fromBytes := AppendEscapedExtValue(nil, fieldBytes(value)); !bytes.Equal(fromBytes, got) {
			t.Fatalf("AppendEscapedExtValue(nil, fieldBytes(%q)) = %q, want %q", value, fromBytes, got)
		}
	})
}

func FuzzValidKey(f *testing.F) {
	f.Add("cs1Label")
	f.Fuzz(func(t *testing.T, key string) {
		if got, want := ValidKey(fieldText(key)), refIsKey([]byte(key)); got != want {
			t.Fatalf("ValidKey(%q) = %t, want %t", key, got, want)
		}
	})
}

func FuzzAppendEscapedEventParses(f *testing.F) {
	f.Add("Vendor|X", "Product", "msg", "a = b \\ c\nd", "src", "10.0.0.1")
	f.Fuzz(func(t *testing.T, vendor, product, k1, v1, k2, v2 string) {
		if !refIsKey([]byte(k1)) || !refIsKey([]byte(k2)) {
			return
		}
		v2 = strings.TrimRight(v2, " ")
		header := []string{vendor, product, "1.0", "100", "Name", "5"}
		line := []byte("CEF:0|")
		for _, field := range header {
			line = append(AppendEscapedHeader(line, field), '|')
		}
		line = AppendEscapedExtValue(append(append(line, k1...), '='), v1)
		line = AppendEscapedExtValue(append(append(append(line, ' '), k2...), '='), v2)
		var e Event
		if err := e.Parse(line, MaxExtensions); err != nil {
			t.Fatalf("Parse(%q) = %v, want nil", line, err)
		}
		if diff := escapedDiff(&e, header, [][2]string{{k1, v1}, {k2, v2}}); diff != "" {
			t.Fatalf("Parse(%q): %s", line, diff)
		}
	})
}

// escapedDiff returns the first header field or pair of e whose bytes are not the
// literal escapes of the text it was built from, or do not decode back to that text.
func escapedDiff(e *Event, header []string, pairs [][2]string) string {
	spans := [...]Span{e.DeviceVendor(), e.DeviceProduct(), e.DeviceVersion(), e.DeviceEventClassID(), e.Name(),
		e.Severity()}
	oneLine := strings.NewReplacer("\r", " ", "\n", " ")
	for i, field := range header {
		raw := e.Bytes(spans[i])
		if string(raw) != refEscapeHeader(field) || string(UnescapeHeader(raw, nil)) != oneLine.Replace(field) {
			return fmt.Sprintf("header field %d = %q, want %q", i, raw, refEscapeHeader(field))
		}
	}
	for i, kv := range pairs {
		p, ok := e.ExtAt(i)
		raw := e.Bytes(p.Value)
		if !ok || e.Text(p.Key) != kv[0] || string(raw) != refEscapeValue(kv[1]) ||
			string(UnescapeExtValue(raw, nil)) != kv[1] {
			return fmt.Sprintf("pair %d = %q=%q, want %q=%q", i, e.Bytes(p.Key), raw, kv[0], refEscapeValue(kv[1]))
		}
	}
	return ""
}

func BenchmarkAppendEscapedHeader(b *testing.B) {
	benchEscape(b, AppendEscapedHeader[string], refEscapeHeader, "Palo Alto Networks | PAN-OS \\ firewall")
}

func BenchmarkAppendEscapedExtValue(b *testing.B) {
	benchEscape(b, AppendEscapedExtValue[string], refEscapeValue, "https://example.com/path?query=value&other=1\\x")
}

// benchEscape measures f on a clean text and on value, which needs escapes, each result
// first compared with ref's.
func benchEscape(b *testing.B, f func([]byte, string) []byte, ref func(string) string, value string) {
	b.Helper()
	for _, s := range []struct{ name, text string }{
		{"Clean", "Suspicious network activity detected on OT segment"},
		{"Escaped", value},
	} {
		b.Run(s.name, func(b *testing.B) {
			dst := make([]byte, 0, 4*len(s.text))
			if got, want := f(dst, s.text), ref(s.text); string(got) != want {
				b.Fatalf("escaping %q = %q, want %q", s.text, got, want)
			}
			b.ReportAllocs()
			b.SetBytes(int64(len(s.text)))
			for b.Loop() {
				_ = f(dst, s.text)
			}
		})
	}
}

func BenchmarkValidKey(b *testing.B) {
	key := "deviceCustomString1Label"
	if !ValidKey(key) {
		b.Fatalf("ValidKey(%q) = false, want true", key)
	}
	b.ReportAllocs()
	for b.Loop() {
		_ = ValidKey(key)
	}
}

func ExampleAppendEscapedExtValue() {
	line := []byte("CEF:0|")
	for _, field := range []string{"Vendor", "Product|X", "1.0", "100", "Name", "5"} {
		line = append(AppendEscapedHeader(line, field), '|')
	}
	line = AppendEscapedExtValue(append(line, "msg="...), "a=b\nc")
	fmt.Println(string(line), ValidKey("msg"))
	// Output: CEF:0|Vendor|Product\|X|1.0|100|Name|5|msg=a\=b\nc true
}
