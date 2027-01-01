package cef

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"
)

// testEvent is the event most cef.go tests read.
const testEvent = `CEF:0|Security|threatmanager|1.0|100|worm successfully stopped|10|` +
	`src=10.0.0.1 dst=2.1.2.2 spt=1232 msg=a \= b`

// parsed returns an Event parsed from line, failing t on a fault.
func parsed(tb testing.TB, line string) *Event {
	tb.Helper()
	e := new(Event)
	if err := e.Parse([]byte(line), MaxExtensions); err != nil {
		tb.Fatalf("Parse(%q) = %v, want nil", line, err)
	}
	return e
}

// fields returns what the reading methods of e answer, SeverityLevel and MarshalText
// included, as one comparable text. It does without fmt, whose pools would order two
// goroutines that call it and hide a race between them.
func fields(e *Event) string {
	b := []byte("v" + e.Version().String() + " headerComplete=" + strconv.FormatBool(e.HeaderComplete()) +
		" n=" + strconv.Itoa(e.ExtCount()))
	quote := func(mark, text string) { b = strconv.AppendQuote(append(b, mark...), text) }
	for _, s := range [...]Span{e.DeviceVendor(), e.DeviceProduct(), e.DeviceVersion(), e.DeviceEventClassID(),
		e.Name(), e.Severity()} {
		quote("|", e.Text(s))
	}
	for k, v := range e.All() {
		last, _ := e.Ext(e.Bytes(k))
		quote(" ", e.Text(k))
		quote("=", e.Text(v))
		quote(", last ", e.Text(last))
	}
	level, num, ok := e.SeverityLevel()
	text, err := e.MarshalText()
	quote(" "+level.String()+" "+strconv.Itoa(num)+" "+strconv.FormatBool(ok)+" ", e.String())
	quote(" "+strconv.FormatBool(err == nil)+" ", string(text))
	return string(b)
}

func TestVersionStringAllocs(t *testing.T) {
	var text string
	assertAllocs(t, 0, func() { text = Version(99).String() })
	assertAllocs(t, 1, func() { text = Version(100).String() })
	_ = text
}

func TestSpanAndExtPairStringAllocs(t *testing.T) {
	widest := Span{Start: math.MaxUint32, End: math.MaxUint32}
	longest := ExtPair{Key: widest, Value: widest}
	var text string
	assertAllocs(t, 1, func() { text = widest.String() })
	assertAllocs(t, 1, func() { text = longest.String() })
	_ = text
	assertAllocs(t, 0, func() { _ = widest.Len() })
	assertAllocs(t, 0, func() { _ = widest.IsEmpty() })
}

func TestEventAccessorsAllocateNothing(t *testing.T) {
	e := parsed(t, testEvent)
	assertAllocs(t, 0, func() {
		_, _, _, _, _ = e.DeviceVendor(), e.DeviceProduct(), e.DeviceVersion(), e.DeviceEventClassID(), e.Name()
		_, _, _, _ = e.Severity(), e.Version(), e.HeaderComplete(), e.ExtCount()
		_, _ = e.ExtAt(3)
	})
}

func TestEventZeroValueIsEmpty(t *testing.T) {
	var e Event
	want := `v0 headerComplete=false n=0|""|""|""|""|""|"" Unknown 0 false ` +
		`"Event{ver=0 vendor= product= devver= classid= name= sev= exts=0}" false ""`
	if got := fields(&e); got != want {
		t.Errorf("fields of the zero Event = %s, want %s", got, want)
	}
	if b := e.Bytes(Span{}); b == nil || len(b) != 0 || cap(b) != 0 {
		t.Errorf("Bytes([0:0]) on the zero Event = %q cap %d (nil %t), want an empty view", b, cap(b), b == nil)
	}
}

// TestEventReadersShareAnEvent reads one Event from two goroutines, so that -race
// reports a reading method that writes to it.
func TestEventReadersShareAnEvent(t *testing.T) {
	e := parsed(t, testEvent)
	want := fields(e)
	var readers sync.WaitGroup
	for range 2 {
		readers.Go(func() {
			if got, clone := fields(e), fields(e.Clone()); got != want || clone != want {
				t.Errorf("fields of a shared Event = %s, of its Clone %s, want %s", got, clone, want)
			}
		})
	}
	readers.Wait()
}

func TestEventAllFollowsTheInputAndStops(t *testing.T) {
	var e Event
	pairs := e.All()
	if err := e.Parse([]byte(testEvent), MaxExtensions); err != nil {
		t.Fatalf("Parse = %v, want nil", err)
	}
	var got []string
	for k, v := range pairs {
		got = append(got, e.Text(k)+"="+e.Text(v))
		if len(got) == 2 {
			break
		}
	}
	if want := "src=10.0.0.1 dst=2.1.2.2"; strings.Join(got, " ") != want {
		t.Errorf("All() until the second pair = %q, want %q", got, want)
	}
	n := 0
	assertAllocs(t, 0, func() {
		n = 0
		for range e.All() {
			n++
		}
	})
	if n != 4 {
		t.Errorf("pairs of All() = %d, want 4", n)
	}
}

// TestEventExtComparesTheWholeKey asks for each key of an event, each a prefix of the
// next but for the last, with each of its bytes replaced by every byte. The last is so
// long that a copy of its bytes past the first word would allocate.
func TestEventExtComparesTheWholeKey(t *testing.T) {
	const longest = "deviceCustomFloatingPoint1LabelExtended"
	line := []byte(testHeaderOnly + longest + "=1 a=2 ab=3 abc=4 abcd=5 abcde=6")
	e, want := parsed(t, string(line)), refParse(line, MaxExtensions)
	for _, p := range want.pairs {
		for i := range p.key.end - p.key.start {
			key := bytes.Clone(line[p.key.start:p.key.end])
			for c := range 256 {
				key[i] = byte(c)
				if diff := extDiff(e, line, want, key); diff != "" {
					t.Error(diff)
				}
			}
		}
	}
	assertAllocs(t, 0, func() { _, _ = e.ExtString(longest) })
	key := []byte(longest)
	assertAllocs(t, 0, func() { _, _ = e.Ext(key) })
}

func TestKeyPackIsTheFirstWordOfTheKey(t *testing.T) {
	for key, want := range map[string]uint32{
		"": 0, "a": 0x61, "a\xff": 0xff61, "a\xffZ": 0x5aff61, "a\xffZ\x80": 0x805aff61, "a\xffZ\x80_b": 0x805aff61,
	} {
		if got := keyPack(key); got != want {
			t.Errorf("keyPack(%q) = %#x, want %#x", key, got, want)
		}
	}
}

func TestEventBytesReadsOnlyItsBytes(t *testing.T) {
	var e Event
	for _, text := range []string{testEvent, testHeaderOnly} {
		if err := e.UnmarshalText([]byte(text)); err != nil {
			t.Fatalf("UnmarshalText(%q) = %v, want nil", text, err)
		}
	}
	past := Span{Start: 0, End: uint32(len(testHeaderOnly)) + 1}
	if b := e.Bytes(past); b == nil || len(b) != 0 || cap(b) != 0 {
		t.Errorf("Bytes(%v) of a text after a longer one = %q cap %d (nil %t), want an empty view",
			past, b, cap(b), b == nil)
	}
	// 33 bytes: a copy of them would allocate.
	dst, s := make([]byte, 0, 64), Span{Start: 0, End: 33}
	assertAllocs(t, 0, func() { _ = e.Bytes(s) })
	assertAllocs(t, 0, func() { _ = e.AppendBytes(dst, s) })
	var text string
	assertAllocs(t, 1, func() { text = e.Text(Span{Start: 6, End: 8}) })
	assertAllocs(t, 0, func() { text = e.Text(Span{Start: 6, End: 7}) })
	assertAllocs(t, 0, func() { text = e.Text(Span{Start: 6, End: 6}) })
	_ = text
}

func TestEventCloneToRebasesTheSpans(t *testing.T) {
	var c Event
	if err := c.UnmarshalText([]byte(testEvent)); err != nil {
		t.Fatalf("UnmarshalText = %v, want nil", err)
	}
	parsed(t, "CEF:0||P|1|C|N|5|k= \r\n").CloneTo(&c)
	got := [...]Span{c.DeviceVendor(), c.DeviceProduct(), c.DeviceVersion(), c.DeviceEventClassID(), c.Name(),
		c.Severity()}
	want := [...]Span{{0, 0}, {1, 2}, {3, 4}, {5, 6}, {7, 8}, {9, 10}}
	if got != want {
		t.Errorf("CloneTo header spans = %v, want %v", got, want)
	}
	if p, ok := c.ExtAt(0); !ok || p != (ExtPair{Key: Span{11, 12}, Value: Span{13, 13}}) {
		t.Errorf("CloneTo: ExtAt(0) = %v, %t, want [11:12]=[13:13]", p, ok)
	}
	if string(c.raw) != "|P|1|C|N|5|k=" {
		t.Errorf("bytes of the copy = %q, want the ones the spans cover", c.raw)
	}
}

func TestEventCloneToDropsLargeOwnedBytes(t *testing.T) {
	large := parsed(t, string(textOf(100<<10)))
	var dst, empty Event
	assertAllocs(t, 0, func() { large.CloneTo(&dst) })
	held := dst.owned
	for _, tc := range []struct {
		small  *Event
		allocs float64
		own    int
	}{{parsed(t, testEvent), 1, len(testEvent) - len("CEF:0|")}, {&empty, 0, 0}} {
		assertAllocs(t, tc.allocs, func() {
			dst.owned = held
			tc.small.CloneTo(&dst)
		})
		if got := cap(dst.owned); got != tc.own {
			t.Errorf("owned bytes after a copy of %q = %d, want %d", tc.small.raw, got, tc.own)
		}
	}
}

func TestEventCloneAllocs(t *testing.T) {
	withPairs, header, pipes := parsed(t, testEvent), parsed(t, testHeaderOnly), parsed(t, "CEF:0|||||||")
	var zero, version Event
	bare := []byte("CEF:7|")
	if diff := eventDiff(&version, version.Parse(bare, MaxExtensions), refParse(bare, MaxExtensions)); diff != "" {
		t.Fatalf("Parse(%q): %s", bare, diff)
	}
	var kept *Event
	assertAllocs(t, 3, func() { kept = withPairs.Clone() })
	assertAllocs(t, 2, func() { kept = header.Clone() })
	assertAllocs(t, 2, func() { kept = pipes.Clone() })
	assertAllocs(t, 1, func() { kept = version.Clone() })
	assertAllocs(t, 1, func() { kept = zero.Clone() })
	_ = kept
	var dst Event
	assertAllocs(t, 0, func() { withPairs.CloneTo(&dst) })
}

func TestEventCloneToSizesThePairsToTheCopy(t *testing.T) {
	var e, dst Event
	for _, tc := range []struct {
		pairs, want int
	}{{4, 4}, {256, 256}, {257, 257}, {4, 257}, {256, 257}} {
		if err := e.Parse(pairsLine(tc.pairs), 300); err != nil {
			t.Fatalf("Parse(pairsLine(%d), 300) = %v, want nil", tc.pairs, err)
		}
		if got := e.CloneTo(&dst); got != &dst || cap(dst.pairs) != tc.want {
			t.Errorf("CloneTo of %d pairs = %p with room for %d pairs, want %p with %d", tc.pairs, got,
				cap(dst.pairs), &dst, tc.want)
		}
	}
}

func TestEventAppendTextFails(t *testing.T) {
	for _, tc := range []struct {
		err   error
		name  string
		line  []byte
		limit int
	}{
		{ErrIncompleteHeader, "a partial header, not UTF-8", []byte("CEF:0|V|P\xff"), 256},
		{ErrExtOverflow, "257 pairs, not UTF-8", append(pairsLine(256), " x=\xff"...), 257},
		{ErrExtOverflow, "a limit cut before two spaces, not UTF-8", []byte(testHeaderOnly + "a=1 b=\xff  c=3"), 2},
		{ErrExtOverflow, "a limit cut after a CR", []byte(testHeaderOnly + "a=1\r b=2"), 1},
		{ErrExtOverflow, "a limit cut after an LF", []byte(testHeaderOnly + "a=1\n b=2"), 1},
		{ErrInvalidUTF8, "a vendor not UTF-8", []byte("CEF:0|\xff|P|1|C|N|5|"), 256},
		{ErrInvalidUTF8, "a value not UTF-8", []byte(testHeaderOnly + "msg=\xff"), 256},
	} {
		var e Event
		if diff := eventDiff(&e, e.Parse(tc.line, tc.limit), refParse(tc.line, tc.limit)); diff != "" {
			t.Fatalf("%s: Parse(%q, %d): %s", tc.name, tc.line, tc.limit, diff)
		}
		got, err := e.AppendText([]byte("keep"))
		if !errors.Is(err, tc.err) || errors.Unwrap(err) != nil || string(got) != "keep" {
			t.Errorf("%s: AppendText = %q, %v, want %q and the sentinel %v itself", tc.name, got, err, "keep", tc.err)
		}
		assertAllocs(t, 0, func() { got, err = e.MarshalText() })
		if got != nil || !errors.Is(err, tc.err) {
			t.Errorf("%s: MarshalText = %q, %v, want nil, %v", tc.name, got, err, tc.err)
		}
	}
}

func TestEventAppendTextAllocsAtEachVersionLength(t *testing.T) {
	for _, v := range []int{0, 9, 10, 99, 100, 999, 1000, 9999} {
		// 113 bytes is one past an allocation size class, and a copy of the fields or of
		// the pairs would allocate.
		head := "CEF:" + strconv.Itoa(v) + "|V|P|1|C|" + strings.Repeat("n", 33) + "|5|msg="
		line := head + strings.Repeat("x", 113-len(head))
		e := parsed(t, line)
		dst := make([]byte, 0, len(line))
		var text []byte
		var err error
		assertAllocs(t, 0, func() { text, err = e.AppendText(dst) })
		if err != nil || string(text) != line {
			t.Errorf("AppendText into %d bytes = %q, %v, want the input", cap(dst), text, err)
		}
		assertAllocs(t, 1, func() { text, err = e.MarshalText() })
		if err != nil || string(text) != line {
			t.Errorf("MarshalText = %q, %v, want the %d-byte input", text, err, len(line))
		}
	}
}

func TestEventUnmarshalTextTakesMaxExtensionsPairs(t *testing.T) {
	line := pairsLine(257)
	var e Event
	err := errors.Join(e.Parse(line, 257), e.UnmarshalText(line))
	if diff := eventDiff(&e, err, refParse(line, 256)); diff != "" || e.ExtCount() != 256 {
		t.Errorf("UnmarshalText of 257 pairs: %s, %d pairs, want 256", diff, e.ExtCount())
	}
	if text, err := e.MarshalText(); err != nil || !bytes.Equal(text, pairsLine(256)) {
		t.Errorf("MarshalText of the 256 pairs = %q, %v, want pairsLine(256)", text, err)
	}
}

func TestEventUnmarshalTextAllocs(t *testing.T) {
	text := []byte(testEvent)
	var e Event
	var err error
	assertAllocs(t, 0, func() { err = e.UnmarshalText(text) })
	if err != nil {
		t.Errorf("UnmarshalText = %v, want nil", err)
	}
	bad := []byte("CEF:x")
	assertAllocs(t, 1, func() { err = e.UnmarshalText(bad) })
	if diff := faultDiff(err, refParse(bad, 256)); diff != "" {
		t.Errorf("UnmarshalText(%q): %s", bad, diff)
	}
	held := make([]byte, 100<<10)
	assertAllocs(t, 1, func() {
		e.owned = held
		err = e.UnmarshalText(text)
	})
	if err != nil {
		t.Errorf("UnmarshalText after 100 KiB = %v, want nil", err)
	}
}

// textOf returns a valid text of n bytes, n at least 40: testHeaderOnly and one pair.
func textOf(n int) []byte {
	return []byte(testHeaderOnly + "msg=" + strings.Repeat("x", n-len(testHeaderOnly)-len("msg=")))
}

func TestEventUnmarshalTextReusesOwnedBytes(t *testing.T) {
	for _, tc := range []struct {
		held, next, want int
	}{
		{64, 65, 65},
		{65536, 64, 65536},
		{65537, 65536, 65536},
		{100 << 10, 65537, 100 << 10},
	} {
		var e Event
		if err := e.UnmarshalText(textOf(tc.held)); err != nil {
			t.Fatalf("UnmarshalText of %d bytes = %v, want nil", tc.held, err)
		}
		if err := e.UnmarshalText(textOf(tc.next)); err != nil {
			t.Fatalf("UnmarshalText of %d bytes = %v, want nil", tc.next, err)
		}
		if got := cap(e.owned); got != tc.want {
			t.Errorf("owned bytes after texts of %d and %d bytes = %d, want %d", tc.held, tc.next, got, tc.want)
		}
	}
}

// TestEventResetKeepsTheStorage reads a text of over 64 KiB, then an input of more
// pairs than MaxExtensions, and resets: the storage stays, whatever its size, and a
// view of the owned bytes, and the input, are as they were.
func TestEventResetKeepsTheStorage(t *testing.T) {
	text, input := textOf(100<<10), pairsLine(300)
	var e Event
	var err error
	assertAllocs(t, 0, func() {
		err = errors.Join(e.UnmarshalText(text), e.Parse(input, 300))
		e.Reset()
	})
	if zero := (Event{owned: e.owned, pairs: e.pairs[:0]}); err != nil || !reflect.DeepEqual(e, zero) {
		t.Errorf("UnmarshalText, Parse = %v, then Reset = header %v, %s, no input %t, want nil and the zero Event",
			err, e.header, fields(&e), e.raw == nil)
	}
	if !bytes.Equal(e.owned[:cap(e.owned)], text) || !bytes.Equal(input, pairsLine(300)) {
		t.Errorf("after Reset the %d owned bytes or the input changed, want both as they were", cap(e.owned))
	}
}

// TestEventStringWritesEachLineBreakAsASpace puts one CR or LF at every position of a
// header field, the last header field and a value of 1 to 20 bytes.
func TestEventStringWritesEachLineBreakAsASpace(t *testing.T) {
	for n := 1; n <= 20; n++ {
		for i := range n {
			field := []byte(strings.Repeat("1", n))
			field[i] = "\r\n"[(n+i)%2]
			for _, line := range []string{
				"CEF:0|" + string(field), "CEF:0|" + string(field) + "|P|1|C|N|5|",
				"CEF:0|V|P|1|C|N|" + string(field) + "|", testHeaderOnly + "a=" + string(field) + " b=2",
			} {
				var e Event
				want := refParse([]byte(line), MaxExtensions)
				if diff := eventDiff(&e, e.Parse([]byte(line), MaxExtensions), want); diff != "" {
					t.Fatalf("Parse(%q): %s", line, diff)
				}
				if got, summary := e.String(), refSummary([]byte(line), want); got != summary {
					t.Errorf("String() of %q = %q, want %q", line, got, summary)
				}
			}
		}
	}
}

// TestEventStringAllocsOnceAcrossLengths reads summaries of 64 consecutive lengths, so
// that some of them end just past an allocation size class; every other holds an LF. An
// event that stopped at its version has no span, and those of a clone start at 0.
func TestEventStringAllocsOnceAcrossLengths(t *testing.T) {
	const count = 10000
	key, value := strings.Repeat("k", 60), strings.Repeat("v", 31)
	pairs := " " + key[:30] + "=" + value + strings.Repeat(" "+key+"="+value, 2) + strings.Repeat(" a=1", count-3)
	lines := make([]string, 1, 65)
	lines[0] = "CEF:9999"
	for n := range 64 {
		lines = append(lines, lines[0]+"|V|P|1|C|"+strings.Repeat("x", 128+n-n%2)+"\n"[:n%2]+"|5|"+pairs[1:])
	}
	var e, c Event
	for _, line := range lines {
		want := refParse([]byte(line), count)
		if diff := eventDiff(&e, e.Parse([]byte(line), count), want); diff != "" {
			t.Fatalf("Parse of %d pairs: %s", count, diff)
		}
		summary := refSummary([]byte(line), want)
		for _, event := range []*Event{&e, e.CloneTo(&c)} {
			var got string
			assertAllocs(t, 1, func() { got = event.String() })
			if got != summary {
				t.Fatalf("String() = %q, want %q", got, summary)
			}
		}
	}
}

func TestEventStringCostIgnoresTheValues(t *testing.T) {
	short, long := parsed(t, string(textOf(1<<10))), parsed(t, string(textOf(8<<20)))
	var got, want string
	assertCost(t, func() { want = short.String() }, func() { got = long.String() })
	if got != want {
		t.Errorf("String() of a value of 8 MiB = %q, want %q", got, want)
	}
}

func FuzzEventAppendText(f *testing.F) {
	f.Add([]byte("CEF:   7| \tV\\\\\\||P\r\nQ|1|C|\u00e9|5\t |   a= b=\\=2  b=   \r\n"), 256)
	f.Add([]byte(testHeaderOnly+"\xff"), 256)
	f.Add([]byte("CEF:0|||||||0=  0="), 1)
	f.Add(append(pairsLine(256), " x=\xff"...), 257)
	f.Add([]byte(nil), 256)
	f.Fuzz(func(t *testing.T, input []byte, limit int) {
		limit %= 300
		var e Event
		want := refParse(input, limit)
		if diff := eventDiff(&e, e.Parse(input, limit), want); diff != "" {
			t.Fatalf("Parse(%q, %d): %s", input, limit, diff)
		}
		checkUnmarshalInput(t, input)
		class, wantText := refTextFault(input, want), ""
		if class == nil {
			wantText = refText(input, want)
		}
		text, err := e.AppendText([]byte("> "))
		if !errors.Is(err, class) || string(text) != "> "+wantText {
			t.Fatalf("AppendText of %q = %q, %v, want %q, %v", input, text, err, "> "+wantText, class)
		}
		marshaled, err := e.MarshalText()
		if !errors.Is(err, class) || string(marshaled) != wantText || (marshaled == nil) != (class != nil) {
			t.Fatalf("MarshalText of %q = %q, %v, want %q, %v", input, marshaled, err, wantText, class)
		}
		if class == nil {
			checkReadBack(t, &e, marshaled)
		}
	})
}

// checkUnmarshalInput fails t unless UnmarshalText of input gives the reference parse
// of input under MaxExtensions, over a copy of the text it is given, and leaves the
// input of the Parse before it as it was.
func checkUnmarshalInput(t *testing.T, input []byte) {
	t.Helper()
	before, text := []byte(testEvent), bytes.Clone(input)
	var u Event
	if err := u.Parse(before, MaxExtensions); err != nil {
		t.Fatalf("Parse(%q) = %v, want nil", before, err)
	}
	err := u.UnmarshalText(text)
	clear(text)
	diff := eventDiff(&u, err, refParse(input, MaxExtensions))
	if diff != "" || !bytes.Equal(u.raw, input) || string(before) != testEvent {
		t.Fatalf("UnmarshalText(%q) = %s, bytes %q, want the reference parse of a copy, the input before it %q kept",
			input, diff, u.raw, before)
	}
}

// checkReadBack fails t unless UnmarshalText reads text, the text of e, back to an
// Event equal to e that the reference agrees with.
func checkReadBack(t *testing.T, e *Event, text []byte) {
	t.Helper()
	var back Event
	err := back.UnmarshalText(text)
	if diff := eventDiff(&back, err, refParse(text, 256)); diff != "" || fields(&back) != fields(e) {
		t.Fatalf("UnmarshalText(%q) = %s, %s, want %s", text, diff, fields(&back), fields(e))
	}
	again, err := back.MarshalText()
	clear(back.raw)
	if err != nil || !bytes.Equal(again, text) {
		t.Fatalf("MarshalText = %q, %v once the bytes of the Event changed, want %q", again, err, text)
	}
}

// refText returns the text of the header-complete reference event want of input: the
// version in decimal, the six header fields and the bytes from the first key to the
// last value.
func refText(input []byte, want *refEvent) string {
	text := "CEF:" + strconv.Itoa(want.version) + "|" + string(input[want.header[0].start:want.header[5].end]) + "|"
	if n := len(want.pairs); n > 0 {
		text += string(input[want.pairs[0].key.start:want.pairs[n-1].value.end])
	}
	return text
}

// refTextFault returns what the text methods give for the reference event want of
// input: ErrIncompleteHeader unless headerComplete, then ErrExtOverflow above 256 pairs
// or for a last value ending in a space, CR or LF, then ErrInvalidUTF8; nil otherwise.
func refTextFault(input []byte, want *refEvent) error {
	switch {
	case !want.headerComplete:
		return ErrIncompleteHeader
	case len(want.pairs) > 256 || refTrailing(input, want):
		return ErrExtOverflow
	case !utf8.Valid(input[want.header[0].start:refEnd(want)]):
		return ErrInvalidUTF8
	}
	return nil
}

// refTrailing reports whether the last reference value of input ends in a space, a CR
// or an LF.
func refTrailing(input []byte, want *refEvent) bool {
	if len(want.pairs) == 0 {
		return false
	}
	last := want.pairs[len(want.pairs)-1].value
	return last.end > last.start && strings.IndexByte(" \r\n", input[last.end-1]) >= 0
}

// refEnd returns the end of the bytes a header-complete reference event's spans cover.
func refEnd(want *refEvent) int {
	if n := len(want.pairs); n > 0 {
		return want.pairs[n-1].value.end
	}
	return want.header[5].end
}

func FuzzEventClone(f *testing.F) {
	f.Add(pairsLine(16), []byte("CEF:7|V|P|1|C|N|5|k=v"))
	f.Add([]byte("CEF:3|V\n|P"), []byte(testEvent))
	f.Add([]byte("CEF:7|"), []byte(""))
	f.Fuzz(func(t *testing.T, input, other []byte) {
		input, kept := bytes.Clone(input), bytes.Clone(other)
		var e, dst Event
		if err := e.UnmarshalText([]byte(testEvent)); err != nil {
			t.Fatalf("UnmarshalText = %v, want nil", err)
		}
		if diff := eventDiff(&e, e.Parse(input, MaxExtensions), refParse(input, MaxExtensions)); diff != "" {
			t.Fatalf("Parse(%q): %s", input, diff)
		}
		want := fields(&e)
		c := e.Clone()
		if diff := eventDiff(&dst, dst.Parse(other, MaxExtensions), refParse(other, MaxExtensions)); diff != "" {
			t.Fatalf("Parse(%q): %s", other, diff)
		}
		e.CloneTo(&dst)
		e.CloneTo(e.CloneTo(&e))
		clear(input)
		for name, got := range map[string]*Event{"Clone": c, "CloneTo": &dst, "CloneTo(e)": &e} {
			if fields(got) != want {
				t.Fatalf("%s = %s, want %s", name, fields(got), want)
			}
		}
		e.CloneTo(c)
		again := e.Clone()
		clear(e.raw)
		if got := fields(c); got != want || fields(again) != want || !bytes.Equal(other, kept) {
			t.Fatalf("CloneTo(clone) = %s, Clone = %s, dst's input %q, want %s twice and %q unchanged",
				got, fields(again), other, want, kept)
		}
		e.Reset()
		var zero Event
		if fields(&e) != fields(&zero) {
			t.Fatalf("after Reset = %s, want the zero event", fields(&e))
		}
	})
}

func FuzzEventExt(f *testing.F) {
	f.Add([]byte(testEvent), []byte("src"), -1)
	f.Add([]byte(testHeaderOnly+"abcd=1 abcde=2 abcd=3"), []byte("abcd"), 3)
	f.Add([]byte(testHeaderOnly+"act=deny act= src="), []byte("act"), 1)
	f.Add([]byte(testHeaderOnly+"k=v"), []byte("k"), math.MinInt)
	f.Add([]byte(testHeaderOnly), []byte(""), math.MaxInt)
	f.Fuzz(func(t *testing.T, input, key []byte, at int) {
		var e Event
		want := refParse(input, MaxExtensions)
		if diff := eventDiff(&e, e.Parse(input, MaxExtensions), want); diff != "" {
			t.Fatalf("Parse(%q): %s", input, diff)
		}
		if diff := pairsDiff(&e, want, at); diff != "" {
			t.Fatalf("on %q: %s", input, diff)
		}
		if diff := extDiff(&e, input, want, key); diff != "" {
			t.Fatalf("on %q: %s", input, diff)
		}
	})
}

// pairsDiff compares the pairs All yields, in input order, and the answer of ExtAt(at)
// with the reference pairs of want, and returns the first difference, or "" for none.
func pairsDiff(e *Event, want *refEvent, at int) string {
	if p, ok := e.ExtAt(at); ok != (at >= 0 && at < len(want.pairs)) || (!ok && p != ExtPair{}) {
		return fmt.Sprintf("ExtAt(%d) of %d pairs = %v, %t, want true inside the pairs only",
			at, len(want.pairs), p, ok)
	}
	i := 0
	for k, v := range e.All() {
		if i == len(want.pairs) || !spanIs(k, want.pairs[i].key) || !spanIs(v, want.pairs[i].value) {
			return fmt.Sprintf("All() pair %d = %v=%v, want the reference pair %d of %d", i, k, v, i, len(want.pairs))
		}
		i++
	}
	if i != len(want.pairs) {
		return fmt.Sprintf("All() = %d pairs, want %d", i, len(want.pairs))
	}
	return ""
}

// extDiff compares what Ext and ExtString find for key with the value of the last
// reference pair of input whose key is key, the zero Span and false when there is none,
// and returns the first difference, or "" for none.
func extDiff(e *Event, input []byte, want *refEvent, key []byte) string {
	value, found := refLookup(input, want, key)
	got, ok := e.Ext(key)
	if ok != found || !spanIs(got, value) {
		return fmt.Sprintf("Ext(%q) = %v, %t, want [%d:%d], %t", key, got, ok, value.start, value.end, found)
	}
	if s, sok := e.ExtString(string(key)); s != got || sok != ok {
		return fmt.Sprintf("ExtString(%q) = %v, %t, want Ext's %v, %t", key, s, sok, got, ok)
	}
	return ""
}

// refLookup returns the value of the last reference pair of input whose key is key.
func refLookup(input []byte, want *refEvent, key []byte) (value refSpan, found bool) {
	for _, p := range want.pairs {
		if bytes.Equal(input[p.key.start:p.key.end], key) {
			value, found = p.value, true
		}
	}
	return value, found
}

func FuzzEventBytes(f *testing.F) {
	f.Add([]byte(testEvent), uint32(0), uint32(4))
	f.Add([]byte(testEvent+"\xff"), uint32(0), uint32(len(testEvent)+1))
	f.Add([]byte(testHeaderOnly), uint32(3), uint32(2))
	f.Add([]byte(testHeaderOnly), uint32(1<<31), uint32(1<<31+1))
	f.Fuzz(func(t *testing.T, input []byte, start, end uint32) {
		var e Event
		if diff := eventDiff(&e, e.Parse(input, MaxExtensions), refParse(input, MaxExtensions)); diff != "" {
			t.Fatalf("Parse(%q): %s", input, diff)
		}
		s := Span{Start: start, End: end}
		got, want := e.Bytes(s), refBytes(input, uint64(start), uint64(end))
		if got == nil || !bytes.Equal(got, want) || cap(got) != len(want) {
			t.Fatalf("Bytes(%v) on %d bytes = %q cap %d (nil %t), want %q capped", s, len(input), got, cap(got),
				got == nil, want)
		}
		if text := e.Text(s); text != string(want) {
			t.Fatalf("Text(%v) = %q, want %q", s, text, want)
		}
		if got, wantApp := e.AppendBytes([]byte("x"), s), "x"+string(want); string(got) != wantApp {
			t.Fatalf("AppendBytes(x, %v) = %q, want %q", s, got, wantApp)
		}
	})
}

// refBytes returns input[start:end], computed in uint64, or nil when the range does not
// lie in input.
func refBytes(input []byte, start, end uint64) []byte {
	if start > end || end > uint64(len(input)) {
		return nil
	}
	return input[start:end]
}

func FuzzEventString(f *testing.F) {
	long := strings.Repeat("v", 29)
	f.Add([]byte(testEvent))
	f.Add([]byte("CEF:1|V\rX|P\nY|1\t\x0c|C|N\r\n|5|a=x\r\ny b=\r" + long + " c=\n" + long[1:] + "\u00e9\n\n d"))
	f.Fuzz(func(t *testing.T, input []byte) {
		var e Event
		want := refParse(input, MaxExtensions)
		if diff := eventDiff(&e, e.Parse(input, MaxExtensions), want); diff != "" {
			t.Fatalf("Parse(%q): %s", input, diff)
		}
		if got, summary := e.String(), refSummary(input, want); got != summary {
			t.Fatalf("String() of %q = %q, want %q", input, got, summary)
		}
	})
}

// refSummary returns the summary of the reference event want of input, built with
// strconv: the version, the header fields, the pair count and the first three pairs,
// each value cut at 30 bytes, CR and LF replaced by spaces.
func refSummary(input []byte, want *refEvent) string {
	text := func(s refSpan) string {
		return strings.ReplaceAll(strings.ReplaceAll(string(input[s.start:s.end]), "\r", " "), "\n", " ")
	}
	var b strings.Builder
	b.WriteString("Event{ver=" + strconv.Itoa(want.version))
	for i, label := range []string{"vendor", "product", "devver", "classid", "name", "sev"} {
		b.WriteString(" " + label + "=" + text(want.header[i]))
	}
	b.WriteString(" exts=" + strconv.Itoa(len(want.pairs)))
	if len(want.pairs) == 0 {
		return b.String() + "}"
	}
	shown := make([]string, 0, 3)
	for _, p := range want.pairs[:min(3, len(want.pairs))] {
		v := text(p.value)
		if len(v) > 30 {
			v = v[:30] + "..."
		}
		shown = append(shown, text(p.key)+"="+v)
	}
	if len(want.pairs) > 3 {
		shown = append(shown, "...")
	}
	return b.String() + "[" + strings.Join(shown, " ") + "]}"
}

func FuzzSpan(f *testing.F) {
	for _, s := range []Span{{math.MaxUint32, 7}, {6, 5}, {5, 5}, {4, 5}, {3, 10}} {
		f.Add(s.Start, s.End)
	}
	f.Fuzz(func(t *testing.T, start, end uint32) {
		s := Span{Start: start, End: end}
		wantLen := max(int64(end)-int64(start), 0)
		if int64(s.Len()) != wantLen || s.IsEmpty() != (wantLen == 0) {
			t.Fatalf("%v.Len(), IsEmpty() = %d, %t, want %d, %t", s, s.Len(), s.IsEmpty(), wantLen, wantLen == 0)
		}
		want := "[" + strconv.FormatUint(uint64(start), 10) + ":" + strconv.FormatUint(uint64(end), 10) + "]"
		if got := s.String(); got != want {
			t.Fatalf("String() = %q, want %q", got, want)
		}
		p := ExtPair{Key: s, Value: Span{Start: end, End: start}}
		wantPair := want + "=[" + strconv.FormatUint(uint64(end), 10) + ":" +
			strconv.FormatUint(uint64(start), 10) + "]"
		if got := p.String(); got != wantPair {
			t.Fatalf("ExtPair.String() = %q, want %q", got, wantPair)
		}
	})
}

func FuzzVersionString(f *testing.F) {
	for _, v := range []int{10000, -1} {
		f.Add(v)
	}
	f.Fuzz(func(t *testing.T, v int) {
		if got, want := Version(v).String(), strconv.Itoa(v); got != want {
			t.Fatalf("Version(%d).String() = %q, want %q", v, got, want)
		}
	})
}

func BenchmarkEventAccessors(b *testing.B) {
	e := parsed(b, testEvent)
	header := [...]string{e.Text(e.DeviceVendor()), e.Text(e.DeviceProduct()), e.Text(e.DeviceVersion()),
		e.Text(e.DeviceEventClassID()), e.Text(e.Name()), e.Text(e.Severity())}
	want := [...]string{"Security", "threatmanager", "1.0", "100", "worm successfully stopped", "10"}
	if header != want {
		b.Fatalf("header fields = %q, want %q", header, want)
	}
	if e.Version() != 0 || !e.HeaderComplete() || e.ExtCount() != 4 {
		b.Fatalf("Version(), HeaderComplete(), ExtCount() = %d, %t, %d, want 0, true, 4", e.Version(),
			e.HeaderComplete(), e.ExtCount())
	}
	b.ReportAllocs()
	for b.Loop() {
		_, _, _, _, _ = e.DeviceVendor(), e.DeviceProduct(), e.DeviceVersion(), e.DeviceEventClassID(), e.Name()
		_, _, _, _ = e.Severity(), e.Version(), e.HeaderComplete(), e.ExtCount()
	}
}

func BenchmarkEventExtAt(b *testing.B) {
	line := pairsLine(58)
	e, want := parsed(b, string(line)), refParse(line, MaxExtensions)
	for i, w := range want.pairs {
		if p, ok := e.ExtAt(i); !ok || !spanIs(p.Key, w.key) || !spanIs(p.Value, w.value) {
			b.Fatalf("ExtAt(%d) = %v, %t, want [%d:%d]=[%d:%d]", i, p, ok,
				w.key.start, w.key.end, w.value.start, w.value.end)
		}
	}
	b.ReportAllocs()
	for b.Loop() {
		for i := range e.ExtCount() {
			_, _ = e.ExtAt(i)
		}
	}
}

func BenchmarkEventAll(b *testing.B) {
	line := pairsLine(58)
	e, want := parsed(b, string(line)), refParse(line, MaxExtensions)
	var got []string
	for k, v := range e.All() {
		got = append(got, fmt.Sprint(k, v))
	}
	wantPairs := make([]string, 0, len(want.pairs))
	for _, w := range want.pairs {
		wantPairs = append(wantPairs, fmt.Sprintf("[%d:%d] [%d:%d]", w.key.start, w.key.end,
			w.value.start, w.value.end))
	}
	if strings.Join(got, " ") != strings.Join(wantPairs, " ") {
		b.Fatalf("All() = %q, want %q", got, wantPairs)
	}
	b.ReportAllocs()
	for b.Loop() {
		for k := range e.All() {
			_ = k
		}
	}
}

func BenchmarkEventExtString(b *testing.B) {
	line := pairsLine(17)
	e, ref := parsed(b, string(line)), refParse(line, MaxExtensions)
	for _, key := range []string{"key0", "key8", "key16", "missing"} {
		b.Run(key, func(b *testing.B) {
			value, found := refLookup(line, ref, []byte(key))
			s, ok := e.ExtString(key)
			want := string(line[value.start:value.end])
			if ok != found || found == (key == "missing") || e.Text(s) != want {
				b.Fatalf("ExtString(%q) = %q, %t, want %q, %t", key, e.Bytes(s), ok, want, key != "missing")
			}
			b.ReportAllocs()
			for b.Loop() {
				_, _ = e.ExtString(key)
			}
		})
	}
}

func BenchmarkEventExt(b *testing.B) {
	e := parsed(b, string(pairsLine(17)))
	key := []byte("key8")
	if s, ok := e.Ext(key); !ok || e.Text(s) != "10.1.2.3" {
		b.Fatalf("Ext(key8) = %q, %t, want %q, true", e.Bytes(s), ok, "10.1.2.3")
	}
	b.ReportAllocs()
	for b.Loop() {
		_, _ = e.Ext(key)
	}
}

func BenchmarkEventBytes(b *testing.B) {
	e := parsed(b, testEvent)
	if got := e.Bytes(e.DeviceVendor()); string(got) != "Security" {
		b.Fatalf("Bytes(DeviceVendor()) = %q, want %q", got, "Security")
	}
	b.ReportAllocs()
	for b.Loop() {
		_ = e.Bytes(e.DeviceVendor())
	}
}

func BenchmarkEventText(b *testing.B) {
	e := parsed(b, testEvent)
	if got := e.Text(e.DeviceVendor()); got != "Security" {
		b.Fatalf("Text(DeviceVendor()) = %q, want %q", got, "Security")
	}
	out := heapCell[string](b)
	b.ReportAllocs()
	for b.Loop() {
		*out = e.Text(e.DeviceVendor())
	}
}

func BenchmarkEventAppendBytes(b *testing.B) {
	e := parsed(b, testEvent)
	dst := make([]byte, 0, 64)
	if got := e.AppendBytes(dst, e.DeviceVendor()); string(got) != "Security" {
		b.Fatalf("AppendBytes(dst, DeviceVendor()) = %q, want %q", got, "Security")
	}
	b.ReportAllocs()
	for b.Loop() {
		_ = e.AppendBytes(dst, e.DeviceVendor())
	}
}

func BenchmarkEventClone(b *testing.B) {
	for _, n := range []int{10, 58} {
		e := parsed(b, string(pairsLine(n)))
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			if got, want := fields(e.Clone()), fields(e); got != want {
				b.Fatalf("fields of the Clone = %s, want %s", got, want)
			}
			out := heapCell[*Event](b)
			b.ReportAllocs()
			for b.Loop() {
				*out = e.Clone()
			}
		})
	}
}

func BenchmarkEventCloneTo(b *testing.B) {
	for _, n := range []int{10, 58} {
		e := parsed(b, string(pairsLine(n)))
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			var dst Event
			if got, want := fields(e.CloneTo(&dst)), fields(e); got != want {
				b.Fatalf("fields of the CloneTo copy = %s, want %s", got, want)
			}
			b.ReportAllocs()
			for b.Loop() {
				e.CloneTo(&dst)
			}
		})
	}
}

func BenchmarkEventAppendText(b *testing.B) {
	e := parsed(b, testEvent)
	dst := make([]byte, 0, 256)
	if text, err := e.AppendText(dst); err != nil || string(text) != testEvent {
		b.Fatalf("AppendText = %q, %v, want the input", text, err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := e.AppendText(dst); err != nil {
			b.Fatalf("AppendText = %v, want nil", err)
		}
	}
}

func BenchmarkEventMarshalText(b *testing.B) {
	e := parsed(b, testEvent)
	if text, err := e.MarshalText(); err != nil || string(text) != testEvent {
		b.Fatalf("MarshalText = %q, %v, want the input", text, err)
	}
	out := heapCell[[]byte](b)
	b.ReportAllocs()
	for b.Loop() {
		var err error
		if *out, err = e.MarshalText(); err != nil {
			b.Fatalf("MarshalText = %v, want nil", err)
		}
	}
}

func BenchmarkEventUnmarshalText(b *testing.B) {
	text := []byte(testEvent)
	var e Event
	err := e.UnmarshalText(text)
	if diff := eventDiff(&e, err, refParse(text, MaxExtensions)); diff != "" || !bytes.Equal(e.raw, text) {
		b.Fatalf("UnmarshalText(%q): %s, bytes %q, want a copy", text, diff, e.raw)
	}
	b.ReportAllocs()
	for b.Loop() {
		if err := e.UnmarshalText(text); err != nil {
			b.Fatalf("UnmarshalText = %v, want nil", err)
		}
	}
}

func BenchmarkEventReset(b *testing.B) {
	e := parsed(b, testEvent)
	e.Reset()
	var zero Event
	if got, want := fields(e), fields(&zero); got != want {
		b.Fatalf("fields after Reset = %s, want %s", got, want)
	}
	if got := e.Bytes(Span{Start: 0, End: 1}); got == nil || len(got) != 0 || cap(got) != 0 {
		b.Fatalf("Bytes([0:1]) after Reset = %q cap %d (nil %t), want an empty view", got, cap(got), got == nil)
	}
	b.ReportAllocs()
	for b.Loop() {
		e.Reset()
	}
}

func BenchmarkEventString(b *testing.B) {
	e := parsed(b, testEvent)
	if got, want := e.String(), refSummary([]byte(testEvent), refParse([]byte(testEvent), MaxExtensions)); got != want {
		b.Fatalf("String() = %q, want %q", got, want)
	}
	out := heapCell[string](b)
	b.ReportAllocs()
	for b.Loop() {
		*out = e.String()
	}
}

func BenchmarkExtPairString(b *testing.B) {
	p := ExtPair{Key: Span{Start: 100, End: 103}, Value: Span{Start: 104, End: 112}}
	if got := p.String(); got != "[100:103]=[104:112]" {
		b.Fatalf("String() = %q, want %q", got, "[100:103]=[104:112]")
	}
	out := heapCell[string](b)
	b.ReportAllocs()
	for b.Loop() {
		*out = p.String()
	}
}

func BenchmarkSpanString(b *testing.B) {
	s := Span{Start: 100, End: 4000}
	if got := s.String(); got != "[100:4000]" {
		b.Fatalf("String() = %q, want %q", got, "[100:4000]")
	}
	out := heapCell[string](b)
	b.ReportAllocs()
	for b.Loop() {
		*out = s.String()
	}
}

func BenchmarkSpanLen(b *testing.B) {
	s := Span{Start: 100, End: 4000}
	if s.Len() != 3900 || s.IsEmpty() {
		b.Fatalf("Len(), IsEmpty() = %d, %t, want 3900, false", s.Len(), s.IsEmpty())
	}
	b.ReportAllocs()
	for b.Loop() {
		_, _ = s.Len(), s.IsEmpty()
	}
}

func BenchmarkVersionString(b *testing.B) {
	for _, v := range []Version{1, 9999} {
		b.Run(strconv.Itoa(int(v)), func(b *testing.B) {
			if got, want := v.String(), strconv.Itoa(int(v)); got != want {
				b.Fatalf("Version(%d).String() = %q, want %q", int(v), got, want)
			}
			out := heapCell[string](b)
			b.ReportAllocs()
			for b.Loop() {
				*out = v.String()
			}
		})
	}
}

func ExampleEvent_ExtString() {
	var e Event
	if err := e.Parse([]byte(testHeaderOnly+"dvchost=first src=10.0.0.1 dvchost=last"), MaxExtensions); err != nil {
		fmt.Println(err)
		return
	}
	host, ok := e.ExtString("dvchost")
	fmt.Println(e.Text(host), ok)
	// Output: last true
}

func ExampleEvent_All() {
	var e Event
	if err := e.Parse([]byte(testHeaderOnly+`src=10.0.0.1 msg=a\=b`), MaxExtensions); err != nil {
		fmt.Println(err)
		return
	}
	for key, value := range e.All() {
		fmt.Printf("%s=%s\n", e.Bytes(key), UnescapeExtValue(e.Bytes(value), nil))
	}
	// Output:
	// src=10.0.0.1
	// msg=a=b
}

func ExampleEvent_CloneTo() {
	packet := []byte(testHeaderOnly + "act=allow")
	var e, kept Event
	if err := e.Parse(packet, MaxExtensions); err != nil {
		fmt.Println(err)
		return
	}
	e.CloneTo(&kept)
	copy(packet, "XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX")
	act, _ := kept.ExtString("act")
	fmt.Println(kept.Text(kept.DeviceVendor()), kept.Text(act))
	// Output: Vendor allow
}

func ExampleEvent_AppendText() {
	line := []byte("CEF:  0|Vendor|Product|1.0|100|Name|5|  src=10.0.0.1   \r\n")
	var e Event
	if err := e.Parse(line, MaxExtensions); err != nil {
		fmt.Println(err)
		return
	}
	text, err := e.AppendText(nil)
	fmt.Printf("%s %v\n", text, err)
	// Output: CEF:0|Vendor|Product|1.0|100|Name|5|src=10.0.0.1 <nil>
}
