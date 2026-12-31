package cef

import (
	"encoding/binary"
	"strconv"
)

// Level is a severity level of the Severity field, which SeverityLevel classifies.
type Level uint8

// The levels of the Severity field.
const (
	// LevelUnknown is the level of 0 and Unknown, and of a field that is no severity.
	LevelUnknown Level = iota
	// LevelLow is the level of 1 to 3 and Low.
	LevelLow
	// LevelMedium is the level of 4 to 6 and Medium.
	LevelMedium
	// LevelHigh is the level of 7, 8 and High.
	LevelHigh
	// LevelVeryHigh is the level of 9, 10 and Very-High.
	LevelVeryHigh
)

// String returns the name of l as the Severity field writes it, "Unknown", "Low",
// "Medium", "High" or "Very-High", with no allocation, and "Level(N)" for another l.
func (l Level) String() string {
	if l > LevelVeryHigh {
		return l.number()
	}
	return levelNames[levelStarts[l]:levelStarts[l+1]]
}

// The names of the levels, the name of l starting at levelStarts[l] and ending where
// the next one starts.
const (
	levelNames  = "UnknownLowMediumHighVery-High"
	levelStarts = "\x00\x07\x0a\x10\x14\x1d"
)

// number returns l as "Level(N)", N in decimal.
func (l Level) number() string {
	var buf [len("Level(255)")]byte
	b := strconv.AppendUint(append(buf[:0], "Level("...), uint64(l), decimal)
	return string(append(b, ')'))
}

// SeverityLevel classifies the Severity field once: an integer 0 to 10 gives its level
// and itself, a name in any letter case Unknown 0, Low 3, Medium 6, High 8 or Very-High
// 10, and anything else LevelUnknown, 0 and false. No allocation.
func (e *Event) SeverityLevel() (level Level, num int, ok bool) {
	b := e.Bytes(e.header[fieldSeverity])
	switch len(b) {
	case len("7"):
		return digitLevel(b[0])
	case len("10"):
		level, ok = LevelVeryHigh, string(b) == "10"
	case len("Low"):
		level, ok = LevelLow, isLow(b)
	case len("High"):
		level, ok = LevelHigh, foldMatch(b, "high")
	case len("Medium"):
		level, ok = LevelMedium, foldMatch(b, "medium")
	case len("Unknown"):
		level, ok = LevelUnknown, foldMatch(b, "unknown")
	case len("Very-High"):
		level, ok = LevelVeryHigh, foldMatch(b, "very-high") && b[len("Very")] == '-'
	}
	if !ok {
		return LevelUnknown, 0, false
	}
	return level, int(levelNumbers[level]), true
}

// numberLevels holds at index n the Level of the integer severity n, 0 to 9.
const numberLevels = "\x00\x01\x01\x01\x02\x02\x02\x03\x03\x04"

// levelNumbers holds at index l the number that the name of the Level l stands for.
const levelNumbers = "\x00\x03\x06\x08\x0a"

// digitLevel returns the level and the number of the one-byte severity field c.
func digitLevel(c byte) (Level, int, bool) {
	if !isDigit(c) {
		return LevelUnknown, 0, false
	}
	return Level(numberLevels[c-'0']), int(c - '0'), true
}

// isLow reports whether b, of three bytes, is "low" in any letter case.
func isLow(b []byte) bool {
	return b[0]|letterFold == 'l' && b[1]|letterFold == 'o' && b[2]|letterFold == 'w'
}

// Letter folds: setting the 0x20 bit of an ASCII letter gives its lower case, in one
// byte or in each byte of a word.
const (
	letterFold  = 0x20
	letterFolds = 0x20202020
)

// foldMatch reports whether the first and the last word of b, its letters folded to
// lower case, are those of name, as long as b and of wordLen bytes or more.
func foldMatch(b []byte, name string) bool {
	want, tail := []byte(name), len(name)-wordLen
	return binary.LittleEndian.Uint32(b)|letterFolds == binary.LittleEndian.Uint32(want) &&
		binary.LittleEndian.Uint32(b[tail:])|letterFolds == binary.LittleEndian.Uint32(want[tail:])
}
