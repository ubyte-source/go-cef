// Package cef reads and writes Common Event Format events, Version 27 of the ArcSight
// standard: Parse reads one event that starts with "CEF:" where it lies, into an Event
// that holds its version, and its six header fields and extension pairs as Spans of the
// input, with no copy and, once the Event's pair storage holds the event's pairs, no
// allocation but the *ParseError of a fault; the caller declares the most pairs it
// accepts. Fields keep their escape sequences, which UnescapeHeader and
// UnescapeExtValue decode and AppendEscapedHeader and AppendEscapedExtValue write, and
// ValidKey checks a key. The free capacity of a dst must not hold the bytes a function
// reads, except for the raw[:0] the unescapers take, and what these return may be raw
// itself, so it is no dst for a later call. On a fault Parse returns a *ParseError
// wrapping one sentinel and the Event keeps what precedes the fault. Clone and CloneTo
// give an Event that owns its bytes, from its first header field on, so a Span is for
// the Event it was read from only; AppendText writes an Event as text that Parse reads
// back to the same version, fields and pairs. CloneTo and UnmarshalText write only
// bytes the Event owns, which they reuse unless too few, or more than 64 KiB for a copy
// that needs no more. An Event reads the input of its last Parse in place until its
// next Parse, UnmarshalText or Reset, or a CloneTo into it, and a view of its own bytes
// lasts until the next CloneTo into it or UnmarshalText; the zero Event is ready to
// use, its methods take a pointer, so encoding/json and fmt write the text of a *Event
// and not of an Event given by value, and an Event is safe for concurrent readers while
// nobody writes it (Parse, UnmarshalText, Reset, CloneTo into it) or its input. A value
// copy of an Event shares its pairs and owned bytes: after a Parse, CloneTo or
// UnmarshalText into one copy, the other is not to be read, because its pairs then
// index another input, and Clone gives an independent copy.
package cef
