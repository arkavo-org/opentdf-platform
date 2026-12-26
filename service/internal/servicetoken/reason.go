package servicetoken

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// maxErrorBytes bounds a logged text whatever it holds: a failed
	// connection's names the configured host.
	maxErrorBytes = 200
	// keptTail is how much of a longer text's end is kept: the reason a
	// connection failed comes last.
	keptTail = 80
	cutMark  = "..."
)

// Reason says why a request got no usable answer, for a log. Go's own error
// can hold the URL, and quotes a malformed answer at any length, so only the
// text of a failed connection is kept; anything else is a fixed reason.
func Reason(err error) error {
	var ne net.Error
	var op *net.OpError
	var ce *tls.CertificateVerificationError
	var syntax *json.SyntaxError
	var mismatch *json.UnmarshalTypeError
	switch {
	case errors.Is(err, context.Canceled):
		return context.Canceled
	case errors.As(err, &ne) && ne.Timeout():
		return errors.New("no answer in time")
	case errors.As(err, &ce):
		return errors.New("certificate does not verify")
	case errors.As(err, &op):
		return op
	case errors.As(err, &syntax), errors.As(err, &mismatch):
		return errors.New("body does not decode")
	case errors.Is(err, io.ErrUnexpectedEOF):
		return errors.New("answer cut short")
	}
	return errors.New("no usable HTTP answer")
}

// Bounded is err with its text cut to maxErrorBytes, start and end kept.
func Bounded(err error) error {
	if err == nil || len(err.Error()) <= maxErrorBytes {
		return err
	}
	return &boundedError{err}
}

type boundedError struct{ err error }

func (e *boundedError) Unwrap() error { return e.err }

func (e *boundedError) Error() string { return cut(e.err.Error()) }

// Text is what a peer sent, fit for a log line: anything unprintable, a line
// break included, becomes "?", and it is cut as Bounded cuts.
func Text(s string) string {
	return cut(strings.Map(func(r rune) rune {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			return '?'
		}
		return r
	}, s))
}

// cut returns text, or its start and end when it is longer than maxErrorBytes.
func cut(text string) string {
	if len(text) <= maxErrorBytes {
		return text
	}
	head, tail := text[:maxErrorBytes-keptTail-len(cutMark)], text[len(text)-keptTail:]
	return strings.ToValidUTF8(head, "") + cutMark + strings.ToValidUTF8(tail, "")
}
