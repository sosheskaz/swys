// Package argv parses configured commands for direct execution without a shell.
package argv

import (
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	errTrailingEscape    = errors.New("trailing escape")
	errUnterminatedQuote = errors.New("unterminated quote")
	errNoExecutable      = errors.New("expected an executable")
)

type quoteMode uint8

const (
	unquoted quoteMode = iota
	singleQuoted
	doubleQuoted
)

type wordParser struct {
	arguments             []string
	current               strings.Builder
	mode                  quoteMode
	escaped               bool
	escapedInDoubleQuotes bool
	started               bool
}

// Parse splits a configured command into an executable and its arguments.
// It handles quotes and backslash escapes without expanding shell expressions.
func Parse(configuration string) ([]string, error) {
	parser := wordParser{}
	for configuration != "" {
		// Keep the source bytes so invalid UTF-8 survives in the argument.
		character, size := utf8.DecodeRuneInString(configuration)
		text := configuration[:size]
		configuration = configuration[size:]
		if parser.escaped {
			parser.consumeEscaped(character, text)
			continue
		}
		switch parser.mode {
		case unquoted:
			parser.consumeUnquoted(character, text)
		case singleQuoted:
			parser.consumeSingleQuoted(character, text)
		case doubleQuoted:
			parser.consumeDoubleQuoted(character, text)
		}
	}
	if parser.escaped {
		return nil, errTrailingEscape
	}
	if parser.mode != unquoted {
		return nil, errUnterminatedQuote
	}
	if parser.started {
		parser.flush()
	}
	if len(parser.arguments) == 0 || parser.arguments[0] == "" {
		return nil, errNoExecutable
	}
	return parser.arguments, nil
}

func (parser *wordParser) consumeEscaped(character rune, text string) {
	if parser.escapedInDoubleQuotes && character != '"' && character != '\\' {
		parser.current.WriteByte('\\')
	}
	parser.current.WriteString(text)
	parser.escaped = false
	parser.escapedInDoubleQuotes = false
	parser.started = true
}

func (parser *wordParser) consumeUnquoted(character rune, text string) {
	switch {
	case character == '\\':
		parser.escaped = true
		parser.started = true
	case character == '\'':
		parser.mode = singleQuoted
		parser.started = true
	case character == '"':
		parser.mode = doubleQuoted
		parser.started = true
	case unicode.IsSpace(character):
		if parser.started {
			parser.flush()
		}
	default:
		parser.current.WriteString(text)
		parser.started = true
	}
}

func (parser *wordParser) consumeSingleQuoted(character rune, text string) {
	if character == '\'' {
		parser.mode = unquoted
		return
	}
	parser.current.WriteString(text)
	parser.started = true
}

func (parser *wordParser) consumeDoubleQuoted(character rune, text string) {
	switch character {
	case '"':
		parser.mode = unquoted
	case '\\':
		parser.escaped = true
		parser.escapedInDoubleQuotes = true
	default:
		parser.current.WriteString(text)
		parser.started = true
	}
}

func (parser *wordParser) flush() {
	parser.arguments = append(parser.arguments, parser.current.String())
	parser.current.Reset()
	parser.started = false
}
