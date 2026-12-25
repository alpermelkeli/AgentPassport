package kyaverify

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// The part of RFC 8941 structured fields that HTTP signatures need. Anything else is an error.

type token string

type param struct {
	name  string
	value any
}

// item holds a string, int64, bool, token, []byte or, for an inner list, a []item.
type item struct {
	value  any
	params []param
}

func (i item) param(name string) any {
	for _, p := range i.params {
		if p.name == name {
			return p.value
		}
	}
	return nil
}

type member struct {
	key  string
	item item
}

type fieldParser struct {
	in  string
	pos int
}

func parseDictionary(text string) ([]member, error) {
	p := &fieldParser{in: strings.Trim(text, " \t")}
	var result []member
	for p.pos < len(p.in) {
		key, err := p.key()
		if err != nil {
			return nil, err
		}
		var it item
		if p.accept('=') {
			it, err = p.itemOrList()
		} else {
			it.value = true
			it.params, err = p.params()
		}
		if err != nil {
			return nil, err
		}
		for _, m := range result {
			if m.key == key {
				return nil, p.fail("duplicate key")
			}
		}
		result = append(result, member{key, it})
		p.skip(" \t")
		if p.pos == len(p.in) {
			break
		}
		if !p.accept(',') {
			return nil, p.fail("expected ,")
		}
		p.skip(" \t")
		if p.pos == len(p.in) {
			return nil, p.fail("trailing comma")
		}
	}
	return result, nil
}

func lookup(members []member, key string) (item, bool) {
	for _, m := range members {
		if m.key == key {
			return m.item, true
		}
	}
	return item{}, false
}

func parseItem(text string) (item, error) {
	p := &fieldParser{in: strings.Trim(text, " \t")}
	it, err := p.itemOrList()
	if err == nil && p.pos != len(p.in) {
		err = p.fail("unexpected trailing characters")
	}
	return it, err
}

// serialize returns the canonical form required for @signature-params.
func serialize(it item) string {
	var out strings.Builder
	if list, ok := it.value.([]item); ok {
		out.WriteByte('(')
		for i, e := range list {
			if i > 0 {
				out.WriteByte(' ')
			}
			out.WriteString(serialize(e))
		}
		out.WriteByte(')')
	} else {
		out.WriteString(serializeBare(it.value))
	}
	for _, p := range it.params {
		out.WriteString(";" + p.name)
		if p.value != true {
			out.WriteString("=" + serializeBare(p.value))
		}
	}
	return out.String()
}

func serializeBare(value any) string {
	switch v := value.(type) {
	case string:
		return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(v) + `"`
	case bool:
		if v {
			return "?1"
		}
		return "?0"
	case []byte:
		return ":" + base64.StdEncoding.EncodeToString(v) + ":"
	case token:
		return string(v)
	default:
		return fmt.Sprint(v)
	}
}

func (p *fieldParser) itemOrList() (item, error) {
	if !p.accept('(') {
		return p.item()
	}
	list := []item{}
	p.skip(" ")
	for !p.accept(')') {
		e, err := p.item()
		if err != nil {
			return item{}, err
		}
		list = append(list, e)
		if c := p.peek(); c != ')' && c != ' ' {
			return item{}, p.fail("expected space or )")
		}
		p.skip(" ")
	}
	params, err := p.params()
	return item{list, params}, err
}

func (p *fieldParser) item() (item, error) {
	value, err := p.bare()
	if err != nil {
		return item{}, err
	}
	params, err := p.params()
	return item{value, params}, err
}

func (p *fieldParser) params() ([]param, error) {
	var params []param
	for p.accept(';') {
		p.skip(" ")
		name, err := p.key()
		if err != nil {
			return nil, err
		}
		var value any = true
		if p.accept('=') {
			if value, err = p.bare(); err != nil {
				return nil, err
			}
		}
		if (item{params: params}).param(name) != nil {
			return nil, p.fail("duplicate parameter")
		}
		params = append(params, param{name, value})
	}
	return params, nil
}

func (p *fieldParser) bare() (any, error) {
	c := p.peek()
	switch {
	case c == '"':
		return p.str()
	case c == ':':
		end := strings.IndexByte(p.in[p.pos+1:], ':')
		if end < 0 {
			return nil, p.fail("unterminated byte sequence")
		}
		b, err := base64.StdEncoding.DecodeString(p.in[p.pos+1 : p.pos+1+end])
		p.pos += end + 2
		return b, err
	case c == '?':
		p.pos++
		if p.accept('1') {
			return true, nil
		}
		if p.accept('0') {
			return false, nil
		}
		return nil, p.fail("invalid boolean")
	case c == '-' || isDigit(c):
		start := p.pos
		p.pos++
		for isDigit(p.peek()) {
			p.pos++
		}
		if p.pos-start > 15 || p.peek() == '.' {
			return nil, p.fail("unsupported number")
		}
		return strconv.ParseInt(p.in[start:p.pos], 10, 64)
	case isAlpha(c) || c == '*':
		start := p.pos
		for c := p.peek(); isAlpha(c) || isDigit(c) || c != 0 && strings.IndexByte("!#$%&'*+-.^_`|~:/", c) >= 0; c = p.peek() {
			p.pos++
		}
		return token(p.in[start:p.pos]), nil
	}
	return nil, p.fail("unexpected character")
}

func (p *fieldParser) str() (string, error) {
	p.pos++
	var out strings.Builder
	for p.pos < len(p.in) {
		c := p.in[p.pos]
		p.pos++
		switch {
		case c == '"':
			return out.String(), nil
		case c == '\\':
			c = p.peek()
			if c != '"' && c != '\\' {
				return "", p.fail("invalid escape")
			}
			p.pos++
		case c < 0x20 || c > 0x7e:
			return "", p.fail("invalid character in string")
		}
		out.WriteByte(c)
	}
	return "", p.fail("unexpected end")
}

func (p *fieldParser) key() (string, error) {
	start := p.pos
	if c := p.peek(); !(c >= 'a' && c <= 'z') && c != '*' {
		return "", p.fail("invalid key")
	}
	for c := p.peek(); c >= 'a' && c <= 'z' || isDigit(c) || c != 0 && strings.IndexByte("_-.*", c) >= 0; c = p.peek() {
		p.pos++
	}
	return p.in[start:p.pos], nil
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isAlpha(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

func (p *fieldParser) peek() byte {
	if p.pos < len(p.in) {
		return p.in[p.pos]
	}
	return 0
}

func (p *fieldParser) accept(c byte) bool {
	if p.pos < len(p.in) && p.in[p.pos] == c {
		p.pos++
		return true
	}
	return false
}

func (p *fieldParser) skip(chars string) {
	for p.pos < len(p.in) && strings.IndexByte(chars, p.in[p.pos]) >= 0 {
		p.pos++
	}
}

func (p *fieldParser) fail(message string) error {
	return errors.New(message + " at position " + strconv.Itoa(p.pos))
}
