package toolguard

import (
	"encoding"
	"encoding/json"
	"errors"
	"reflect"
	"strconv"
	"unicode/utf16"
	"unicode/utf8"
)

// errInvalidUTF8: approval hashing is defined over valid UTF-8 only, the same on every Go release.
var errInvalidUTF8 = errors.New("toolguard: approval action, resource and arguments must be valid UTF-8")

type visit struct {
	ptr uintptr
	n   int
	t   reflect.Type
}

// validUTF8Value walks what encoding/json would encode. It runs on the input, the only place the
// original text can still be checked.
func validUTF8Value(v reflect.Value, seen map[visit]bool) bool {
	if !v.IsValid() {
		return true
	}
	if v.Kind() == reflect.Interface {
		return validUTF8Value(v.Elem(), seen)
	}
	if v.Kind() == reflect.Pointer && v.IsNil() {
		return true
	}
	if out, isJSON, ok := marshaled(v); ok {
		return utf8.Valid(out) && (!isJSON || pairedSurrogates(out))
	}
	switch v.Kind() {
	case reflect.String:
		return utf8.ValidString(v.String())
	case reflect.Pointer:
		return enter(seen, v, 0) || validUTF8Value(v.Elem(), seen)
	case reflect.Map:
		if enter(seen, v, 0) {
			return true
		}
		for it := v.MapRange(); it.Next(); {
			if !validUTF8Key(it.Key()) || !validUTF8Value(it.Value(), seen) {
				return false
			}
		}
	case reflect.Slice, reflect.Array:
		if v.Kind() == reflect.Slice && (base64Slice(v.Type()) || enter(seen, v, v.Len())) {
			return true
		}
		for i := range v.Len() {
			if !validUTF8Value(v.Index(i), seen) {
				return false
			}
		}
	case reflect.Struct:
		for i := range v.NumField() {
			if !encodedField(v.Type().Field(i)) {
				continue
			}
			if !validUTF8Value(v.Field(i), seen) {
				return false
			}
		}
	}
	return true
}

// encodedField mirrors encoding/json: of the unexported fields only embedded structs are encoded.
func encodedField(f reflect.StructField) bool {
	if f.Tag.Get("json") == "-" {
		return false
	}
	if f.IsExported() {
		return true
	}
	t := f.Type
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	return f.Anonymous && t.Kind() == reflect.Struct
}

// enter records a reference and reports whether it was already walked.
func enter(seen map[visit]bool, v reflect.Value, n int) bool {
	k := visit{v.Pointer(), n, v.Type()}
	if seen[k] {
		return true
	}
	seen[k] = true
	return false
}

var (
	jsonMarshalerType = reflect.TypeFor[json.Marshaler]()
	textMarshalerType = reflect.TypeFor[encoding.TextMarshaler]()
)

// base64Slice reports a byte slice whose elements have no marshaler of their own.
func base64Slice(t reflect.Type) bool {
	if t.Elem().Kind() != reflect.Uint8 {
		return false
	}
	p := reflect.PointerTo(t.Elem())
	return !p.Implements(jsonMarshalerType) && !p.Implements(textMarshalerType)
}

// marshaled returns the output of a custom marshaler, following encoding/json's method choice.
func marshaled(v reflect.Value) (out []byte, isJSON, ok bool) {
	if v.Kind() != reflect.Pointer && v.CanAddr() {
		if out, isJSON, ok = marshaled(v.Addr()); ok {
			return out, isJSON, true
		}
	}
	if !v.CanInterface() {
		return nil, false, false
	}
	var err error
	switch m := v.Interface().(type) {
	case json.Marshaler:
		out, err = m.MarshalJSON()
		isJSON = true
	case encoding.TextMarshaler:
		out, err = m.MarshalText()
	default:
		return nil, false, false
	}
	if err != nil {
		return []byte{0xff}, false, true
	}
	return out, isJSON, true
}

// pairedSurrogates rejects an unpaired \uD800 to \uDFFF escape in JSON, which has no UTF-8 form.
func pairedSurrogates(raw []byte) bool {
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' {
			continue
		}
		r, ok := escapedRune(raw[i:])
		if !ok {
			i++ // a two byte escape
			continue
		}
		if utf16.IsSurrogate(r) {
			low, ok := escapedRune(raw[i+6:])
			if !ok || utf16.DecodeRune(r, low) == utf8.RuneError {
				return false
			}
			i += 6
		}
		i += 5
	}
	return true
}

// escapedRune reads a leading \uXXXX escape.
func escapedRune(b []byte) (rune, bool) {
	if len(b) < 6 || b[0] != '\\' || b[1] != 'u' {
		return 0, false
	}
	n, err := strconv.ParseUint(string(b[2:6]), 16, 32)
	return rune(n), err == nil
}

// validUTF8Key checks a map key, where a string kind wins over a text marshaler.
func validUTF8Key(k reflect.Value) bool {
	if k.Kind() == reflect.String {
		return utf8.ValidString(k.String())
	}
	if m, ok := k.Interface().(encoding.TextMarshaler); ok {
		if k.Kind() == reflect.Pointer && k.IsNil() {
			return true
		}
		out, err := m.MarshalText()
		return err == nil && utf8.Valid(out)
	}
	return validUTF8Value(k, map[visit]bool{})
}
