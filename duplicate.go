package dns

import "strings"

//go:generate go run duplicate_generate.go

// IsDuplicate checks of r1 and r2 are duplicates of each other, excluding the TTL.
// So this means the header data is equal *and* the RDATA is the same. Returns true
// if so, otherwise false. It's a protocol violation to have identical RRs in a message.
func IsDuplicate(r1, r2 RR) bool {
	// Check whether the record header is identical.
	if !r1.Header().isDuplicate(r2.Header()) {
		return false
	}

	// Check whether the RDATA is identical.
	return r1.isDuplicate(r2)
}

func (r1 *RR_Header) isDuplicate(_r2 RR) bool {
	r2, ok := _r2.(*RR_Header)
	if !ok {
		return false
	}
	if r1.Class != r2.Class {
		return false
	}
	if r1.Rrtype != r2.Rrtype {
		return false
	}
	if !isDuplicateName(r1.Name, r2.Name) {
		return false
	}
	// ignore TTL
	return true
}

// isDuplicateName checks if the domain names s1 and s2 are equal.
// Equivalent presentations with escaped characters compare as equal.
func isDuplicateName(s1, s2 string) bool {
	if equal(s1, s2) {
		return true
	}
	if strings.IndexByte(s1, '\\') < 0 && strings.IndexByte(s2, '\\') < 0 {
		return false
	}
	i, j := 0, 0
	for i < len(s1) && j < len(s2) {
		a, aSep := nextDuplicateNameByte(s1, &i)
		b, bSep := nextDuplicateNameByte(s2, &j)
		if aSep != bSep {
			return false
		}
		if 'A' <= a && a <= 'Z' {
			a += 'a' - 'A'
		}
		if 'A' <= b && b <= 'Z' {
			b += 'a' - 'A'
		}
		if a != b {
			return false
		}
	}
	return i == len(s1) && j == len(s2)
}

// nextDuplicateNameByte returns the next decoded byte of a domain name and
// whether it is an unescaped label separator.
func nextDuplicateNameByte(s string, pos *int) (byte, bool) {
	b := s[*pos]
	*pos++
	if b == '.' {
		return b, true
	}
	if b != '\\' || *pos == len(s) {
		return b, false
	}
	if isDDD(s[*pos:]) {
		b = dddToByte(s[*pos:])
		*pos += 3
	} else {
		b = s[*pos]
		*pos++
	}
	return b, false
}
