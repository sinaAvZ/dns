package dns

import (
	"bytes"
	"net"
	"testing"
)

func TestIsDuplicateEscapedNames(t *testing.T) {
	tests := []struct {
		a, b string
		want bool
	}{
		{`a.example.com.`, `\097.example.com.`, true},
		{`\065.example.com.`, `A.EXAMPLE.COM.`, true},
		{`\a.example.com.`, `a.example.com.`, true},
		{`\097.\098.`, `a.b.`, true},
		{`a\.b.example.com.`, `a\046b.example.com.`, true},
		{`a\.b.example.com.`, `a.b.example.com.`, false},
		{`a\046b.example.com.`, `a.b.example.com.`, false},
		{`a\\.b.example.com.`, `a\092.b.example.com.`, true},
		{`a\\b.example.com.`, `ab.example.com.`, false},
		{`a\255.example.com.`, `a\254.example.com.`, false},
		{`a.example.com.`, `b.example.com.`, false},
		{`\097.example.com.`, `aa.example.com.`, false},
		{`\097aa.example.com.`, `a.example.com.`, false},
		{`.`, `.`, true},
		{``, ``, true},
	}
	for _, tt := range tests {
		for _, pair := range [][2]string{{tt.a, tt.b}, {tt.b, tt.a}} {
			a := &A{
				Hdr: RR_Header{Name: pair[0], Rrtype: TypeA, Class: ClassINET, Ttl: 60},
				A:   net.ParseIP("192.0.2.1"),
			}
			b := &A{
				Hdr: RR_Header{Name: pair[1], Rrtype: TypeA, Class: ClassINET, Ttl: 120},
				A:   net.ParseIP("192.0.2.1"),
			}
			wireA, wireB := make([]byte, 512), make([]byte, 512)
			na, err := PackDomainName(pair[0], wireA, 0, nil, false)
			if err != nil {
				t.Fatalf("packing %q: %v", pair[0], err)
			}
			nb, err := PackDomainName(pair[1], wireB, 0, nil, false)
			if err != nil {
				t.Fatalf("packing %q: %v", pair[1], err)
			}
			for _, wire := range [][]byte{wireA[:na], wireB[:nb]} {
				for i, c := range wire {
					if 'A' <= c && c <= 'Z' {
						wire[i] = c + ('a' - 'A')
					}
				}
			}
			if got := bytes.Equal(wireA[:na], wireB[:nb]); got != tt.want {
				t.Fatalf("wire comparison of %q and %q = %v, want %v", pair[0], pair[1], got, tt.want)
			}
			if got := IsDuplicate(a, b); got != tt.want {
				t.Errorf("IsDuplicate(%q, %q) = %v, want %v", pair[0], pair[1], got, tt.want)
			}
			c := &CNAME{
				Hdr:    RR_Header{Name: "alias.example.com.", Rrtype: TypeCNAME, Class: ClassINET},
				Target: pair[0],
			}
			d := &CNAME{Hdr: c.Hdr, Target: pair[1]}
			if got := IsDuplicate(c, d); got != tt.want {
				t.Errorf("IsDuplicate for CNAME targets %q and %q = %v, want %v", pair[0], pair[1], got, tt.want)
			}
		}
	}
}
