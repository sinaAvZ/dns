package dns

import (
	"fmt"
	"net"
	"testing"
)

func TestInAXFRChecksEveryResponseCode(t *testing.T) {
	tests := []struct {
		name    string
		codes   []int
		answers [][]RR
		failed  int // index of the message expected to fail, or -1
	}{
		{
			name:  "successful multiple messages",
			codes: []int{RcodeSuccess, RcodeSuccess, RcodeSuccess},
			answers: [][]RR{
				{xfrSoa}, {xfrA}, {xfrSoa},
			},
			failed: -1,
		},
		{
			name:    "error in first message",
			codes:   []int{RcodeRefused},
			answers: [][]RR{{}},
			failed:  0,
		},
		{
			name:    "error after initial SOA",
			codes:   []int{RcodeSuccess, RcodeServerFailure, RcodeSuccess},
			answers: [][]RR{{xfrSoa}, {}, {xfrSoa}},
			failed:  1,
		},
		{
			name:    "error message containing records",
			codes:   []int{RcodeSuccess, RcodeNotAuth, RcodeSuccess},
			answers: [][]RR{{xfrSoa, xfrMX}, {xfrA}, {xfrSoa}},
			failed:  1,
		},
		{
			name:    "error message containing closing SOA",
			codes:   []int{RcodeSuccess, RcodeServerFailure},
			answers: [][]RR{{xfrSoa}, {xfrA, xfrSoa}},
			failed:  1,
		},
		{
			name:    "error in third message",
			codes:   []int{RcodeSuccess, RcodeSuccess, RcodeRefused},
			answers: [][]RR{{xfrSoa}, {xfrA}, {xfrSoa}},
			failed:  2,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, server := net.Pipe()
			defer server.Close()
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer server.Close()
				conn := &Conn{Conn: server}
				q, err := conn.ReadMsg()
				if err != nil {
					return
				}
				for i, code := range tt.codes {
					m := new(Msg)
					m.SetReply(q)
					m.Rcode = code
					m.Answer = tt.answers[i]
					if err := conn.WriteMsg(m); err != nil {
						return
					}
				}
			}()

			q := new(Msg)
			q.SetAxfr("miek.nl.")
			tr := &Transfer{Conn: &Conn{Conn: client}}
			c, err := tr.In(q, "")
			if err != nil {
				t.Fatal(err)
			}
			var envelopes []*Envelope
			for e := range c {
				envelopes = append(envelopes, e)
			}
			<-done

			want := len(tt.codes)
			if tt.failed >= 0 {
				want = tt.failed + 1
			}
			if len(envelopes) != want {
				t.Fatalf("got %d envelopes, want %d", len(envelopes), want)
			}
			for i, e := range envelopes {
				if i == tt.failed {
					wantErr := (&Error{err: fmt.Sprintf(errXFR, tt.codes[i])}).Error()
					if e.Error == nil || e.Error.Error() != wantErr {
						t.Errorf("message %d: got error %v, want %q", i, e.Error, wantErr)
					}
				} else if e.Error != nil {
					t.Errorf("message %d: unexpected error: %v", i, e.Error)
				}
				if len(e.RR) != len(tt.answers[i]) {
					t.Errorf("message %d: got %d records, want %d", i, len(e.RR), len(tt.answers[i]))
				}
			}
		})
	}
}
