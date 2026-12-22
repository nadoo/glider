package dns

import (
	"fmt"
	"net/netip"
	"runtime/debug"
	"testing"
)

func TestUnmarshalAddressRecordLength(t *testing.T) {
	for _, tt := range []struct {
		qtype uint16
		size  int
		valid bool
	}{
		{QTypeA, 0, false},
		{QTypeA, 1, false},
		{QTypeA, 3, false},
		{QTypeA, 4, true},
		{QTypeA, 5, false},
		{QTypeAAAA, 0, false},
		{QTypeAAAA, 1, false},
		{QTypeAAAA, 15, false},
		{QTypeAAAA, 16, true},
		{QTypeAAAA, 17, false},
	} {
		t.Run(fmt.Sprintf("type_%d_length_%d", tt.qtype, tt.size), func(t *testing.T) {
			defer func() {
				if value := recover(); value != nil {
					t.Errorf("UnmarshalMessage panicked: %v", value)
				}
			}()
			data := make([]byte, tt.size)
			for i := range data {
				data[i] = byte(i + 1)
			}
			message := NewMessage(1, ResponseMsg)
			message.SetQuestion(NewQuestion(tt.qtype, "example.com"))
			message.AddAnswer(&RR{NAME: "example.com", TYPE: tt.qtype, CLASS: ClassINET, TTL: 60, RDLENGTH: uint16(len(data)), RDATA: data})
			wire, err := message.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := UnmarshalMessage(wire[:len(wire):len(wire)])
			if !tt.valid {
				if err == nil {
					t.Fatal("accepted an invalid address record length")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			want, _ := netip.AddrFromSlice(data)
			if len(parsed.Answers) != 1 || parsed.Answers[0].IP != want {
				t.Fatalf("decoded address = %v, want %s", parsed.Answers, want)
			}
		})
	}
}

func TestUnmarshalMessageCompressionPointerLoop(t *testing.T) {
	// Keep a runaway recursion cheap: without the fix the process dies with a
	// stack overflow, which cannot be recovered.
	defer debug.SetMaxStack(debug.SetMaxStack(32 << 20))

	header := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	tail := []byte{0x00, 0x01, 0x00, 0x01} // QTYPE A, QCLASS IN

	for _, tt := range []struct {
		name string
		qn   []byte
	}{
		{"pointer to itself", []byte{0xC0, 12}},
		{"label then pointer back to the label", []byte{1, 'a', 0xC0, 12}},
		{"two pointers to each other", []byte{0xC0, 14, 0xC0, 12}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			wire := append(append(append([]byte{}, header...), tt.qn...), tail...)
			if _, err := UnmarshalMessage(wire[:len(wire):len(wire)]); err == nil {
				t.Fatal("accepted a message whose compressed name points back into itself")
			}
		})
	}
}
