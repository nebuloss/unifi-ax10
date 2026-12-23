package ax10adapter

import (
	"encoding/hex"
	"testing"
)

func TestInformRoundTripAndVectors(t *testing.T) {
	// Known vector: pre-adoption key = MD5("ubnt").
	if got := hex.EncodeToString(DefaultAuthKey[:]); got != "ba86f2bbe107c7c57eb5f2690775c712" {
		t.Fatalf("default authkey = %s", got)
	}
	key := DefaultAuthKey[:]
	mac := [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}
	payload := []byte(`{"mac":"02:11:22:33:44:55","model":"U7LT","uptime":1234}`)

	for _, gcm := range []bool{false, true} {
		frame, err := EncodeInform(mac, payload, key, gcm)
		if err != nil {
			t.Fatalf("encode gcm=%v: %v", gcm, err)
		}
		if string(frame[0:4]) != "TNBU" {
			t.Errorf("gcm=%v: bad magic", gcm)
		}
		got, err := DecodeInform(frame, key)
		if err != nil {
			t.Fatalf("decode gcm=%v: %v", gcm, err)
		}
		if got.MAC != mac {
			t.Errorf("gcm=%v: mac=%x", gcm, got.MAC)
		}
		if string(got.Payload) != string(payload) {
			t.Errorf("gcm=%v: payload=%q", gcm, got.Payload)
		}
		wantFlags := uint16(0x03) // CBC + zlib
		if gcm {
			wantFlags = 0x0B // GCM + zlib
		}
		if got.Flags != wantFlags {
			t.Errorf("gcm=%v: flags=%#x want %#x", gcm, got.Flags, wantFlags)
		}
	}

	// Wrong key must fail to decrypt (integrity / padding).
	bad := make([]byte, 16)
	frame, _ := EncodeInform(mac, payload, key, true)
	if _, err := DecodeInform(frame, bad); err == nil {
		t.Error("gcm decode with wrong key unexpectedly succeeded")
	}
}
