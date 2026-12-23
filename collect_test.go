package ax10adapter

import (
	"fmt"
	"strings"
	"testing"
)

// Fixtures are the REAL `iwinfo` format captured from the live AX10 on
// 2026-12-23 (SSID + MACs anonymized): Tx-Power on its own line, channel+freq
// on the Mode line, Type: wl (Broadcom backend), assoclist RX/TX tab-indented
// ending in "Pkts.".
const iwinfoInfoFixture = `wl1.1     ESSID: "user-wifi"
          Access Point: 02:11:22:33:44:01
          Mode: Master  Channel: 8 (2.447 GHz)
          Tx-Power: 32 dBm  Link Quality: unknown/unknown
          Signal: -54 dBm  Noise: -83 dBm
          Bit Rate: 1.0 MBit/s
          Encryption: WPA2 PSK (CCMP)
          Type: wl  HW Mode(s): 802.11bgn
          Hardware: 14E4:43A9 14E4:062B [Broadcom BCM43A9]
          TX power offset: none
          Frequency offset: unknown
          Supports VAPs: yes
          Beacon Interval: 100`

const iwinfoAssocFixture = `02:AA:BB:CC:DD:01  -54 dBm / -83 dBm (SNR 29)  1000 ms ago
	RX: 180.0 MBit/s                                1323 Pkts.
	TX: 1.0 MBit/s                                 15633 Pkts.

02:AA:BB:CC:DD:02  -68 dBm / -85 dBm (SNR 17)  0 ms ago
	RX: 576.4 MBit/s                               81930 Pkts.
	TX: 648.5 MBit/s                              154764 Pkts.`

func TestCollectRadio(t *testing.T) {
	run := func(cmd string) (string, error) {
		switch {
		case strings.Contains(cmd, "assoclist"):
			return iwinfoAssocFixture, nil
		case strings.Contains(cmd, "info"):
			return iwinfoInfoFixture, nil
		}
		return "", fmt.Errorf("unexpected cmd %q", cmd)
	}
	r, err := CollectRadio(run, "wl1.1")
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	if r.SSID != "user-wifi" || r.BSSID != "02:11:22:33:44:01" || r.Mode != "Master" ||
		r.Channel != 8 || r.FreqMHz != 2447 || r.TxPower != 32 ||
		r.Encryption != "WPA2 PSK (CCMP)" || r.Driver != "wl" {
		t.Errorf("radio = %+v", r)
	}
	if len(r.Stations) != 2 {
		t.Fatalf("want 2 stations, got %d: %+v", len(r.Stations), r.Stations)
	}
	s0 := r.Stations[0]
	if s0.MAC != "02:AA:BB:CC:DD:01" || s0.Signal != -54 || s0.Noise != -83 ||
		s0.InactMS != 1000 || s0.RxRate != 180.0 || s0.TxRate != 1.0 {
		t.Errorf("sta0 = %+v", s0)
	}
	s1 := r.Stations[1]
	if s1.MAC != "02:AA:BB:CC:DD:02" || s1.Signal != -68 || s1.RxRate != 576.4 || s1.TxRate != 648.5 {
		t.Errorf("sta1 = %+v", s1)
	}
	t.Logf("collected: ssid=%q ch=%d(%dMHz) txpow=%d enc=%q type=%q stations=%d",
		r.SSID, r.Channel, r.FreqMHz, r.TxPower, r.Encryption, r.Driver, len(r.Stations))
}
