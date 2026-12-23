package ax10adapter

import (
	"encoding/binary"
	"fmt"
	"net"
	"syscall"
)

// UBNT layer-2 discovery (UDP 10001): a factory UniFi device announces itself
// so a controller on the same L2 lists it as pending without first being told
// the controller's address. Wire format (big-endian):
//
//	0x02 0x06 <bodylen:2>  then TLVs <type:1><len:2><value...>
//
// version 2, command 6. UniFi lists the device for command 0x06; a v2 packet
// also needs a rising sequence (TLV 0x12) and the source MAC (0x13). The
// controller adopts over SSH on the port in TLV 0x1C.
const (
	discoveryPort      = 10001
	discoveryMulticast = "233.89.188.1"
)

// Discovery is what one announcement says about the device.
type Discovery struct {
	MAC       net.HardwareAddr
	IP        net.IP // IPv4
	Hostname  string
	Model     string // UniFi model code
	Version   string // firmware version string
	Uptime    uint32 // seconds
	Seq       uint32 // >=1, rising
	AdoptPort int    // SSH adoption port advertised in TLV 0x1C
}

func (d Discovery) packet() ([]byte, error) {
	ip := d.IP.To4()
	if len(d.MAC) != 6 || ip == nil {
		return nil, fmt.Errorf("discovery: need a 6-byte MAC and an IPv4 address")
	}
	if d.Seq == 0 || d.Model == "" || d.AdoptPort <= 0 || d.AdoptPort > 65535 {
		return nil, fmt.Errorf("discovery: need seq, model and adopt port")
	}
	var body []byte
	add := func(t byte, v []byte) {
		body = append(body, t, byte(len(v)>>8), byte(len(v)))
		body = append(body, v...)
	}
	be32 := func(n uint32) []byte { return binary.BigEndian.AppendUint32(nil, n) }
	add(0x01, d.MAC)
	add(0x02, append(append([]byte{}, d.MAC...), ip...))
	add(0x0A, be32(d.Uptime))
	if d.Hostname != "" {
		add(0x0B, []byte(d.Hostname))
	}
	add(0x0C, []byte(d.Model))
	add(0x12, be32(d.Seq))
	add(0x13, d.MAC)
	add(0x15, []byte(d.Model))
	if d.Version != "" {
		add(0x16, []byte(d.Version))
	}
	add(0x17, be32(1)) // factory: not adopted
	add(0x1C, binary.BigEndian.AppendUint16(nil, uint16(d.AdoptPort)))
	if len(body) > 0xffff {
		return nil, fmt.Errorf("discovery: packet too long")
	}
	return append([]byte{0x02, 0x06, byte(len(body) >> 8), byte(len(body))}, body...), nil
}

// DiscoveryBroadcaster sends announcements out the interface holding srcIP.
type DiscoveryBroadcaster struct{ conn *net.UDPConn }

// NewDiscoveryBroadcaster binds UDP 10001 on srcIP (any free port if taken) and
// enables broadcast + multicast egress on that interface.
func NewDiscoveryBroadcaster(srcIP net.IP) (*DiscoveryBroadcaster, error) {
	ip4 := srcIP.To4()
	if ip4 == nil {
		return nil, fmt.Errorf("discovery: need an IPv4 source address")
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip4, Port: discoveryPort})
	if err != nil {
		if conn, err = net.ListenUDP("udp4", &net.UDPAddr{IP: ip4}); err != nil {
			return nil, err
		}
	}
	if rc, e := conn.SyscallConn(); e == nil {
		var a [4]byte
		copy(a[:], ip4)
		rc.Control(func(fd uintptr) {
			syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1)
			syscall.SetsockoptInet4Addr(int(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, a)
			syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_TTL, 1)
		})
	}
	return &DiscoveryBroadcaster{conn: conn}, nil
}

// Send emits one announcement to the broadcast and multicast addresses; it errs
// only if neither send succeeds.
func (b *DiscoveryBroadcaster) Send(d Discovery) error {
	p, err := d.packet()
	if err != nil {
		return err
	}
	var last error
	ok := false
	for _, dst := range []net.IP{net.IPv4bcast, net.ParseIP(discoveryMulticast)} {
		if _, e := b.conn.WriteToUDP(p, &net.UDPAddr{IP: dst, Port: discoveryPort}); e != nil {
			last = e
		} else {
			ok = true
		}
	}
	if ok {
		return nil
	}
	return last
}

func (b *DiscoveryBroadcaster) Close() error { return b.conn.Close() }

// FirstIPv4 returns the first IPv4 address on the named interface.
func FirstIPv4(iface string) string {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return ""
	}
	addrs, _ := ifi.Addrs()
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok {
			if v4 := ipn.IP.To4(); v4 != nil {
				return v4.String()
			}
		}
	}
	return ""
}
