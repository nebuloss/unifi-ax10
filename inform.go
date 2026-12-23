package ax10adapter

import (
	"bytes"
	"compress/zlib"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
)

// UniFi inform wire format (device<->controller). 40-byte big-endian header
// then an (optionally zlib-compressed, AES-encrypted) JSON payload.
const informMagic = 0x544E4255 // "TNBU"

const (
	flagEncrypted = 0x01
	flagZlib      = 0x02
	flagGCM       = 0x08
)

// DefaultAuthKey is the pre-adoption key = MD5("ubnt") (CVE-2020-28936).
var DefaultAuthKey = md5.Sum([]byte("ubnt"))

// AuthKeyFromHex decodes a 32-hex-char authkey into its 16 raw bytes.
func AuthKeyFromHex(s string) ([]byte, error) {
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, err
	}
	if len(b) != 16 {
		return nil, fmt.Errorf("authkey must be 16 bytes, got %d", len(b))
	}
	return b, nil
}

// InformFrame is a decoded inform packet.
type InformFrame struct {
	MAC     [6]byte
	Flags   uint16
	Payload []byte // decompressed plaintext (JSON)
}

func informHeader(mac [6]byte, flags uint16, iv []byte, payloadLen uint32) []byte {
	h := make([]byte, 40)
	binary.BigEndian.PutUint32(h[0:], informMagic)
	binary.BigEndian.PutUint32(h[4:], 0) // version
	copy(h[8:14], mac[:])
	binary.BigEndian.PutUint16(h[14:], flags)
	copy(h[16:32], iv)
	binary.BigEndian.PutUint32(h[32:], 1) // dataversion
	binary.BigEndian.PutUint32(h[36:], payloadLen)
	return h
}

// EncodeInform builds a wire frame: payload is zlib-compressed then encrypted
// with AES-128 (GCM if gcm, else CBC/PKCS7). key is 16 bytes. For GCM the AAD
// is the 40-byte header and the tag is appended.
func EncodeInform(mac [6]byte, payload, key []byte, gcm bool) ([]byte, error) {
	var zb bytes.Buffer
	zw := zlib.NewWriter(&zb)
	if _, err := zw.Write(payload); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	comp := zb.Bytes()

	iv := make([]byte, 16)
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	flags := uint16(flagEncrypted | flagZlib)
	if gcm {
		flags |= flagGCM
		aead, err := cipher.NewGCMWithNonceSize(block, 16)
		if err != nil {
			return nil, err
		}
		hdr := informHeader(mac, flags, iv, uint32(len(comp)+aead.Overhead()))
		return append(hdr, aead.Seal(nil, iv, comp, hdr)...), nil
	}
	comp = pkcs7Pad(comp, aes.BlockSize)
	ct := make([]byte, len(comp))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, comp)
	hdr := informHeader(mac, flags, iv, uint32(len(ct)))
	return append(hdr, ct...), nil
}

// DecodeInform parses and decrypts/decompresses a wire frame.
func DecodeInform(buf, key []byte) (InformFrame, error) {
	var f InformFrame
	if len(buf) < 40 {
		return f, errors.New("short frame")
	}
	if binary.BigEndian.Uint32(buf[0:]) != informMagic {
		return f, errors.New("bad magic")
	}
	copy(f.MAC[:], buf[8:14])
	f.Flags = binary.BigEndian.Uint16(buf[14:])
	iv := buf[16:32]
	plen := binary.BigEndian.Uint32(buf[36:])
	hdr := buf[0:40]
	body := buf[40:]
	if int(plen) > len(body) {
		return f, errors.New("truncated payload")
	}
	body = body[:plen]
	block, err := aes.NewCipher(key)
	if err != nil {
		return f, err
	}
	var comp []byte
	switch {
	case f.Flags&flagGCM != 0:
		aead, err := cipher.NewGCMWithNonceSize(block, 16)
		if err != nil {
			return f, err
		}
		comp, err = aead.Open(nil, iv, body, hdr)
		if err != nil {
			return f, fmt.Errorf("gcm open: %w", err)
		}
	case f.Flags&flagEncrypted != 0:
		if len(body)%aes.BlockSize != 0 {
			return f, errors.New("cbc body not block-aligned")
		}
		comp = make([]byte, len(body))
		cipher.NewCBCDecrypter(block, iv).CryptBlocks(comp, body)
		if comp, err = pkcs7Unpad(comp); err != nil {
			return f, err
		}
	default:
		comp = body
	}
	if f.Flags&flagZlib != 0 {
		zr, err := zlib.NewReader(bytes.NewReader(comp))
		if err != nil {
			return f, err
		}
		if f.Payload, err = io.ReadAll(zr); err != nil {
			return f, err
		}
	} else {
		f.Payload = comp
	}
	return f, nil
}

func pkcs7Pad(b []byte, bs int) []byte {
	n := bs - len(b)%bs
	return append(b, bytes.Repeat([]byte{byte(n)}, n)...)
}
func pkcs7Unpad(b []byte) ([]byte, error) {
	if len(b) == 0 {
		return nil, errors.New("empty plaintext")
	}
	n := int(b[len(b)-1])
	if n == 0 || n > len(b) {
		return nil, errors.New("bad pkcs7 padding")
	}
	return b[:len(b)-n], nil
}
