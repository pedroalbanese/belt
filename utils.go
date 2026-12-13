package belt

import "encoding/binary"

func getu32(p []byte) uint32    { return binary.BigEndian.Uint32(p) }
func putu32(p []byte, v uint32) { binary.BigEndian.PutUint32(p, v) }

func rotl32(x uint32, n int) uint32 {
	n &= 31
	if n == 0 {
		return x
	}
	return x<<uint(n) | x>>uint(32-n)
}

func G(x uint32, r int) uint32 {
	s := uint32(S[byte(x>>24)])<<24 |
		uint32(S[byte(x>>16)])<<16 |
		uint32(S[byte(x>>8)])<<8 |
		uint32(S[byte(x)])
	return rotl32(s, r)
}
