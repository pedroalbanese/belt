package belt

import "math/bits"

func getu32(p []byte) uint32 {
	return uint32(p[0]) | uint32(p[1])<<8 | uint32(p[2])<<16 | uint32(p[3])<<24
}

func putu32(p []byte, v uint32) {
	p[0] = byte(v)
	p[1] = byte(v >> 8)
	p[2] = byte(v >> 16)
	p[3] = byte(v >> 24)
}

func rotl32(x uint32, n int) uint32 {
	return bits.RotateLeft32(x, n)
}

// G_r(x) = RotHi( H(x4) || H(x3) || H(x2) || H(x1), r )
// Conforme @li0ard/belt (TypeScript): H[x & 0xff] no byte BAIXO.
func G(x uint32, r int) uint32 {
	s := uint32(S[byte(x)]) |              // H(x4) no byte BAIXO
		uint32(S[byte(x>>8)])<<8 |         // H(x3)
		uint32(S[byte(x>>16)])<<16 |       // H(x2)
		uint32(S[byte(x>>24)])<<24         // H(x1) no byte ALTO
	return rotl32(s, r)
}
