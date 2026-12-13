package belt

import (
	"crypto/cipher"
	"fmt"
	"unsafe"
)

const BlockSize = 16

type KeySizeError int

func (k KeySizeError) Error() string {
	return fmt.Sprintf("belt: invalid key size %d", int(k))
}

type beltCipher struct {
	ks [32]byte
}

func NewCipher(key []byte) (cipher.Block, error) {
	switch len(key) {
	case 16, 24, 32:
	default:
		return nil, KeySizeError(len(key))
	}
	c := new(beltCipher)
	c.expandKey(key)
	return c, nil
}

func (c *beltCipher) BlockSize() int { return BlockSize }

func (c *beltCipher) Encrypt(dst, src []byte) {
	if len(src) < BlockSize || len(dst) < BlockSize {
		panic("belt: input/output not full block")
	}
	if inexactOverlap(dst[:BlockSize], src[:BlockSize]) {
		panic("belt: invalid buffer overlap")
	}
	c.encrypt(dst, src)
}

func (c *beltCipher) Decrypt(dst, src []byte) {
	if len(src) < BlockSize || len(dst) < BlockSize {
		panic("belt: input/output not full block")
	}
	if inexactOverlap(dst[:BlockSize], src[:BlockSize]) {
		panic("belt: invalid buffer overlap")
	}
	c.decrypt(dst, src)
}

func (c *beltCipher) expandKey(k []byte) {
	switch len(k) {
	case 16:
		copy(c.ks[:16], k)
		copy(c.ks[16:], k)
	case 24:
		copy(c.ks[:24], k)
		for i := 0; i < 4; i++ {
			c.ks[24+i] = k[i] ^ k[i+4] ^ k[i+8]
		}
		for i := 0; i < 4; i++ {
			c.ks[28+i] = k[i+12] ^ k[i+16] ^ k[i+20]
		}
	case 32:
		copy(c.ks[:], k)
	}
}

func (c *beltCipher) encrypt(out, in []byte) {
	inBlock := [4]uint32{
		getu32(in[0:]), getu32(in[4:]), getu32(in[8:]), getu32(in[12:]),
	}
	key := [8]uint32{
		getu32(c.ks[0:]), getu32(c.ks[4:]), getu32(c.ks[8:]), getu32(c.ks[12:]),
		getu32(c.ks[16:]), getu32(c.ks[20:]), getu32(c.ks[24:]), getu32(c.ks[28:]),
	}

	a, b, cc, d := inBlock[0], inBlock[1], inBlock[2], inBlock[3]
	var e uint32

	for i := 0; i < 8; i++ {
		b ^= G(a+key[KeyIndex[i][0]], 5)
		cc ^= G(d+key[KeyIndex[i][1]], 21)
		a = a - G(b+key[KeyIndex[i][2]], 13)
		e = G(b+cc+key[KeyIndex[i][3]], 21) ^ uint32(i+1)
		b += e
		cc -= e
		d += G(cc+key[KeyIndex[i][4]], 13)
		b ^= G(a+key[KeyIndex[i][5]], 21)
		cc ^= G(d+key[KeyIndex[i][6]], 5)

		a, b = b, a
		cc, d = d, cc
		b, cc = cc, b
	}

	outBlock := [4]uint32{b, d, a, cc}
	putu32(out[0:], outBlock[0])
	putu32(out[4:], outBlock[1])
	putu32(out[8:], outBlock[2])
	putu32(out[12:], outBlock[3])
}

func (c *beltCipher) decrypt(out, in []byte) {
	inBlock := [4]uint32{
		getu32(in[0:]), getu32(in[4:]), getu32(in[8:]), getu32(in[12:]),
	}
	key := [8]uint32{
		getu32(c.ks[0:]), getu32(c.ks[4:]), getu32(c.ks[8:]), getu32(c.ks[12:]),
		getu32(c.ks[16:]), getu32(c.ks[20:]), getu32(c.ks[24:]), getu32(c.ks[28:]),
	}

	a, b, cc, d := inBlock[0], inBlock[1], inBlock[2], inBlock[3]
	var e uint32

	for i := 7; i >= 0; i-- {
		b ^= G(a+key[KeyIndex[i][6]], 5)
		cc ^= G(d+key[KeyIndex[i][5]], 21)
		a = a - G(b+key[KeyIndex[i][4]], 13)
		e = G(b+cc+key[KeyIndex[i][3]], 21) ^ uint32(i+1)
		b += e
		cc -= e
		d += G(cc+key[KeyIndex[i][2]], 13)
		b ^= G(a+key[KeyIndex[i][1]], 21)
		cc ^= G(d+key[KeyIndex[i][0]], 5)

		a, b = b, a
		cc, d = d, cc
		a, d = d, a
	}

	outBlock := [4]uint32{cc, a, d, b}
	putu32(out[0:], outBlock[0])
	putu32(out[4:], outBlock[1])
	putu32(out[8:], outBlock[2])
	putu32(out[12:], outBlock[3])
}

func inexactOverlap(x, y []byte) bool {
	if len(x) == 0 || len(y) == 0 || &x[0] == &y[0] {
		return false
	}
	x0 := uintptr(unsafe.Pointer(&x[0]))
	x1 := x0 + uintptr(len(x))
	y0 := uintptr(unsafe.Pointer(&y[0]))
	y1 := y0 + uintptr(len(y))
	return x0 < y1 && y0 < x1
}
