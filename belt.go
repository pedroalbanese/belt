// ============================================================
// bign/belt/belt.go
// ============================================================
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
	ks [224]byte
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

func (cc *beltCipher) encrypt(out, in []byte) {
	var a, b, c, d, e uint32
	a = getu32(in[0:])
	b = getu32(in[4:])
	c = getu32(in[8:])
	d = getu32(in[12:])

	ks := cc.ks
	var key uint32

	for i := uint32(0); i < 8; i++ {
		key = getu32(ks[4*KIdx[i][0]:])
		b ^= G(a+key, 5)

		key = getu32(ks[4*KIdx[i][1]:])
		c ^= G(d+key, 21)

		key = getu32(ks[4*KIdx[i][2]:])
		a = a - G(b+key, 13)

		key = getu32(ks[4*KIdx[i][3]:])
		e = G(b+c+key, 21) ^ (i + 1)
		b += e
		c -= e

		key = getu32(ks[4*KIdx[i][4]:])
		d += G(c+key, 13)

		key = getu32(ks[4*KIdx[i][5]:])
		b ^= G(a+key, 21)

		key = getu32(ks[4*KIdx[i][6]:])
		c ^= G(d+key, 5)

		a, b = b, a
		c, d = d, c
		b, c = c, b
	}

	putu32(out[0:], b)
	putu32(out[4:], d)
	putu32(out[8:], a)
	putu32(out[12:], c)
}

// decrypt: inverso literal do encrypt.
//
// O encrypt escreve Y = b ‖ d ‖ a ‖ c (estado APÓS os swaps).
// O decrypt lê Y como a,b,c,d = b_enc, d_enc, a_enc, c_enc.
//
// Passo 1: desfazer a permutação da saída para obter o estado
//          PÓS-swaps do encrypt na ordem (a,b,c,d):
//          a_enc = c, b_enc = a, c_enc = d, d_enc = b
//
// Passo 2: desfazer os swaps. O encrypt aplica S1∘S2∘S3 na ordem
//          S1(a↔b), S2(c↔d), S3(b↔c). A permutação total é
//          P = S3∘S2∘S1. O inverso é P⁻¹ = S1∘S2∘S3, que em
//          sequência é: b,c=c,b ; c,d=d,c ; a,b=b,a.
//
// Passo 3: desfazer os passos 9→1 com as operações aritméticas
//          invertidas (⊞↔⊟, XOR permanece) e as chaves na ordem
//          inversa KIdx[j][6..0], com j = 7-i.
func (cc *beltCipher) decrypt(out, in []byte) {
	var a, b, c, d, e uint32
	a = getu32(in[0:])
	b = getu32(in[4:])
	c = getu32(in[8:])
	d = getu32(in[12:])

	// Passo 1: desfaz a permutação da saída Y = b ‖ d ‖ a ‖ c
	a, b, c, d = c, a, d, b

	ks := cc.ks

	for i := uint32(0); i < 8; i++ {
		j := 7 - i
		var key uint32

		// Passo 2: desfaz os swaps (P⁻¹ = S1∘S2∘S3 em ordem S3,S2,S1)
		b, c = c, b
		c, d = d, c
		a, b = b, a

		// inverso do passo 9: c ^= G5(d + k6)
		key = getu32(ks[4*KIdx[j][6]:])
		c ^= G(d+key, 5)

		// inverso do passo 8: b ^= G21(a + k5)
		key = getu32(ks[4*KIdx[j][5]:])
		b ^= G(a+key, 21)

		// inverso do passo 7: d -= G13(c + k4)
		key = getu32(ks[4*KIdx[j][4]:])
		d -= G(c+key, 13)

		// inverso do passo 4: e = G21(b+c+k3)^(j+1); b -= e; c += e
		key = getu32(ks[4*KIdx[j][3]:])
		e = G(b+c+key, 21) ^ (j + 1)
		b -= e
		c += e

		// inverso do passo 3: a += G13(b + k2)
		key = getu32(ks[4*KIdx[j][2]:])
		a = a + G(b+key, 13)

		// inverso do passo 2: c ^= G21(d + k1)
		key = getu32(ks[4*KIdx[j][1]:])
		c ^= G(d+key, 21)

		// inverso do passo 1: b ^= G5(a + k0)
		key = getu32(ks[4*KIdx[j][0]:])
		b ^= G(a+key, 5)
	}

	// Passo 3: saída X = a ‖ b ‖ c ‖ d
	putu32(out[0:], a)
	putu32(out[4:], b)
	putu32(out[8:], c)
	putu32(out[12:], d)
}

func (c *beltCipher) expandKey(k []byte) {
	var base [32]byte
	switch len(k) {
	case 16:
		for i := 0; i < 16; i++ {
			base[i] = k[i]
			base[i+16] = k[i]
		}
	case 24:
		for i := 0; i < 24; i++ {
			base[i] = k[i]
		}
		for i := 24; i < 32; i++ {
			base[i] = k[i-24] ^ k[i-20] ^ k[i-16]
		}
	case 32:
		for i := 0; i < 32; i++ {
			base[i] = k[i]
		}
	}
	for i := 0; i < 224; i++ {
		c.ks[i] = base[i%32]
	}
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
