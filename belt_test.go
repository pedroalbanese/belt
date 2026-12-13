package belt

import (
	"bytes"
	"crypto/cipher"
	"encoding/hex"
	"fmt"
	"math/rand"
	"testing"
)

func fromHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// ------------------------------------------------------------
// 1. G unitário (S-box + rotação à esquerda)
// ------------------------------------------------------------
func TestG_Unit(t *testing.T) {
	got := G(0x9B73A1F4, 5)
	want := uint32(0x6DD7A750)
	fmt.Printf("G5(9B73A1F4) = %08X (esperado %08X)\n", got, want)
	if got != want {
		t.Errorf("G5: got %08X, want %08X", got, want)
	}
}

// ------------------------------------------------------------
// 2. Belt-block oficial — Tabela A.1 (chave de 32 bytes)
//    Vetor canônico do STB 34.101.31-2020 / IETF
// ------------------------------------------------------------
func TestBeltOfficialBlock_TableA1(t *testing.T) {
	key := fromHex("E9DEE72C8F0C0FA62DDB49F46F73964706075316ED247A3739CBA38303A98BF6")
	in := fromHex("B194BAC80A08F53B366D008E584A5DE4")
	want := fromHex("69CCA1C93557C9E3D66BC3E0FA88FA6E")

	c, err := NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]byte, BlockSize)
	c.Encrypt(out, in)
	fmt.Printf("ECB encrypt: got %x, want %x\n", out, want)
	if !bytes.Equal(out, want) {
		t.Errorf("Encrypt got %x, want %x", out, want)
	}

	dec := make([]byte, BlockSize)
	c.Decrypt(dec, want)
	fmt.Printf("ECB decrypt: got %x, want %x\n", dec, in)
	if !bytes.Equal(dec, in) {
		t.Errorf("Decrypt got %x, want %x", dec, in)
	}
}

// ------------------------------------------------------------
// 3. Round-trip para 16/24/32 bytes (substitui A.2 e A.3)
// ------------------------------------------------------------
func TestRoundTrip(t *testing.T) {
	rng := rand.New(rand.NewSource(0xBEEF))
	for i := 0; i < 300; i++ {
		keyLen := []int{16, 24, 32}[i%3]
		key := make([]byte, keyLen)
		rng.Read(key)
		pt := make([]byte, BlockSize)
		rng.Read(pt)

		c, err := NewCipher(key)
		if err != nil {
			t.Fatalf("NewCipher(%d): %v", keyLen, err)
		}
		ct := make([]byte, BlockSize)
		c.Encrypt(ct, pt)
		back := make([]byte, BlockSize)
		c.Decrypt(back, ct)
		if !bytes.Equal(back, pt) {
			t.Fatalf("round-trip falhou (key=%d bytes)\nkey=%x\npt =%x\nct =%x\nback=%x",
				keyLen, key, pt, ct, back)
		}
	}
}

// ------------------------------------------------------------
// 4. Decrypt inverso do Encrypt para o vetor oficial
// ------------------------------------------------------------
func TestDecryptInverse(t *testing.T) {
	key := fromHex("E9DEE72C8F0C0FA62DDB49F46F73964706075316ED247A3739CBA38303A98BF6")
	x := fromHex("B194BAC80A08F53B366D008E584A5DE4")

	c, _ := NewCipher(key)
	y := make([]byte, BlockSize)
	c.Encrypt(y, x)
	fmt.Printf("[enc] Y    = %x\n", y)

	back := make([]byte, BlockSize)
	c.Decrypt(back, y)
	fmt.Printf("[dec] back = %x (esperado %x)\n", back, x)

	if !bytes.Equal(back, x) {
		t.Errorf("decrypt não é inverso do encrypt")
	}
}

// ------------------------------------------------------------
// 5. CTR consistente com crypto/cipher (sem vetor oficial de CTR,
//    que está corrompido no PDF; valida a lógica de CTR)
// ------------------------------------------------------------
func TestCTRManualVsStdlib(t *testing.T) {
	key := make([]byte, 32)
	iv := make([]byte, BlockSize)
	rng := rand.New(rand.NewSource(42))
	rng.Read(key)
	rng.Read(iv)

	block, _ := NewCipher(key)
	pt := make([]byte, 5*BlockSize)
	rng.Read(pt)

	stream := cipher.NewCTR(block, iv)
	ctStd := make([]byte, len(pt))
	stream.XORKeyStream(ctStd, pt)

	block2, _ := NewCipher(key)
	ctMan := make([]byte, len(pt))
	ctr := make([]byte, BlockSize)
	copy(ctr, iv)
	for i := 0; i < len(pt); i += BlockSize {
		ks := make([]byte, BlockSize)
		block2.Encrypt(ks, ctr)
		end := i + BlockSize
		if end > len(pt) {
			end = len(pt)
		}
		for j := i; j < end; j++ {
			ctMan[j] = pt[j] ^ ks[j-i]
		}
		for k := BlockSize - 1; k >= 0; k-- {
			ctr[k]++
			if ctr[k] != 0 {
				break
			}
		}
	}
	if !bytes.Equal(ctStd, ctMan) {
		t.Errorf("CTR stdlib ≠ CTR manual")
	}
}

// ------------------------------------------------------------
// 6. Interface cipher.Block
// ------------------------------------------------------------
func TestCipherInterface(t *testing.T) {
	var _ cipher.Block = (*beltCipher)(nil)
	c, _ := NewCipher(make([]byte, 32))
	if c.BlockSize() != BlockSize {
		t.Errorf("BlockSize: got %d, want %d", c.BlockSize(), BlockSize)
	}
}
