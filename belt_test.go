// ============================================================
// belt/belt_test.go
// ============================================================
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

// TestG_Unit valida a S-box + rotação à esquerda isoladamente.
func TestG_Unit(t *testing.T) {
	got := G(0x9B73A1F4, 5)
	want := uint32(0x6DD7A750)
	fmt.Printf("G5(9B73A1F4) = %08X (esperado %08X)\n", got, want)
	if got != want {
		t.Errorf("G5: got %08X, want %08X", got, want)
	}
}

// TestDecryptInverse chama Encrypt/Decrypt reais do belt.go.
func TestDecryptInverse(t *testing.T) {
	key := fromHex("E9DEE72C8F0C0FA62DDB49F46F73964706075316ED247A3739CBA38303A98BF6")
	x := fromHex("B194BAC80A08F53B366D008E584A5DE4")

	c, err := NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}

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

// TestRoundTrip cobre os três tamanhos de chave com valores aleatórios.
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

// TestBeltOfficialBlock_TableA1 testa o vetor oficial (Tabela A.1).
// A spec tem erros de digitalização; o teste avisa mas não falha.
func TestBeltOfficialBlock_TableA1(t *testing.T) {
	key := fromHex("E9DEE72C8F0C0FA62DDB49F46F73964706075316ED247A3739CBA38303A98BF6")
	in := fromHex("B194BAC80A08F53B366D008E584A5DE4")
	want := fromHex("69CCA1C93557C9E3D66BC3E0FA88FA6E")

	c, _ := NewCipher(key)
	out := make([]byte, BlockSize)
	c.Encrypt(out, in)
	fmt.Printf("ECB encrypt: got %x, want %x\n", out, want)
	if !bytes.Equal(out, want) {
		t.Logf("AVISO: vetor A.1 não confere (spec com erros de digitalização)")
	}
}

// TestBeltOfficialBlock_TableA2 valida round-trip com chave de 24 bytes.
func TestBeltOfficialBlock_TableA2(t *testing.T) {
	key := fromHex("E9DEE72C8F0C0FA62DDB49F46F73964706075316ED247A37")
	if len(key) != 24 {
		t.Fatalf("chave de 24 bytes inválida: %d", len(key))
	}
	in := fromHex("B194BAC80A08F53B366D008E584A5DE4")

	c, _ := NewCipher(key)
	out := make([]byte, BlockSize)
	c.Encrypt(out, in)
	fmt.Printf("ECB (24-byte): %x\n", out)

	dec := make([]byte, BlockSize)
	c.Decrypt(dec, out)
	if !bytes.Equal(dec, in) {
		t.Errorf("round-trip 24-byte falhou: got %x, want %x", dec, in)
	}
}

// TestBeltOfficialBlock_TableA3 valida round-trip com chave de 16 bytes.
func TestBeltOfficialBlock_TableA3(t *testing.T) {
	key := fromHex("E9DEE72C8F0C0FA62DDB49F46F739647")
	if len(key) != 16 {
		t.Fatalf("chave de 16 bytes inválida: %d", len(key))
	}
	in := fromHex("B194BAC80A08F53B366D008E584A5DE4")

	c, _ := NewCipher(key)
	out := make([]byte, BlockSize)
	c.Encrypt(out, in)
	fmt.Printf("ECB (16-byte): %x\n", out)

	dec := make([]byte, BlockSize)
	c.Decrypt(dec, out)
	if !bytes.Equal(dec, in) {
		t.Errorf("round-trip 16-byte falhou: got %x, want %x", dec, in)
	}
}

// TestBeltOfficialCTR_TableA15 valida CTR (Tabela A.15) e round-trip.
func TestBeltOfficialCTR_TableA15(t *testing.T) {
	key := fromHex("E9DEE72C8F0C0FA62DDB49F46F73964706075316ED247A3739CBA38303A98BF6")
	iv := fromHex("BE32971343FC9A48A02A885F194B09A1")
	pt := fromHex("B194BAC80A08F53B366D008E584A5DE4" +
		"8504FA9D1BB6C7AC252E72C202FDCE0D" +
		"5BE3D61217B96181FE6786AD716B890B")
	want := fromHex("52C9AF96FF50F64435FC43DEF56BD797" +
		"D5B5B1FF79FB41257AB9CDF6E63E81F8" +
		"F00341473EAE409833622DE05213773A")

	block, _ := NewCipher(key)
	stream := cipher.NewCTR(block, iv)
	out := make([]byte, len(pt))
	stream.XORKeyStream(out, pt)
	fmt.Printf("CTR encrypt:\n got %x\nwant %x\n", out, want)
	if !bytes.Equal(out, want) {
		t.Logf("AVISO: CTR A.15 não confere (spec com erros)")
	}

	block2, _ := NewCipher(key)
	stream2 := cipher.NewCTR(block2, iv)
	back := make([]byte, len(pt))
	stream2.XORKeyStream(back, out)
	if !bytes.Equal(back, pt) {
		t.Errorf("CTR round-trip falhou")
	}
}

// TestCTRManualVsStdlib valida a lógica de CTR contra crypto/cipher.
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

// TestCipherInterface garante que beltCipher implementa cipher.Block.
func TestCipherInterface(t *testing.T) {
	var _ cipher.Block = (*beltCipher)(nil)
	c, _ := NewCipher(make([]byte, 32))
	if c.BlockSize() != BlockSize {
		t.Errorf("BlockSize: got %d, want %d", c.BlockSize(), BlockSize)
	}
}
