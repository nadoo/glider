package cipher

import (
	"bytes"
	"errors"
	"net"
	"testing"
)

func TestPickCipherAndKDF(t *testing.T) {
	allValid := []string{
		"DUMMY", "none",
		"AEAD_AES_128_GCM", "AEAD_AES_192_GCM", "AEAD_AES_256_GCM",
		"AEAD_CHACHA20_POLY1305", "AEAD_XCHACHA20_POLY1305",
		"chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
		"aes-128-gcm", "aes-192-gcm", "aes-256-gcm",
		"AES-128-CTR", "AES-192-CTR", "AES-256-CTR",
		"AES-128-CFB", "AES-192-CFB", "AES-256-CFB",
		"CHACHA20-IETF", "XCHACHA20", "CHACHA20", "RC4-MD5",
	}

	for _, name := range allValid {
		t.Run(name, func(t *testing.T) {
			c, err := PickCipher(name, nil, "secret-pass")
			if err != nil || c == nil {
				t.Fatalf("PickCipher(%q) = %v, %v", name, c, err)
			}
			c1, c2 := net.Pipe()
			defer c1.Close()
			defer c2.Close()
			if c.StreamConn(c1) == nil {
				t.Fatalf("StreamConn(%q) returned nil", name)
			}
		})
	}

	// Explicit key works and wrong explicit key length fails.
	if _, err := PickCipher("AEAD_AES_256_GCM", make([]byte, 32), ""); err != nil {
		t.Fatalf("PickCipher with explicit 32B key error = %v", err)
	}
	if _, err := PickCipher("AEAD_AES_256_GCM", make([]byte, 16), ""); err == nil {
		t.Fatal("PickCipher accepted 16B key for AES-256-GCM")
	}
	if _, err := PickCipher("AES-256-CTR", make([]byte, 16), ""); err == nil {
		t.Fatal("PickCipher accepted 16B key for AES-256-CTR")
	}

	// Unsupported cipher.
	if _, err := PickCipher("NOT_A_CIPHER", nil, "pass"); !errors.Is(err, ErrCipherNotSupported) {
		t.Fatalf("PickCipher(unknown) = %v, want ErrCipherNotSupported", err)
	}

	// KDF determinism and exact output length.
	k1 := kdf("password123", 32)
	k2 := kdf("password123", 32)
	if len(k1) != 32 || !bytes.Equal(k1, k2) {
		t.Fatalf("kdf inconsistent or wrong len: %d", len(k1))
	}
}
