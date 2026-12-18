package rule

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNewConfFromFileNFTSet(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nft.rule")
	if err := os.WriteFile(path, []byte("nftset=inet/custom/proxy\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	config, err := NewConfFromFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if config.NFTSet != "inet/custom/proxy" {
		t.Fatalf("NFTSet = %q", config.NFTSet)
	}
}

func TestNewConfFromFileDefaultMaxFailures(t *testing.T) {
	path := filepath.Join(t.TempDir(), "default.rule")
	if err := os.WriteFile(path, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}

	config, err := NewConfFromFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if config.Strategy.MaxFailures != 10 {
		t.Fatalf("Strategy.MaxFailures = %d, want 10", config.Strategy.MaxFailures)
	}
}
