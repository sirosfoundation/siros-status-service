package statuslist

import (
	"bytes"
	"crypto/mldsa"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"github.com/sirosfoundation/siros-status-service/internal/keyalg"
)

// RFC 9964 Appendix A.2: for each ML-DSA COSE_Sign1 example, the
// protected alg is the one this package uses for the key, the
// Sig_structure this package builds equals the RFC's to-be-signed
// bytes, and the RFC's signature verifies through verifyCOSESign1.
func TestCOSESign1_RFC9964AppendixA2(t *testing.T) {
	data, err := os.ReadFile("../keyalg/testdata/rfc9964_appendix_a.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		COSE []struct {
			Alg           string `json:"alg"`
			Priv          string `json:"priv"`
			Sign1         string `json:"sign1"`
			RawToBeSigned string `json:"raw_to_be_signed"`
		} `json:"cose"`
	}
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.COSE) != 3 {
		t.Fatalf("want 3 COSE vectors, got %d", len(v.COSE))
	}
	params := map[string]mldsa.Parameters{
		"ML-DSA-44": mldsa.MLDSA44(), "ML-DSA-65": mldsa.MLDSA65(), "ML-DSA-87": mldsa.MLDSA87(),
	}
	for _, vec := range v.COSE {
		t.Run(vec.Alg, func(t *testing.T) {
			key, err := mldsa.NewPrivateKey(params[vec.Alg], mustHex(t, vec.Priv))
			if err != nil {
				t.Fatal(err)
			}
			alg, err := keyalg.ForSigningKey(key.Public())
			if err != nil {
				t.Fatal(err)
			}

			var tag cbor.RawTag
			if err := cbor.Unmarshal(mustHex(t, vec.Sign1), &tag); err != nil {
				t.Fatal(err)
			}
			if tag.Number != 18 {
				t.Fatalf("tag %d, want 18", tag.Number)
			}
			var parts []cbor.RawMessage
			if err := cbor.Unmarshal(tag.Content, &parts); err != nil || len(parts) != 4 {
				t.Fatalf("COSE_Sign1 array: %v (%d parts)", err, len(parts))
			}
			var protected, payload, sig []byte
			for i, dst := range map[int]*[]byte{0: &protected, 2: &payload, 3: &sig} {
				if err := cbor.Unmarshal(parts[i], dst); err != nil {
					t.Fatalf("part %d: %v", i, err)
				}
			}
			var hdr map[int]any
			if err := cbor.Unmarshal(protected, &hdr); err != nil {
				t.Fatal(err)
			}
			if got, _ := hdr[coseHeaderAlg].(int64); int(got) != alg.COSE {
				t.Fatalf("RFC protected alg = %v, this package uses %d", hdr[coseHeaderAlg], alg.COSE)
			}

			tbs, err := sigStructure1(protected, payload)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(tbs, mustHex(t, vec.RawToBeSigned)) {
				t.Fatalf("Sig_structure = %x, want the RFC's %s", tbs, vec.RawToBeSigned)
			}
			if err := verifyCOSESign1(key.Public(), alg, protected, payload, sig); err != nil {
				t.Fatalf("RFC signature did not verify: %v", err)
			}
			sig[0] ^= 1
			if err := verifyCOSESign1(key.Public(), alg, protected, payload, sig); err == nil {
				t.Fatal("verified a corrupted signature")
			}
		})
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
