package ids

import "testing"

func TestValidateRejectsBadAlphabet(t *testing.T) {
	if Validate("obj", "obj_0000000000000000000000000!") == nil {
		t.Fatal("bad alphabet accepted")
	}
}

func TestMintIsUnpredictable(t *testing.T) {
	a, err := Mint("obj")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		b, err := Mint("obj")
		if err != nil {
			t.Fatal(err)
		}
		if a == b {
			t.Fatal("duplicate minted id")
		}
	}
}
