package disclosure

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
)

// resigned gives the envelope with its signature replaced by edit(the good signature).
func resigned(t *testing.T, raw []byte, edit func(sig []byte) []byte) []byte {
	t.Helper()
	var w wire
	if err := json.Unmarshal(raw, &w); err != nil {
		t.Fatal(err)
	}
	sig, err := base64.RawURLEncoding.DecodeString(w.Sig)
	if err != nil {
		t.Fatal(err)
	}
	w.Sig = base64.RawURLEncoding.EncodeToString(edit(sig))
	out, err := json.Marshal(w)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestOnlyAHybridSignatureWithBothHalvesOpensAnEnvelope(t *testing.T) {
	raw, want := sealed(t, nil)
	if len(want.SignKey) != SignKeySize {
		t.Fatalf("key is %d bytes", len(want.SignKey))
	}
	edEnd := 1 + 64
	flip := func(i int) func([]byte) []byte {
		return func(s []byte) []byte { s = bytes.Clone(s); s[i] ^= 1; return s }
	}
	for name, c := range map[string]struct {
		edit func([]byte) []byte
		want error
	}{
		"the ML-DSA half changed":     {flip(edEnd + 5), ErrSignature},
		"the ML-DSA half last byte":   {flip(SignatureSize - 1), ErrSignature},
		"the Ed25519 half changed":    {flip(3), ErrSignature},
		"no ML-DSA half":              {func(s []byte) []byte { return s[:edEnd] }, ErrSignature},
		"an Ed25519-only signature":   {func(s []byte) []byte { return s[1:edEnd] }, ErrSignature},
		"an ML-DSA half of zeros":     {func(s []byte) []byte { return append(bytes.Clone(s[:edEnd]), make([]byte, mldsaSigSize)...) }, ErrSignature},
		"an Ed25519 half of zeros":    {func(s []byte) []byte { return append(append([]byte{1}, make([]byte, 64)...), s[edEnd:]...) }, ErrSignature},
		"another algorithm id":        {func(s []byte) []byte { s = bytes.Clone(s); s[0] = 2; return s }, ErrSignature},
		"algorithm id zero":           {func(s []byte) []byte { s = bytes.Clone(s); s[0] = 0; return s }, ErrSignature},
		"an extra byte":               {func(s []byte) []byte { return append(bytes.Clone(s), 0) }, ErrSignature},
		"an empty signature":          {func([]byte) []byte { return nil }, ErrSignature},
		"a signature of another sign": {func([]byte) []byte { return newSigner(4).sign(signatureLabel, []byte("x")) }, ErrSignature},
	} {
		got, err := OpenEnvelope(resigned(t, raw, c.edit), want)
		if got != nil || !errors.Is(err, c.want) {
			t.Errorf("%s: want %v, got %v", name, c.want, err)
		}
	}
	if _, err := OpenEnvelope(raw, want); err != nil {
		t.Fatalf("the control envelope: %v", err)
	}
}

func TestAKeyThatIsNotHybridNeverVerifies(t *testing.T) {
	raw, want := sealed(t, nil)
	good := want.SignKey
	for name, c := range map[string]struct {
		key  SignKey
		want error
	}{
		"no key":                          {nil, ErrSignKey},
		"another algorithm id":            {append([]byte{2}, good[1:]...), ErrAlgorithm},
		"an Ed25519-only key":             {good[1:33], ErrAlgorithm},
		"an Ed25519-only with id":         {good[:33], ErrSignKey},
		"a key one byte short":            {good[:len(good)-1], ErrSignKey},
		"a key one byte long":             {append(bytes.Clone(good), 0), ErrSignKey},
		"another customer's key":          {newSigner(5).key(), ErrSignature},
		"the Ed25519 half of another key": {append(append([]byte{1}, newSigner(5).key()[1:33]...), good[33:]...), ErrSignature},
		"the ML-DSA half of another key":  {append(bytes.Clone(good[:33]), newSigner(5).key()[33:]...), ErrSignature},
	} {
		want.SignKey = c.key
		if _, err := OpenEnvelope(raw, want); !errors.Is(err, c.want) {
			t.Errorf("%s: want %v, got %v", name, c.want, err)
		}
	}
}

func TestTheClassicSuiteIsRefused(t *testing.T) {
	raw, want := sealed(t, nil)
	want.Suite = "cdv1-x25519-hkdf256-aes256gcm"
	if _, err := OpenEnvelope(raw, want); !errors.Is(err, ErrKey) {
		t.Errorf("an expected classic suite: %v", err)
	}
	var w wire
	_ = json.Unmarshal(raw, &w)
	w.Suite = want.Suite
	other, _ := json.Marshal(w)
	want.Suite = SuiteHybrid
	if _, err := OpenEnvelope(other, want); !errors.Is(err, ErrKey) {
		t.Errorf("an envelope that names the classic suite: %v", err)
	}
}

func TestTheKeyStorePinsTheWholeKey(t *testing.T) {
	a := newSigner(1).key()
	edOnly := append(bytes.Clone(a[:33]), newSigner(2).key()[33:]...) // a's Ed25519 half, another ML-DSA half
	pqOnly := append(append([]byte{1}, newSigner(2).key()[1:33]...), a[33:]...)
	for name, other := range map[string][]byte{"a different ML-DSA half": edOnly, "a different Ed25519 half": pqOnly} {
		store := &MemoryKeyStore{}
		if err := Observe(store, "customer.enrolled", enrolled("cus_1", a)); err != nil {
			t.Fatal(err)
		}
		if err := Observe(store, "customer.enrolled", enrolled("cus_1", other)); !errors.Is(err, ErrKeyChanged) {
			t.Errorf("%s: %v", name, err)
		}
		if held, _ := store.Get("cus_1"); !held.Equal(a) {
			t.Errorf("%s: the first key must stay", name)
		}
	}
}

func TestObserveRefusesAKeyThatIsNotHybrid(t *testing.T) {
	good := newSigner(1).key()
	for name, c := range map[string]struct {
		key  []byte
		want error
	}{
		"an Ed25519 key of 32 bytes": {good[1:33], ErrAlgorithm},
		"another algorithm id":       {append([]byte{2}, good[1:]...), ErrAlgorithm},
		"a short key":                {good[:len(good)-1], ErrSignKey},
		"a key with junk after it":   {append(bytes.Clone(good), 0), ErrSignKey},
	} {
		store := &MemoryKeyStore{}
		if err := Observe(store, "customer.enrolled", enrolled("cus_1", c.key)); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := store.Get("cus_1"); !errors.Is(err, ErrNoKey) {
			t.Errorf("%s: nothing must be kept", name)
		}
	}
}

func TestTheSignFixtureIsAcceptedAndItsRefusalsAreRefused(t *testing.T) {
	type item struct {
		Name      string `json:"name"`
		Label     string `json:"label"`
		Statement string `json:"statement_hex"`
		Signature string `json:"signature_hex"`
	}
	var f struct {
		PublicKey string `json:"public_key"`
		Signed    []item `json:"signed"`
		Refused   []item `json:"refused"`
	}
	readJSON(t, "sign.json", &f)
	key := SignKey(mustHex(t, f.PublicKey))
	if err := key.Validate(); err != nil || len(f.Signed) == 0 || len(f.Refused) < 12 {
		t.Fatalf("fixture key or lists: %v, %d signed, %d refused", err, len(f.Signed), len(f.Refused))
	}
	for _, s := range f.Signed {
		if err := key.verify(s.Label, mustHex(t, s.Statement), mustHex(t, s.Signature)); err != nil {
			t.Errorf("%s: %v", s.Label, err)
		}
	}
	need := map[string]bool{"ML-DSA half signed with another context": true, "ML-DSA half signed with an empty context": true, "Ed25519 half and ML-DSA half signed different statements": true}
	for _, r := range f.Refused {
		delete(need, r.Name)
		if err := key.verify(r.Label, mustHex(t, r.Statement), mustHex(t, r.Signature)); err == nil {
			t.Errorf("%s: accepted", r.Name)
		}
	}
	if len(need) != 0 {
		t.Errorf("the fixture lacks refused cases: %v", need)
	}
}
