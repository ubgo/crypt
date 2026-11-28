package crypt

import (
	"encoding/base64"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
)

// TestKeyRing_ConcurrentRotation changes the ring (Add, SetActive,
// Remove) while many goroutines Seal, Open, Reseal and read the kid.
// Run under -race it proves the ring needs no external lock; the
// assertions prove every value carries the kid of the key that
// actually sealed it.
func TestKeyRing_ConcurrentRotation(t *testing.T) {
	ring, err := NewKeyRing("k0", ringKey(0x10))
	if err != nil {
		t.Fatal(err)
	}

	const rotations = 40
	const readers = 8

	// Every key the writer will ever make active; readers use it to
	// prove a value's kid names the key that sealed it.
	keyFor := func(i int) []byte { return ringKey(byte(0x10 + i)) }

	var stop atomic.Bool
	var wg sync.WaitGroup
	errCh := make(chan error, readers)

	for g := 0; g < readers; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			aad := []byte(fmt.Sprintf("reader-%d", g))
			for n := 0; !stop.Load(); n++ {
				msg := []byte(fmt.Sprintf("msg-%d-%d", g, n))

				ct, err := ring.Seal(msg, aad)
				if err != nil {
					errCh <- fmt.Errorf("Seal: %w", err)
					return
				}
				kid, err := SealedKeyID(ct)
				if err != nil {
					errCh <- fmt.Errorf("SealedKeyID: %w", err)
					return
				}
				var idx int
				if _, err := fmt.Sscanf(kid, "k%d", &idx); err != nil {
					errCh <- fmt.Errorf("unexpected kid %q", kid)
					return
				}
				// A ring holding only the key the header names must open it.
				solo, _ := NewKeyRing(kid, keyFor(idx))
				if pt, err := solo.Open(ct, aad); err != nil || string(pt) != string(msg) {
					errCh <- fmt.Errorf("kid %q does not match sealing key: %v", kid, err)
					return
				}
				if pt, err := ring.Open(ct, aad); err != nil || string(pt) != string(msg) {
					errCh <- fmt.Errorf("Open: %v", err)
					return
				}
				if _, err := ring.Reseal(ct, aad); err != nil {
					errCh <- fmt.Errorf("Reseal: %w", err)
					return
				}
				_ = ring.ActiveKid()
			}
		}(g)
	}

	for i := 1; i <= rotations; i++ {
		kid := fmt.Sprintf("k%d", i)
		if err := ring.Add(kid, keyFor(i)); err != nil {
			t.Fatal(err)
		}
		if err := ring.SetActive(kid); err != nil {
			t.Fatal(err)
		}
		// A spare key that is added and removed again, never active and
		// never used to seal: exercises Remove under load.
		spare := fmt.Sprintf("spare-%d", i)
		if err := ring.Add(spare, ringKey(0xEE)); err != nil {
			t.Fatal(err)
		}
		if err := ring.Remove(spare); err != nil {
			t.Fatal(err)
		}
	}
	stop.Store(true)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
	if got := ring.ActiveKid(); got != fmt.Sprintf("k%d", rotations) {
		t.Errorf("ActiveKid = %q", got)
	}
}

func TestKeyRing_ZeroValue(t *testing.T) {
	var r KeyRing
	if r.ActiveKid() != "" {
		t.Error("zero ring ActiveKid should be empty")
	}
	if _, err := r.Seal([]byte("x"), nil); !errors.Is(err, errKeyRingUninitialised) {
		t.Errorf("Seal: got %v", err)
	}
	if _, err := r.Open("AQ", nil); !errors.Is(err, errKeyRingUninitialised) {
		t.Errorf("Open: got %v", err)
	}
	if err := r.Add("v1", ringKey(1)); !errors.Is(err, errKeyRingUninitialised) {
		t.Errorf("Add: got %v", err)
	}
	if err := r.SetActive("v1"); !errors.Is(err, errKeyRingUninitialised) {
		t.Errorf("SetActive: got %v", err)
	}
}

func TestKeyRing_FailedChangeKeepsRing(t *testing.T) {
	r, _ := NewKeyRing("v1", ringKey(1))
	if err := r.SetActive("nope"); err == nil {
		t.Error("want error for unknown kid")
	}
	if err := r.Add("v1", ringKey(2)); err == nil {
		t.Error("want error for duplicate kid")
	}
	if r.ActiveKid() != "v1" {
		t.Error("a failed change must not alter the ring")
	}
	ct, _ := r.Seal([]byte("x"), nil)
	if _, err := r.Open(ct, nil); err != nil {
		t.Errorf("ring unusable after failed change: %v", err)
	}
}

func TestKeyRing_Reseal(t *testing.T) {
	r, _ := NewKeyRing("2025", ringKey(1))
	aad := []byte("users:42:email")
	old, _ := r.Seal([]byte("alice@example.com"), aad)
	legacy, _ := Seal(ringKey(1), []byte("legacy v1"), aad)

	if err := r.Add("2026", ringKey(2)); err != nil {
		t.Fatal(err)
	}
	if err := r.SetActive("2026"); err != nil {
		t.Fatal(err)
	}

	for name, ct := range map[string]string{"v3 under old kid": old, "v1 without kid": legacy} {
		t.Run(name, func(t *testing.T) {
			before, _ := r.Open(ct, aad)
			fresh, err := r.Reseal(ct, aad)
			if err != nil {
				t.Fatal(err)
			}
			if kid, err := SealedKeyID(fresh); err != nil || kid != "2026" {
				t.Fatalf("kid = %q, %v", kid, err)
			}
			after, err := r.Open(fresh, aad)
			if err != nil || string(after) != string(before) {
				t.Fatalf("after reseal: %q %v", after, err)
			}
		})
	}

	if _, err := r.Reseal(old, []byte("other aad")); !errors.Is(err, ErrTampered) {
		t.Errorf("wrong aad: got %v", err)
	}
	if err := r.Remove("2025"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reseal(old, aad); !errors.Is(err, ErrTampered) {
		t.Errorf("removed kid: got %v", err)
	}
}

func TestSealedKeyID(t *testing.T) {
	r, _ := NewKeyRing("2026-q1", ringKey(1))
	ringCT, _ := r.Seal([]byte("x"), nil)
	v1, _ := Seal(ringKey(1), []byte("x"), nil)
	chacha, _ := SealChaCha20(ringKey(1), []byte("x"), nil)
	b64 := base64.RawURLEncoding.EncodeToString

	if kid, err := SealedKeyID(ringCT); err != nil || kid != "2026-q1" {
		t.Errorf("ring value: %q %v", kid, err)
	}

	cases := []struct {
		name string
		ct   string
		want error
	}{
		{"plain v1 has no kid", v1, ErrNoKeyID},
		{"short v1", b64([]byte{VersionAEADv1, 1, 2}), ErrCiphertextTooShort},
		{"chacha", chacha, ErrUnsupportedVersion},
		{"unknown version", b64([]byte{0x7F, 1, 2, 3}), ErrUnsupportedVersion},
		{"not base64", "not*base64", ErrInvalidCiphertext},
		{"empty", "", ErrCiphertextTooShort},
		{"kid length zero", b64(append([]byte{VersionAEADv3, 0}, make([]byte, 40)...)), ErrInvalidCiphertext},
		{"truncated after kid", b64([]byte{VersionAEADv3, 2, 'a', 'b', 1}), ErrCiphertextTooShort},
		{"one byte", b64([]byte{VersionAEADv3}), ErrCiphertextTooShort},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := SealedKeyID(tc.ct); !errors.Is(err, tc.want) {
				t.Errorf("got %v, want %v", err, tc.want)
			}
		})
	}
}
