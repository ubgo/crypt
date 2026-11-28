// Built-in KeyRing for graceful key rotation.
//
// Wire format embeds a key id (kid) so reads dispatch to the right
// historical key. Compare with examples/key_rotation/ which shows the
// hand-rolled multi-key reader pattern — this one uses the v1.1
// built-in.
//
// The ring exposes (all safe to call while other goroutines use it):
//   - NewKeyRing(activeKid, activeKey)
//   - Add(kid, key)
//   - SetActive(kid)
//   - Remove(kid)
//   - Reseal: moves a value to the active key
//   - crypt.SealedKeyID: reads which key sealed a value, without opening it
//   - Seal: tags ciphertext with active kid
//   - Open: dispatches by kid
package main

import (
	"bytes"
	"errors"
	"fmt"
	"log"

	"github.com/ubgo/crypt"
)

func main() {
	keyV1 := bytes.Repeat([]byte{0x01}, crypt.AEADKeySize)
	keyV2 := bytes.Repeat([]byte{0x02}, crypt.AEADKeySize)

	// Boot in 2025: only one key.
	ring, err := crypt.NewKeyRing("2025", keyV1)
	if err != nil {
		log.Fatal(err)
	}

	old, _ := ring.Seal([]byte("encrypted in 2025"), nil)
	fmt.Printf("2025 ciphertext active=%s: %s\n", ring.ActiveKid(), old[:32]+"...")

	// 2026: rotate. Add the new key, mark active. Old data still
	// readable; new writes use 2026.
	if err := ring.Add("2026", keyV2); err != nil {
		log.Fatal(err)
	}
	if err := ring.SetActive("2026"); err != nil {
		log.Fatal(err)
	}

	new2026, _ := ring.Seal([]byte("encrypted in 2026"), nil)
	fmt.Printf("2026 ciphertext active=%s: %s\n", ring.ActiveKid(), new2026[:32]+"...")

	// Read both formats transparently.
	pt, _ := ring.Open(old, nil)
	fmt.Printf("\nopened old: %s\n", pt)
	pt, _ = ring.Open(new2026, nil)
	fmt.Printf("opened new: %s\n", pt)

	// Batch re-seal: read each stored value's kid without opening it,
	// and move the ones not on the active key.
	stored := []string{old, new2026}
	for i, ct := range stored {
		kid, err := crypt.SealedKeyID(ct)
		if err != nil && !errors.Is(err, crypt.ErrNoKeyID) {
			log.Fatal(err)
		}
		if kid == ring.ActiveKid() {
			continue
		}
		if stored[i], err = ring.Reseal(ct, nil); err != nil {
			log.Fatal(err)
		}
		fmt.Printf("\nresealed value %d: kid %q -> %q\n", i, kid, ring.ActiveKid())
	}

	// Every stored value is on 2026 now: drop the 2025 key.
	if err := ring.Remove("2025"); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("removed 2025 — now ring has only %s\n", ring.ActiveKid())

	pt, _ = ring.Open(stored[0], nil)
	fmt.Printf("resealed value still opens: %s\n", pt)

	// A copy of the value that was not re-sealed now fails.
	if _, err := ring.Open(old, nil); err != nil {
		fmt.Printf("opening orphaned 2025 ct: %v\n", err)
	}
}
