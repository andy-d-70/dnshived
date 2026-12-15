package config

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestReservationShelfHashAndValidation(t *testing.T) {
	fx := hashFixture()
	c := &fx
	_, h0 := c.ConfigDocumentHashes()
	c.ReservationShelf = []Reservation{{MAC: "02:00:5e:00:00:01", IP: "10.9.9.9", Hostname: "a"}}
	if err := validateShelf(c.ReservationShelf); err != nil {
		t.Fatal(err)
	}
	c.ReservationShelf = append(c.ReservationShelf, Reservation{MAC: "02:00:5E:00:00:02", IP: "10.9.9.7", Hostname: "a"})
	if err := validateShelf(c.ReservationShelf); err != nil {
		t.Fatalf("the same host name in two entries is fine on the shelf: %v", err)
	}
	c.ReservationShelf = append(c.ReservationShelf, Reservation{MAC: "02:00:5E:00:00:01", IP: "10.9.9.8"})
	if err := validateShelf(c.ReservationShelf); err == nil || !strings.Contains(err.Error(), "reservation shelf") {
		t.Fatalf("a repeated MAC must be refused: %v", err)
	}
	c.ReservationShelf = nil
	_, h1 := c.ConfigDocumentHashes()
	if h0 != h1 {
		t.Fatal("an empty shelf must not change the hash")
	}
	raw, _ := json.Marshal(c)
	if strings.Contains(string(raw), "reservation_shelf") {
		t.Fatal("an empty shelf must not be written")
	}
}
