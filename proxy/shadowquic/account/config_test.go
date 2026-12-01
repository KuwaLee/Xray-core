package account

import (
	"testing"

	"github.com/xtls/xray-core/common/protocol"
)

func TestValidatorEmailDefaultsToUsername(t *testing.T) {
	v := NewValidator()
	withoutEmail := &protocol.MemoryUser{Account: &MemoryAccount{Username: "zaochih", Password: "p"}}
	withEmail := &protocol.MemoryUser{Email: "safari@example", Account: &MemoryAccount{Username: "safari", Password: "p"}}
	for _, u := range []*protocol.MemoryUser{withoutEmail, withEmail} {
		if err := v.Add(u); err != nil {
			t.Fatal(err)
		}
	}
	if got := v.Get("zaochih").Email; got != "zaochih" {
		t.Fatalf("email = %q, want the username", got)
	}
	if got := v.Get("safari").Email; got != "safari@example" {
		t.Fatalf("email = %q, want the configured one", got)
	}
	if v.GetByEmail("zaochih") == nil {
		t.Fatal("GetByEmail does not find the user by its username")
	}
	if err := v.DelByEmail("zaochih"); err != nil || v.Get("zaochih") != nil {
		t.Fatalf("DelByEmail by username failed: %v", err)
	}
}
