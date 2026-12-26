package auth

import (
	"testing"

	"github.com/metacubex/mihomo/component/auth"
)

func TestAuthenticatorReload(t *testing.T) {
	store := NewAuthStore(nil)
	user := auth.NewAuthenticator([]auth.AuthUser{{User: "reader"}})
	store.SetAuthenticator(user)
	if store.Authenticator() != user {
		t.Fatal("updated authenticator was not published")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 1000 {
			store.SetAuthenticator(user)
			store.SetAuthenticator(nil)
		}
	}()
	for range 1000 {
		if current := store.Authenticator(); current != nil && current != user {
			t.Error("observed an invalid authenticator during reload")
			break
		}
	}
	<-done
	if store.Authenticator() != nil {
		t.Fatal("cleared authenticator survived reload")
	}
}
