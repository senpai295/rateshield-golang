//Copyright (c) 2026 Muhammed Ahmed

package banlist

import (
	"testing"
	"time"
)

func TestBanList(t *testing.T) {
	bl := New()
	if banned, _ := bl.IsBanned("1.1.1.1"); banned {
		t.Fatal("expected unbanned")
	}

	bl.Ban("1.1.1.1", 0)
	if banned, _ := bl.IsBanned("1.1.1.1"); !banned {
		t.Fatal("expected permanent ban")
	}

	bl.Unban("1.1.1.1")
	if banned, _ := bl.IsBanned("1.1.1.1"); banned {
		t.Fatal("expected unbanned after Unban")
	}

	bl.Ban("2.2.2.2", 50*time.Millisecond)
	if banned, _ := bl.IsBanned("2.2.2.2"); !banned {
		t.Fatal("expected temporary ban")
	}
	time.Sleep(60 * time.Millisecond)
	if banned, _ := bl.IsBanned("2.2.2.2"); banned {
		t.Fatal("expected ban to expire")
	}
}
