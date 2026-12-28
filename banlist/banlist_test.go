//Copyright (c) 2026 Muhammed Ahmed

package banlist

import (
	"testing"
	"time"
)

func mustNew(t *testing.T, autoBan *AutoBanOptions) *BanList {
	t.Helper()
	bl, err := NewBanList(autoBan)
	if err != nil {
		t.Fatalf("NewBanList: %v", err)
	}
	return bl
}

func TestNewBanListRejectsInvalidAutoBan(t *testing.T) {
	cases := map[string]AutoBanOptions{
		"threshold": {Threshold: 0, Window: time.Minute, Duration: time.Hour},
		"window":    {Threshold: 1, Window: 0, Duration: time.Hour},
		"duration":  {Threshold: 1, Window: time.Minute, Duration: 0},
	}
	for name, opts := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := NewBanList(&opts); err == nil {
				t.Fatal("expected an error for invalid autoBan")
			}
		})
	}
}

func TestTemporaryAndPermanentBans(t *testing.T) {
	now := time.Unix(1_000, 0)
	bl := mustNew(t, nil)

	if bl.IsBanned("1.1.1.1", now) {
		t.Fatal("expected unbanned")
	}

	bl.Ban("1.1.1.1", 0, now)
	if !bl.IsBanned("1.1.1.1", now.Add(1000*time.Hour)) {
		t.Fatal("expected permanent ban")
	}
	if b, ok := bl.Status("1.1.1.1", now); !ok || !b.Permanent {
		t.Fatalf("expected permanent status, got %+v ok=%v", b, ok)
	}
	if !bl.Unban("1.1.1.1") {
		t.Fatal("expected Unban to report the ban")
	}
	if bl.IsBanned("1.1.1.1", now) {
		t.Fatal("expected unbanned after Unban")
	}

	bl.Ban("2.2.2.2", time.Minute, now)
	b, ok := bl.Status("2.2.2.2", now.Add(30*time.Second))
	if !ok || b.Permanent || b.Remaining != 30*time.Second {
		t.Fatalf("expected 30s remaining, got %+v ok=%v", b, ok)
	}
	if bl.IsBanned("2.2.2.2", now.Add(time.Minute)) {
		t.Fatal("expected ban to end at its expiry time")
	}
}

func TestBanNeverShortensExistingBan(t *testing.T) {
	now := time.Unix(1_000, 0)
	bl := mustNew(t, nil)

	bl.Ban("a", time.Hour, now)
	bl.Ban("a", time.Minute, now)
	if b, _ := bl.Status("a", now); b.Remaining != time.Hour {
		t.Fatalf("expected 1h to be kept, got %v", b.Remaining)
	}

	bl.Ban("p", 0, now)
	bl.Ban("p", time.Minute, now)
	if b, _ := bl.Status("p", now.Add(24*time.Hour)); !b.Permanent {
		t.Fatal("expected permanent ban to be kept")
	}
}

func TestRecordViolationWithoutAutoBan(t *testing.T) {
	bl := mustNew(t, nil)
	now := time.Unix(0, 0)
	for range 5 {
		if bl.RecordViolation("a", now) {
			t.Fatal("expected no ban when automatic banning is disabled")
		}
	}
}

func TestAutoBanOnThreshold(t *testing.T) {
	now := time.Unix(0, 0)
	bl := mustNew(t, &AutoBanOptions{
		Threshold: 3,
		Window:    time.Minute,
		Duration:  time.Hour,
	})

	if bl.RecordViolation("k", now) || bl.RecordViolation("k", now) {
		t.Fatal("expected no ban before the threshold")
	}
	if !bl.RecordViolation("k", now) {
		t.Fatal("expected ban on the third violation")
	}
	if bl.RecordViolation("k", now) {
		t.Fatal("expected a ban to be reported only once")
	}
	if !bl.IsBanned("k", now) {
		t.Fatal("expected key to be banned")
	}
}

func TestAutoBanCountRestartsAfterWindow(t *testing.T) {
	now := time.Unix(0, 0)
	bl := mustNew(t, &AutoBanOptions{
		Threshold: 2,
		Window:    time.Minute,
		Duration:  time.Hour,
	})

	bl.RecordViolation("k", now)
	if bl.RecordViolation("k", now.Add(time.Minute)) {
		t.Fatal("expected count to restart in a new window")
	}
	if bl.IsBanned("k", now.Add(time.Minute)) {
		t.Fatal("expected no ban across separate windows")
	}
}

func TestSweep(t *testing.T) {
	now := time.Unix(0, 0)
	bl := mustNew(t, &AutoBanOptions{
		Threshold: 2,
		Window:    time.Minute,
		Duration:  time.Hour,
	})

	bl.Ban("temp", time.Second, now)
	bl.Ban("perm", 0, now)
	bl.RecordViolation("open", now)

	expired := bl.Sweep(now.Add(2 * time.Second))
	if len(expired) != 1 || expired[0] != "temp" {
		t.Fatalf("expected [temp] to expire, got %v", expired)
	}
	if !bl.IsBanned("perm", now.Add(2*time.Second)) {
		t.Fatal("permanent ban must survive sweep")
	}
	if got := bl.Sweep(now.Add(2 * time.Second)); len(got) != 0 {
		t.Fatalf("expected no further expirations, got %v", got)
	}

	// The violation window for "open" is still open, so this violation
	// reaches the threshold of 2.
	if !bl.RecordViolation("open", now.Add(3*time.Second)) {
		t.Fatal("expected open violation window to survive sweep")
	}
}

func TestSweepDropsClosedViolationWindows(t *testing.T) {
	now := time.Unix(0, 0)
	bl := mustNew(t, &AutoBanOptions{
		Threshold: 2,
		Window:    time.Minute,
		Duration:  time.Hour,
	})

	bl.RecordViolation("a", now)
	bl.Sweep(now.Add(time.Minute))

	if bl.RecordViolation("a", now.Add(time.Minute)) {
		t.Fatal("expected a fresh count after the window closed")
	}
	if !bl.RecordViolation("a", now.Add(time.Minute+time.Second)) {
		t.Fatal("expected a ban on the second violation of the new window")
	}
}

func TestClear(t *testing.T) {
	now := time.Unix(0, 0)
	bl := mustNew(t, &AutoBanOptions{
		Threshold: 2,
		Window:    time.Minute,
		Duration:  time.Hour,
	})

	bl.Ban("a", time.Hour, now)
	bl.RecordViolation("b", now)
	bl.Clear()

	if bl.IsBanned("a", now) {
		t.Fatal("expected Clear to remove bans")
	}
	if bl.RecordViolation("b", now) {
		t.Fatal("expected Clear to remove violation counts")
	}
}
