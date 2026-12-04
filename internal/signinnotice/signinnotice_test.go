package signinnotice

import (
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2/internal/models"
	"github.com/oklog/ulid/v2"
)

func TestReportTokenIsBoundToNoticeAndUser(t *testing.T) {
	key := Key(nil, []byte(strings.Repeat("k", 32)))
	notice, user := models.ULID{1}, models.ULID{2}
	tok, err := NewReportToken(key, notice, user)
	if err != nil {
		t.Fatal(err)
	}
	if !PlausibleToken(tok) || !VerifyReportToken(key, tok, notice, user) {
		t.Fatalf("fresh token %q does not verify", tok)
	}
	for name, ok := range map[string]bool{
		"other user":   VerifyReportToken(key, tok, notice, models.ULID{3}),
		"other notice": VerifyReportToken(key, tok, models.ULID{3}, user),
		"other key":    VerifyReportToken(Key([]byte(strings.Repeat("s", 32)), nil), tok, notice, user),
		"empty":        PlausibleToken(""),
		"no mac":       PlausibleToken(strings.Repeat("a", 43)),
	} {
		if ok {
			t.Fatalf("%s accepted", name)
		}
	}
}

// The vector pins the wire format shared with other implementations.
func TestReportTokenVector(t *testing.T) {
	key := Key(nil, []byte(strings.Repeat("k", 32)))
	if got := hex.EncodeToString(key); got != "4f853223d64c7c437515e19feccdfe2fc4238fc17f911f582c0d2aec8e5668ef" {
		t.Fatalf("derived key = %s", got)
	}
	notice, err := ulid.ParseStrict("01HZY3V7Q8K2M4N6P8R0S2T4V6")
	if err != nil {
		t.Fatal(err)
	}
	user, err := ulid.ParseStrict("01HZY3V7Q8K2M4N6P8R0S2T4W7")
	if err != nil {
		t.Fatal(err)
	}
	tok := strings.Repeat("A", 43) + ".IZAincU-x8asa3Yump-VcR6ayUxogUT_PlJAH6LnoEk"
	if !VerifyReportToken(key, tok, notice, user) {
		t.Fatal("vector does not verify")
	}
}

func TestDeviceIDsDropsMalformedAndCaps(t *testing.T) {
	a, b, c := strings.Repeat("a", 43), strings.Repeat("b", 43), strings.Repeat("c", 43)
	got := DeviceIDs(a+".short."+strings.Repeat("!", 43)+"."+b+"."+c, 2)
	if len(got) != 2 || got[0] != a || got[1] != b {
		t.Fatalf("DeviceIDs = %v", got)
	}
	if got := DeviceIDs("", 4); got != nil {
		t.Fatalf("empty = %v", got)
	}
}

func TestMailKeepsEachFieldOnOneLine(t *testing.T) {
	_, body := Mail(Message{Kind: "new_device_signin", At: time.Unix(0, 0), Location: "x\nhttps://evil.example", ReportURL: "https://app.example/r", LinkTTL: time.Hour})
	if strings.Contains(body, "\nhttps://evil.example") {
		t.Fatalf("location broke the line: %q", body)
	}
	if subject, _ := Mail(Message{Kind: "custom_kind"}); subject != "Security notice for your account" {
		t.Fatalf("subject = %q", subject)
	}
}
