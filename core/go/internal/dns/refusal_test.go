package dns

import (
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func respFor(t *testing.T, qt dnsmessage.Type, rc dnsmessage.RCode, ips ...[4]byte) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{Response: true, RCode: rc})
	b.StartQuestions()
	name := dnsmessage.MustNewName("www.youtube.com.")
	b.Question(dnsmessage.Question{Name: name, Type: qt, Class: dnsmessage.ClassINET})
	b.StartAnswers()
	for _, ip := range ips {
		b.AResource(dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: ip})
	}
	out, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestRefusal(t *testing.T) {
	cases := []struct {
		resp []byte
		bad  bool
	}{
		{respFor(t, dnsmessage.TypeA, dnsmessage.RCodeSuccess, [4]byte{142, 250, 1, 1}), false},
		{respFor(t, dnsmessage.TypeA, dnsmessage.RCodeNameError), true},
		{respFor(t, dnsmessage.TypeA, dnsmessage.RCodeRefused), true},
		{respFor(t, dnsmessage.TypeA, dnsmessage.RCodeSuccess), true},
		{respFor(t, dnsmessage.TypeA, dnsmessage.RCodeSuccess, [4]byte{0, 0, 0, 0}), true},
		{respFor(t, dnsmessage.TypeA, dnsmessage.RCodeSuccess, [4]byte{10, 1, 2, 3}), true},
		{respFor(t, dnsmessage.TypeAAAA, dnsmessage.RCodeSuccess), false}, // нет IPv6 — не отказ
	}
	for i, c := range cases {
		name, bad := refusal(c.resp)
		if bad != c.bad || name != "www.youtube.com" {
			t.Fatalf("%d: name %q bad %v", i, name, bad)
		}
	}
}
