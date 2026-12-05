package main

import (
	"crypto/ecdsa"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

type authOpts struct {
	serial uint32
	rcode  int
	// notAuthoritative leaves the AA flag off, like a lame server.
	notAuthoritative bool
	// signed adds a DNSKEY and RRSIGs over the SOA and DNSKEY.
	signed  bool
	expires time.Time
	// truncateUDP answers UDP queries with TC set and no records.
	truncateUDP bool
	// dropUDP ignores this many UDP queries before answering.
	dropUDP int32
	// delay holds every answer back.
	delay time.Duration
}

// runAuthServer serves example.org on UDP and TCP on one local port and
// returns its address.
func runAuthServer(t *testing.T, opts authOpts) string {
	t.Helper()

	if opts.expires.IsZero() {
		opts.expires = time.Unix(2000000000, 0)
	}

	dnskey := &dns.DNSKEY{
		Hdr:       dns.RR_Header{Name: "example.org.", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
		Algorithm: dns.ECDSAP256SHA256,
		Flags:     dns.ZONE | dns.SEP,
		Protocol:  3,
	}

	privkey, err := dnskey.Generate(256)
	if err != nil {
		t.Fatalf("couldn't generate private key: %v", err)
	}

	sign := func(rrset []dns.RR) dns.RR {
		hdr := rrset[0].Header()
		rrsig := &dns.RRSIG{
			Hdr:         dns.RR_Header{Name: hdr.Name, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: hdr.Ttl},
			TypeCovered: hdr.Rrtype,
			Algorithm:   dnskey.Algorithm,
			Labels:      uint8(dns.CountLabel(hdr.Name)),
			OrigTtl:     hdr.Ttl,
			Expiration:  uint32(opts.expires.Unix()),
			Inception:   uint32(time.Now().Add(-time.Hour).Unix()),
			KeyTag:      dnskey.KeyTag(),
			SignerName:  "example.org.",
		}

		if err := rrsig.Sign(privkey.(*ecdsa.PrivateKey), rrset); err != nil {
			t.Errorf("couldn't sign: %v", err)
		}

		return rrsig
	}

	var udpQueries atomic.Int32

	handler := func(udp bool) dns.HandlerFunc {
		return func(rw dns.ResponseWriter, req *dns.Msg) {
			if udp && udpQueries.Add(1) <= opts.dropUDP {
				return
			}

			time.Sleep(opts.delay)

			msg := &dns.Msg{}
			msg.SetReply(req)
			msg.Authoritative = !opts.notAuthoritative
			msg.Rcode = opts.rcode

			if udp && opts.truncateUDP {
				msg.Truncated = true
				_ = rw.WriteMsg(msg)
				return
			}

			if opts.rcode == dns.RcodeSuccess {
				var rrset []dns.RR

				switch req.Question[0].Qtype {
				case dns.TypeSOA:
					rrset = []dns.RR{&dns.SOA{
						Hdr:     dns.RR_Header{Name: "example.org.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 3600},
						Ns:      "ns1.example.org.",
						Mbox:    "hostmaster.example.org.",
						Serial:  opts.serial,
						Refresh: 3600,
						Retry:   900,
						Expire:  604800,
						Minttl:  60,
					}}
				case dns.TypeDNSKEY:
					if opts.signed {
						rrset = []dns.RR{dnskey}
					}
				}

				msg.Answer = append(msg.Answer, rrset...)

				if opts.signed && len(rrset) > 0 {
					msg.Answer = append(msg.Answer, sign(rrset))
				}
			}

			_ = rw.WriteMsg(msg)
		}
	}

	var lc net.ListenConfig

	pc, err := lc.ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp failed: %v", err)
	}

	ln, err := lc.Listen(t.Context(), "tcp", pc.LocalAddr().String())
	if err != nil {
		t.Fatalf("listen tcp failed: %v", err)
	}

	udpServer := &dns.Server{PacketConn: pc, Handler: handler(true)}
	tcpServer := &dns.Server{Listener: ln, Handler: handler(false)}

	go func() { _ = udpServer.ActivateAndServe() }()
	go func() { _ = tcpServer.ActivateAndServe() }()

	t.Cleanup(func() {
		_ = udpServer.Shutdown()
		_ = tcpServer.Shutdown()
	})

	return pc.LocalAddr().String()
}

func serialExporter(t *testing.T, servers []Server, check Serial) *Exporter {
	t.Helper()

	e := NewDNSSECExporter(500*time.Millisecond, []string{"127.0.0.1:53"}, nullLogger())
	e.Servers = servers
	e.Serials = []Serial{check}

	if err := e.Validate(); err != nil {
		t.Fatalf("invalid configuration: %v", err)
	}

	return e
}

func TestSerialBehind(t *testing.T) {

	ref := runAuthServer(t, authOpts{serial: 2026120501})
	same := runAuthServer(t, authOpts{serial: 2026120501})
	old := runAuthServer(t, authOpts{serial: 2026120401})

	e := serialExporter(t,
		[]Server{
			{Name: "primary", Addresses: []string{ref}},
			{Name: "same", Addresses: []string{same}},
			{Name: "old", Addresses: []string{old}},
		},
		Serial{Zone: "example.org", References: []string{"primary"}, Servers: []string{"same", "old"}},
	)

	expected := `
# HELP dns_soa_serial_behind Highest reference serial minus the address's serial, in RFC 1982 serial arithmetic
# TYPE dns_soa_serial_behind gauge
dns_soa_serial_behind{address="` + ref + `",server="primary",zone="example.org"} 0
dns_soa_serial_behind{address="` + same + `",server="same",zone="example.org"} 0
dns_soa_serial_behind{address="` + old + `",server="old",zone="example.org"} 100
# HELP dns_soa_query_success Did the address answer the SOA query authoritatively, with the zone's SOA
# TYPE dns_soa_query_success gauge
dns_soa_query_success{address="` + ref + `",server="primary",zone="example.org"} 1
dns_soa_query_success{address="` + same + `",server="same",zone="example.org"} 1
dns_soa_query_success{address="` + old + `",server="old",zone="example.org"} 1
`

	if err := testutil.CollectAndCompare(e, strings.NewReader(expected),
		"dns_soa_serial_behind", "dns_soa_query_success"); err != nil {
		t.Fatalf("unexpected metrics: %v", err)
	}

}

// A stale reference must not become the yardstick: the highest reference
// serial wins and the stale one shows as behind.
func TestSerialHighestReferenceWins(t *testing.T) {

	fresh := runAuthServer(t, authOpts{serial: 5})
	stale := runAuthServer(t, authOpts{serial: 3})

	e := serialExporter(t,
		[]Server{
			{Name: "pdns-01", Addresses: []string{stale}},
			{Name: "pdns-02", Addresses: []string{fresh}},
		},
		Serial{Zone: "example.org", References: []string{"pdns-01", "pdns-02"}},
	)

	expected := `
# HELP dns_soa_serial_behind Highest reference serial minus the address's serial, in RFC 1982 serial arithmetic
# TYPE dns_soa_serial_behind gauge
dns_soa_serial_behind{address="` + stale + `",server="pdns-01",zone="example.org"} 2
dns_soa_serial_behind{address="` + fresh + `",server="pdns-02",zone="example.org"} 0
`

	if err := testutil.CollectAndCompare(e, strings.NewReader(expected), "dns_soa_serial_behind"); err != nil {
		t.Fatalf("unexpected metrics: %v", err)
	}

}

func TestSerialBehindArithmetic(t *testing.T) {

	tests := []struct {
		name      string
		reference uint32
		own       uint32
		want      int32
	}{
		{"in sync", 7, 7, 0},
		{"behind", 10, 7, 3},
		{"ahead", 7, 10, -3},
		{"behind across wraparound", 2, 4294967295, 3},
		{"ahead across wraparound", 4294967295, 2, -3},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := serialBehind(tt.reference, tt.own); got != tt.want {
				t.Fatalf("serialBehind(%d, %d) = %d, want %d", tt.reference, tt.own, got, tt.want)
			}
		})
	}

}

func TestSerialQueryFailures(t *testing.T) {

	tests := []struct {
		name string
		opts authOpts
	}{
		{"refused", authOpts{serial: 1, rcode: dns.RcodeRefused}},
		{"nxdomain", authOpts{serial: 1, rcode: dns.RcodeNameError}},
		{"lame, no AA flag", authOpts{serial: 1, notAuthoritative: true}},
		{"timeout", authOpts{serial: 1, delay: 2 * time.Second}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ref := runAuthServer(t, authOpts{serial: 1})
			bad := runAuthServer(t, tt.opts)

			e := serialExporter(t,
				[]Server{
					{Name: "primary", Addresses: []string{ref}},
					{Name: "bad", Addresses: []string{bad}},
				},
				Serial{Zone: "example.org", References: []string{"primary"}, Servers: []string{"bad"}},
			)

			expected := `
# HELP dns_soa_query_success Did the address answer the SOA query authoritatively, with the zone's SOA
# TYPE dns_soa_query_success gauge
dns_soa_query_success{address="` + ref + `",server="primary",zone="example.org"} 1
dns_soa_query_success{address="` + bad + `",server="bad",zone="example.org"} 0
`

			if err := testutil.CollectAndCompare(e, strings.NewReader(expected), "dns_soa_query_success"); err != nil {
				t.Fatalf("unexpected metrics: %v", err)
			}

			// A failed address has no serial, so it can't report lag either.
			if n := testutil.CollectAndCount(e, "dns_soa_serial_behind"); n != 1 {
				t.Fatalf("expected one serial_behind series, got %d", n)
			}
		})
	}

}

// Without a successful reference there is nothing to compare against, so no
// lag is reported rather than a lag against zero.
func TestSerialNoReference(t *testing.T) {

	ref := runAuthServer(t, authOpts{serial: 1, rcode: dns.RcodeRefused})
	other := runAuthServer(t, authOpts{serial: 1})

	e := serialExporter(t,
		[]Server{
			{Name: "primary", Addresses: []string{ref}},
			{Name: "other", Addresses: []string{other}},
		},
		Serial{Zone: "example.org", References: []string{"primary"}, Servers: []string{"other"}},
	)

	if n := testutil.CollectAndCount(e, "dns_soa_serial_behind"); n != 0 {
		t.Fatalf("expected no serial_behind series, got %d", n)
	}

	if n := testutil.CollectAndCount(e, "dns_soa_serial"); n != 1 {
		t.Fatalf("expected one serial series, got %d", n)
	}

}

func TestSerialUDPRetry(t *testing.T) {

	addr := runAuthServer(t, authOpts{serial: 1, dropUDP: 1})

	e := serialExporter(t,
		[]Server{{Name: "primary", Addresses: []string{addr}}},
		Serial{Zone: "example.org", References: []string{"primary"}},
	)

	if v := collectOne(t, e, "dns_soa_query_success"); testutil.ToFloat64(v) != 1 {
		t.Fatal("expected the retried query to succeed")
	}

}

func TestSerialTruncatedFallsBackToTCP(t *testing.T) {

	addr := runAuthServer(t, authOpts{serial: 42, truncateUDP: true})

	e := serialExporter(t,
		[]Server{{Name: "primary", Addresses: []string{addr}}},
		Serial{Zone: "example.org", References: []string{"primary"}},
	)

	if v := collectOne(t, e, "dns_soa_serial"); testutil.ToFloat64(v) != 42 {
		t.Fatalf("expected serial 42 over TCP, got %v", testutil.ToFloat64(v))
	}

}

// Each attempt has its own timeout: a retry after a lost UDP packet must
// not be starved by the time the first attempt used up.
func TestSerialRetryGetsItsOwnTimeout(t *testing.T) {

	// The first attempt times out after 500ms, the retry answers after 300ms:
	// 800ms in all, more than one timeout.
	addr := runAuthServer(t, authOpts{serial: 1, dropUDP: 1, delay: 300 * time.Millisecond})

	e := serialExporter(t,
		[]Server{{Name: "primary", Addresses: []string{addr}}},
		Serial{Zone: "example.org", References: []string{"primary"}},
	)

	if v := collectOne(t, e, "dns_soa_query_success"); testutil.ToFloat64(v) != 1 {
		t.Fatal("expected the retry to succeed within its own timeout")
	}

}

func TestSerialSigned(t *testing.T) {

	signed := runAuthServer(t, authOpts{serial: 1, signed: true, expires: time.Unix(2000000000, 0)})
	unsigned := runAuthServer(t, authOpts{serial: 1})

	e := serialExporter(t,
		[]Server{
			{Name: "signer", Addresses: []string{signed}},
			{Name: "broken", Addresses: []string{unsigned}},
		},
		Serial{Zone: "example.org", References: []string{"signer"}, Servers: []string{"broken"}, Signed: true},
	)

	expected := `
# HELP dns_rrsig_present Did the authoritative answer carry an RRSIG covering the RRset
# TYPE dns_rrsig_present gauge
dns_rrsig_present{address="` + signed + `",server="signer",type="DNSKEY",zone="example.org"} 1
dns_rrsig_present{address="` + signed + `",server="signer",type="SOA",zone="example.org"} 1
dns_rrsig_present{address="` + unsigned + `",server="broken",type="DNSKEY",zone="example.org"} 0
dns_rrsig_present{address="` + unsigned + `",server="broken",type="SOA",zone="example.org"} 0
# HELP dns_rrsig_expiry_timestamp_seconds Earliest expiration of the RRSIGs covering the RRset, in unixtime
# TYPE dns_rrsig_expiry_timestamp_seconds gauge
dns_rrsig_expiry_timestamp_seconds{address="` + signed + `",server="signer",type="DNSKEY",zone="example.org"} 2e+09
dns_rrsig_expiry_timestamp_seconds{address="` + signed + `",server="signer",type="SOA",zone="example.org"} 2e+09
`

	if err := testutil.CollectAndCompare(e, strings.NewReader(expected),
		"dns_rrsig_present", "dns_rrsig_expiry_timestamp_seconds"); err != nil {
		t.Fatalf("unexpected metrics: %v", err)
	}

}

// An unsigned check reports no signature metrics, even for signed answers.
func TestSerialUnsignedReportsNoRRSIG(t *testing.T) {

	addr := runAuthServer(t, authOpts{serial: 1, signed: true})

	e := serialExporter(t,
		[]Server{{Name: "primary", Addresses: []string{addr}}},
		Serial{Zone: "example.org", References: []string{"primary"}},
	)

	if n := testutil.CollectAndCount(e, "dns_rrsig_present"); n != 0 {
		t.Fatalf("expected no rrsig_present series, got %d", n)
	}

}

func TestValidateServersAndSerials(t *testing.T) {

	servers := []Server{
		{Name: "a", Addresses: []string{"127.0.0.1:53"}},
		{Name: "b", Addresses: []string{"127.0.0.2:53"}},
	}

	tests := []struct {
		name    string
		servers []Server
		serials []Serial
		wantErr string
	}{
		{
			name:    "valid",
			servers: servers,
			serials: []Serial{{Zone: "example.org", References: []string{"a"}, Servers: []string{"b"}}},
		},
		{
			name:    "same server for two zones",
			servers: servers,
			serials: []Serial{
				{Zone: "example.org", References: []string{"a"}},
				{Zone: "example.net", References: []string{"a"}},
			},
		},
		{
			name:    "server without a name",
			servers: []Server{{Addresses: []string{"127.0.0.1:53"}}},
			serials: []Serial{{Zone: "example.org", References: []string{"a"}}},
			wantErr: "a server has no name",
		},
		{
			name:    "duplicate server",
			servers: []Server{servers[0], servers[0]},
			serials: []Serial{{Zone: "example.org", References: []string{"a"}}},
			wantErr: "server a is configured more than once",
		},
		{
			name:    "server without addresses",
			servers: []Server{{Name: "a"}},
			serials: []Serial{{Zone: "example.org", References: []string{"a"}}},
			wantErr: "has no addresses",
		},
		{
			name:    "address without a port",
			servers: []Server{{Name: "a", Addresses: []string{"127.0.0.1"}}},
			serials: []Serial{{Zone: "example.org", References: []string{"a"}}},
			wantErr: "needs a port",
		},
		{
			name:    "serial check without a zone",
			servers: servers,
			serials: []Serial{{References: []string{"a"}}},
			wantErr: "has no zone",
		},
		{
			name:    "serial check without references",
			servers: servers,
			serials: []Serial{{Zone: "example.org", Servers: []string{"a"}}},
			wantErr: "has no references",
		},
		{
			name:    "unknown server",
			servers: servers,
			serials: []Serial{{Zone: "example.org", References: []string{"a"}, Servers: []string{"c"}}},
			wantErr: `uses server "c"`,
		},
		{
			name:    "zone on the same server twice",
			servers: servers,
			serials: []Serial{
				{Zone: "example.org", References: []string{"a"}},
				{Zone: "Example.org.", References: []string{"b"}, Servers: []string{"a"}},
			},
			wantErr: "checked on server a more than once",
		},
		{
			name:    "reference also listed as a server",
			servers: servers,
			serials: []Serial{{Zone: "example.org", References: []string{"a"}, Servers: []string{"a"}}},
			wantErr: "checked on server a more than once",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := NewDNSSECExporter(time.Second, []string{"127.0.0.1:53"}, nullLogger())
			e.Servers = tt.servers
			e.Serials = tt.serials

			err := e.Validate()

			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}

			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tt.wantErr, err)
			}
		})
	}

}
