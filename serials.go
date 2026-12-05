package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/prometheus/client_golang/prometheus"
)

// ednsBufferSize is the EDNS0 UDP buffer size advertised in serial checks,
// the size recommended by DNS Flag Day 2020 to avoid IP fragmentation.
const ednsBufferSize = 1232

// Server is one entry from the [[servers]] table: a name for one or more
// addresses that are expected to serve the same data.
type Server struct {
	Name      string
	Addresses []string
}

// Serial is one entry from the [[serials]] table. The exporter queries the
// SOA of the zone on every address of the references and the servers, and
// reports how far each address is behind the highest reference serial.
type Serial struct {
	Zone       string
	References []string
	Servers    []string
	Signed     bool
}

// serialDescs are the metrics reported by the [[serials]] checks.
type serialDescs struct {
	success  *prometheus.Desc
	duration *prometheus.Desc
	serial   *prometheus.Desc
	expire   *prometheus.Desc
	behind   *prometheus.Desc
	present  *prometheus.Desc
	expiry   *prometheus.Desc
}

func newSerialDescs() serialDescs {
	labels := []string{"zone", "server", "address"}
	rrsigLabels := []string{"zone", "server", "address", "type"}

	return serialDescs{
		success: prometheus.NewDesc(
			"dns_soa_query_success",
			"Did the address answer the SOA query authoritatively, with the zone's SOA",
			labels, nil,
		),
		duration: prometheus.NewDesc(
			"dns_soa_query_duration_seconds",
			"Round trip time of the last SOA query attempt that got a response",
			labels, nil,
		),
		serial: prometheus.NewDesc(
			"dns_soa_serial",
			"SOA serial served by the address",
			labels, nil,
		),
		expire: prometheus.NewDesc(
			"dns_soa_expire_seconds",
			"SOA expire field served by the address",
			labels, nil,
		),
		behind: prometheus.NewDesc(
			"dns_soa_serial_behind",
			"Highest reference serial minus the address's serial, in RFC 1982 serial arithmetic",
			labels, nil,
		),
		present: prometheus.NewDesc(
			"dns_rrsig_present",
			"Did the authoritative answer carry an RRSIG covering the RRset",
			rrsigLabels, nil,
		),
		expiry: prometheus.NewDesc(
			"dns_rrsig_expiry_timestamp_seconds",
			"Earliest expiration of the RRSIGs covering the RRset, in unixtime",
			rrsigLabels, nil,
		),
	}
}

func (d serialDescs) describe(ch chan<- *prometheus.Desc) {
	ch <- d.success
	ch <- d.duration
	ch <- d.serial
	ch <- d.expire
	ch <- d.behind
	ch <- d.present
	ch <- d.expiry
}

// validateServers checks the [[servers]] table and indexes it by name.
func (e *Exporter) validateServers() error {
	e.servers = make(map[string]Server, len(e.Servers))

	for _, server := range e.Servers {
		if server.Name == "" {
			return errors.New("a server has no name: give every [[servers]] entry a name")
		}

		if _, ok := e.servers[server.Name]; ok {
			return fmt.Errorf("server %s is configured more than once, remove the duplicate", server.Name)
		}

		if len(server.Addresses) == 0 {
			return fmt.Errorf("server %s has no addresses", server.Name)
		}

		for _, address := range server.Addresses {
			if _, _, err := net.SplitHostPort(address); err != nil {
				return fmt.Errorf("server %s: address %q needs a port, for example %q",
					server.Name, address, net.JoinHostPort(address, defaultDNSPort))
			}
		}

		e.servers[server.Name] = server
	}

	return nil
}

// validateSerials checks the [[serials]] table against the configured servers.
func (e *Exporter) validateSerials() error {
	// A zone and server pair checked twice would report duplicate series,
	// which makes the whole scrape fail.
	seen := make(map[string]bool)

	for _, check := range e.Serials {
		if check.Zone == "" {
			return errors.New("a serial check has no zone: give every [[serials]] entry a zone")
		}

		if len(check.References) == 0 {
			return fmt.Errorf("serial check for %s has no references", check.Zone)
		}

		zone := strings.ToLower(dns.Fqdn(check.Zone))

		for _, name := range append(append([]string{}, check.References...), check.Servers...) {
			if _, ok := e.servers[name]; !ok {
				return fmt.Errorf("serial check for %s uses server %q, which no [[servers]] section defines", check.Zone, name)
			}

			key := zone + " " + name
			if seen[key] {
				return fmt.Errorf("zone %s is checked on server %s more than once, remove the duplicate", check.Zone, name)
			}

			seen[key] = true
		}
	}

	return nil
}

// rrsetAnswer is what one address said about one RRset.
type rrsetAnswer struct {
	// responded is true when any response arrived, whatever its contents.
	responded bool
	// authoritative is true for a NOERROR response with the AA flag.
	authoritative bool
	// success is true when an authoritative response has the RRset.
	success  bool
	duration time.Duration
	answer   []dns.RR
}

// queryAuthoritative asks one address for one RRset without recursion. UDP is
// retried once on failure, and a truncated answer is repeated over TCP. Each
// attempt gets its own timeout, so one slow address can't use up the time of
// the others.
func (e *Exporter) queryAuthoritative(name string, qtype uint16, address string) (rrsetAnswer, error) {
	msg := &dns.Msg{}
	msg.SetQuestion(name, qtype)
	msg.RecursionDesired = false
	msg.SetEdns0(ednsBufferSize, true)

	response, rtt, err := e.exchange(e.udpClient, msg, address)
	if err != nil {
		response, rtt, err = e.exchange(e.udpClient, msg, address)
	}

	if err == nil && response.Truncated {
		response, rtt, err = e.exchange(e.dnsClient, msg, address)
	}

	if err != nil {
		return rrsetAnswer{}, err
	}

	result := rrsetAnswer{
		responded:     true,
		authoritative: response.Rcode == dns.RcodeSuccess && response.Authoritative,
		duration:      rtt,
		answer:        response.Answer,
	}

	if result.authoritative {
		for _, rr := range response.Answer {
			if rr.Header().Rrtype == qtype && strings.EqualFold(rr.Header().Name, name) {
				result.success = true
				break
			}
		}
	}

	return result, nil
}

func (e *Exporter) exchange(client *dns.Client, msg *dns.Msg, address string) (*dns.Msg, time.Duration, error) {
	ctx, cancel := context.WithTimeout(context.Background(), e.timeout)
	defer cancel()

	return client.ExchangeContext(ctx, msg, address)
}

// earliestRRSIG returns the earliest expiration of the RRSIGs in the answer
// that cover qtype, or the zero time if there are none.
func earliestRRSIG(answer []dns.RR, qtype uint16) time.Time {
	var earliest time.Time

	for _, rr := range answer {
		rrsig, ok := rr.(*dns.RRSIG)
		if !ok || rrsig.TypeCovered != qtype {
			continue
		}

		expires := time.Unix(int64(rrsig.Expiration), 0)
		if earliest.IsZero() || expires.Before(earliest) {
			earliest = expires
		}
	}

	return earliest
}

// serialBehind is how far own is behind reference in RFC 1982 serial
// arithmetic: positive when behind, negative when ahead.
func serialBehind(reference, own uint32) int32 {
	return int32(reference - own) // #nosec G115 -- the wraparound is the point
}

// serialTarget is one address queried by a serial check, and its answers.
type serialTarget struct {
	server    string
	address   string
	reference bool
	soa       rrsetAnswer
	dnskey    rrsetAnswer
}

// collectSerial runs one [[serials]] check and reports its metrics.
func (e *Exporter) collectSerial(ch chan<- prometheus.Metric, check Serial) {
	name := dns.Fqdn(check.Zone)
	zone := strings.TrimSuffix(check.Zone, ".")

	var targets []*serialTarget

	for i, server := range append(append([]string{}, check.References...), check.Servers...) {
		for _, address := range e.servers[server].Addresses {
			targets = append(targets, &serialTarget{
				server:    server,
				address:   address,
				reference: i < len(check.References),
			})
		}
	}

	var wg sync.WaitGroup

	for _, target := range targets {
		wg.Go(func() {
			target.soa = e.query(name, dns.TypeSOA, check.Zone, target)

			if check.Signed {
				target.dnskey = e.query(name, dns.TypeDNSKEY, check.Zone, target)
			}
		})
	}

	wg.Wait()

	// The highest serial among the references is the one every address must
	// serve, so one stale reference shows as negative lag instead of hiding
	// everyone else's.
	var reference uint32

	haveReference := false

	for _, target := range targets {
		if !target.reference || !target.soa.success {
			continue
		}

		serial := soaOf(target.soa).Serial
		if !haveReference || serialBehind(serial, reference) > 0 {
			reference = serial
			haveReference = true
		}
	}

	for _, target := range targets {
		e.reportSerialTarget(ch, zone, target, check.Signed, haveReference, reference)
	}
}

func (e *Exporter) query(name string, qtype uint16, zone string, target *serialTarget) rrsetAnswer {
	answer, err := e.queryAuthoritative(name, qtype, target.address)
	if err != nil {
		e.logger.Warn("authoritative query failed",
			"zone", zone,
			"type", dns.TypeToString[qtype],
			"server", target.server,
			"address", target.address,
			"error", err,
		)
	}

	return answer
}

func (e *Exporter) reportSerialTarget(ch chan<- prometheus.Metric, zone string, target *serialTarget, signed, haveReference bool, reference uint32) {
	labels := []string{zone, target.server, target.address}

	var success float64
	if target.soa.success {
		success = 1
	}

	ch <- prometheus.MustNewConstMetric(e.serialDescs.success, prometheus.GaugeValue, success, labels...)

	if target.soa.responded {
		ch <- prometheus.MustNewConstMetric(e.serialDescs.duration, prometheus.GaugeValue, target.soa.duration.Seconds(), labels...)
	}

	if target.soa.success {
		soa := soaOf(target.soa)

		ch <- prometheus.MustNewConstMetric(e.serialDescs.serial, prometheus.GaugeValue, float64(soa.Serial), labels...)
		ch <- prometheus.MustNewConstMetric(e.serialDescs.expire, prometheus.GaugeValue, float64(soa.Expire), labels...)

		if haveReference {
			ch <- prometheus.MustNewConstMetric(e.serialDescs.behind, prometheus.GaugeValue,
				float64(serialBehind(reference, soa.Serial)), labels...)
		}
	}

	if !signed {
		return
	}

	e.reportRRSIG(ch, labels, "SOA", dns.TypeSOA, target.soa)
	e.reportRRSIG(ch, labels, "DNSKEY", dns.TypeDNSKEY, target.dnskey)
}

// reportRRSIG reports signature presence for any authoritative answer, so a
// zone served without its DNSKEY or signatures shows as 0 instead of going
// silent.
func (e *Exporter) reportRRSIG(ch chan<- prometheus.Metric, labels []string, typeName string, qtype uint16, answer rrsetAnswer) {
	if !answer.authoritative {
		return
	}

	rrsigLabels := append(append([]string{}, labels...), typeName)
	expires := earliestRRSIG(answer.answer, qtype)

	var present float64
	if answer.success && !expires.IsZero() {
		present = 1
	}

	ch <- prometheus.MustNewConstMetric(e.serialDescs.present, prometheus.GaugeValue, present, rrsigLabels...)

	if !expires.IsZero() {
		ch <- prometheus.MustNewConstMetric(e.serialDescs.expiry, prometheus.GaugeValue, float64(expires.Unix()), rrsigLabels...)
	}
}

// soaOf returns the SOA in a successful answer.
func soaOf(answer rrsetAnswer) *dns.SOA {
	for _, rr := range answer.answer {
		if soa, ok := rr.(*dns.SOA); ok {
			return soa
		}
	}

	return nil
}
