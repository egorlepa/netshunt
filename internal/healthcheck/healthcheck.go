package healthcheck

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/egorlepa/netshunt/internal/blocklist"
	"github.com/egorlepa/netshunt/internal/config"
	"github.com/egorlepa/netshunt/internal/dns"
	"github.com/egorlepa/netshunt/internal/netfilter"
	"github.com/egorlepa/netshunt/internal/platform"
	"github.com/egorlepa/netshunt/internal/routing"
	"github.com/egorlepa/netshunt/internal/service"
	"github.com/egorlepa/netshunt/internal/shunt"
)

// Result represents a single health check outcome.
type Result struct {
	Name   string
	Passed bool
	// Warn marks a failure as non-critical (e.g., the inactive backup proxy
	// being unreachable shouldn't fail the overall healthcheck).
	Warn   bool
	Detail string
	// Duration is how long the check took; set by Check.Execute.
	Duration time.Duration
}

// Check is a single named health check that can be run on demand. Exposing the
// checks as descriptors (rather than only running them all at once) lets the web
// UI render placeholders immediately and fill each result in as it completes.
type Check struct {
	Name string
	Run  func(ctx context.Context) Result
	// Connectivity marks the proxy connectivity checks: they insert and
	// remove a nat OUTPUT rule and send real requests through the proxy, so
	// the daemon's periodic background run leaves them out.
	Connectivity bool
}

// Execute runs the check and records how long it took in the result.
func (c Check) Execute(ctx context.Context) Result {
	start := time.Now()
	r := c.Run(ctx)
	r.Duration = time.Since(start)
	return r
}

// RunAll runs checks concurrently (each check is independent; the
// connectivity checks isolate themselves by fwmark) and returns the
// results in check order, with durations.
func RunAll(ctx context.Context, checks []Check) []Result {
	results := make([]Result, len(checks))
	var wg sync.WaitGroup
	for i, c := range checks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = c.Execute(ctx)
		}()
	}
	wg.Wait()
	return results
}

// Checks returns the ordered list of health checks without running them. The
// Name matches the Name the check's Result will carry, so placeholders and
// final rows stay consistent.
func Checks(cfg *config.Config, shunts *shunt.Store) []Check {
	var checks []Check
	add := func(name string, fn func(ctx context.Context) Result) {
		checks = append(checks, Check{Name: name, Run: fn})
	}

	// 1. DoH upstreams, each queried directly.
	add("dns upstreams", func(ctx context.Context) Result {
		return checkDNSUpstreams(ctx, dns.ConfigUpstreams(cfg.DNS), func(ctx context.Context, u dns.Upstream) (time.Duration, error) {
			return dns.ProbeUpstream(ctx, u)
		})
	})
	// 2. Daemon
	add(service.Daemon.Name, func(ctx context.Context) Result { return checkService(ctx, service.Daemon) })
	// 3. DNS forwarder
	add("dns forwarder", func(ctx context.Context) Result { return checkForwarder(ctx, cfg) })
	// 4. Transparent proxy listening (primary + optional backup)
	for _, t := range proxyTargets(cfg) {
		t := t
		add(fmt.Sprintf("proxy %s%s", t.label, activeSuffix(t.active)),
			func(ctx context.Context) Result { return checkProxy(t.label, t.port, t.active) })
	}
	// 5. Proxy connectivity (route a test request through the proxy via OUTPUT redirect)
	for _, t := range proxyTargets(cfg) {
		t := t
		checks = append(checks, Check{
			Name:         fmt.Sprintf("proxy %s connectivity%s", t.label, activeSuffix(t.active)),
			Run:          func(ctx context.Context) Result { return checkProxyConnectivity(ctx, cfg, t.label, t.port, t.active) },
			Connectivity: true,
		})
	}
	// 6. IPSet v4
	add("ipset", func(ctx context.Context) Result { return checkIPSet4(ctx, cfg) })
	// 7. IPTables v4
	add("iptables", func(ctx context.Context) Result { return checkIPTables4(ctx, cfg, platform.DefaultRunner) })
	// 10. Shunts
	add("shunts", func(ctx context.Context) Result { return checkShunts(shunts) })
	// 11. Blocklist freshness
	add("blocklist", func(ctx context.Context) Result { return checkBlocklist(cfg) })

	return checks
}

// RunChecks performs all health checks sequentially and returns the results.
func RunChecks(ctx context.Context, cfg *config.Config, shunts *shunt.Store) []Result {
	checks := Checks(cfg, shunts)
	results := make([]Result, 0, len(checks))
	for _, c := range checks {
		results = append(results, c.Execute(ctx))
	}
	return results
}

func activeSuffix(active bool) string {
	if active {
		return " (active)"
	}
	return ""
}

func checkService(ctx context.Context, svc service.Service) Result {
	r := Result{Name: svc.Name}
	if !svc.IsInstalled() {
		r.Detail = "not installed"
		return r
	}
	if !svc.IsRunning(ctx) {
		r.Detail = "stopped"
		return r
	}
	r.Passed = true
	r.Detail = "running"
	return r
}

// proxyTargets returns the proxy ports to probe with display labels.
// The currently active port is marked as active=true.
func proxyTargets(cfg *config.Config) []struct {
	label  string
	port   int
	active bool
} {
	active := cfg.Routing.ActivePort()
	targets := []struct {
		label  string
		port   int
		active bool
	}{
		{"primary", cfg.Routing.LocalPort, cfg.Routing.LocalPort == active},
	}
	if cfg.Routing.BackupPort > 0 {
		targets = append(targets, struct {
			label  string
			port   int
			active bool
		}{"backup", cfg.Routing.BackupPort, cfg.Routing.BackupPort == active})
	}
	return targets
}

func checkProxy(label string, port int, active bool) Result {
	r := Result{Name: fmt.Sprintf("proxy %s%s", label, activeSuffix(active))}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		r.Detail = fmt.Sprintf("nothing listening on %s", addr)
		r.Warn = !active
		return r
	}
	_ = conn.Close()
	r.Passed = true
	r.Detail = fmt.Sprintf("listening on %s", addr)
	return r
}

// connectivityProbes are well-known HTTP (port 80) captive-portal endpoints that
// return a small fixed response. Each connectivity check fans a request out to
// all of them through the proxy: a single probe to one host is too flaky to
// distinguish "proxy is down" from "that one host hiccuped", so we report the
// success ratio instead and flag partial failures as instability.
var connectivityProbes = []struct {
	name string
	host string
	path string
	want int
}{
	{"gstatic", "connectivitycheck.gstatic.com", "/generate_204", 204},
	{"google", "www.google.com", "/generate_204", 204},
	{"cloudflare", "cp.cloudflare.com", "/generate_204", 204},
	{"firefox", "detectportal.firefox.com", "/success.txt", 200},
	{"msft", "www.msftconnecttest.com", "/connecttest.txt", 200},
}

// connectivityMarkBase namespaces the fwmark applied to connectivity-check
// sockets. It is well clear of the TPROXY fwmark (0x1), so check traffic never
// matches the transparent-proxy policy route.
const connectivityMarkBase = 0x6e730000 // "ns"

// connectivityMarkMask selects the namespace bits of connectivityMarkBase.
const connectivityMarkMask = 0xffff0000

var connectivityMarkSeq atomic.Uint32

// RemoveStaleConnectivityRules deletes connectivity-check REDIRECT rules left in
// nat OUTPUT by a previous process (a check killed mid-flight). Run it at daemon
// startup, before any check can add its own rule.
func RemoveStaleConnectivityRules(ctx context.Context) (int, error) {
	ipt := netfilter.NewIPTables()
	rules, err := ipt.ListRules(ctx, "nat", "OUTPUT")
	if err != nil {
		return 0, err
	}
	removed := 0
	for _, rule := range rules {
		if !isConnectivityRule(rule) {
			continue
		}
		if err := ipt.DeleteRule(ctx, "nat", append([]string{"OUTPUT"}, rule...)...); err != nil {
			return removed, err
		}
		removed++
	}
	return removed, nil
}

// isConnectivityRule reports whether an `iptables -S` rule spec matches a mark
// in the connectivity-check namespace.
func isConnectivityRule(rule []string) bool {
	for i := 0; i+1 < len(rule); i++ {
		if rule[i] != "--mark" {
			continue
		}
		v, _, _ := strings.Cut(rule[i+1], "/")
		mark, err := strconv.ParseUint(v, 0, 32)
		return err == nil && mark&connectivityMarkMask == connectivityMarkBase
	}
	return false
}

// nextConnectivityMark returns a process-unique fwmark for a connectivity check.
// Matching the REDIRECT rule on this mark (rather than the destination) keeps
// concurrent primary/backup checks fully isolated: each check only redirects its
// own marked sockets, so the checks no longer race over a shared OUTPUT rule and
// can run in parallel without affecting each other or normal routing.
func nextConnectivityMark() int {
	return connectivityMarkBase | int(connectivityMarkSeq.Add(1)&0xffff)
}

// markDialer returns a dialer that tags every connection it opens with fwmark.
func markDialer(mark int, timeout time.Duration) *net.Dialer {
	return &net.Dialer{
		Timeout: timeout,
		Control: func(_, _ string, c syscall.RawConn) error {
			var serr error
			if err := c.Control(func(fd uintptr) {
				serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, mark)
			}); err != nil {
				return err
			}
			return serr
		},
	}
}

func checkProxyConnectivity(ctx context.Context, cfg *config.Config, label string, proxyPort int, active bool) Result {
	r := Result{Name: fmt.Sprintf("proxy %s connectivity%s", label, activeSuffix(active))}
	port := fmt.Sprintf("%d", proxyPort)
	mark := nextConnectivityMark()

	// Redirect only this check's marked tcp/80 sockets to the proxy so it sees
	// SO_ORIGINAL_DST. Matching on fwmark keeps concurrent checks isolated.
	ipt := netfilter.NewIPTables()
	rule := []string{
		"OUTPUT", "-p", "tcp", "--dport", "80",
		"-m", "mark", "--mark", fmt.Sprintf("%#x", mark),
		"-j", "REDIRECT", "--to-port", port,
	}
	if err := ipt.AppendRule(ctx, "nat", rule...); err != nil {
		r.Detail = fmt.Sprintf("cannot add test rule: %v", err)
		r.Warn = !active
		return r
	}
	// Delete even when the request is gone: a closed diagnostics tab cancels
	// ctx, and with a unique mark per check every skipped delete leaks a rule.
	defer func() { _ = ipt.DeleteRule(context.WithoutCancel(ctx), "nat", rule...) }()

	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext:       markDialer(mark, 5*time.Second).DialContext,
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	// Resolve probe hosts via the netshunt forwarder directly: /etc/resolv.conf
	// has no nameserver, so the Go stub resolver falls back to [::1]:53 (refused)
	// and happy-eyeballs IPv6, which is exactly the flakiness we want to avoid.
	// Dialing the resolved IPv4 literal (Host header preserved) keeps the test
	// purely IPv4 and isolates it from system DNS quirks.
	resolver := dns.NewResolver(cfg.DNS.ListenAddr)

	// Probe every endpoint in parallel; all share the marked redirect.
	oks := make([]bool, len(connectivityProbes))
	errs := make([]string, len(connectivityProbes))
	var wg sync.WaitGroup
	for i, p := range connectivityProbes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Resolve with one retry to ride over transient forwarder blips so a
			// DNS hiccup isn't misreported as a proxy failure.
			var ips []net.IP
			var err error
			for attempt := 0; attempt < 3; attempt++ {
				if attempt > 0 {
					time.Sleep(250 * time.Millisecond)
				}
				ips, err = resolver.Resolve(ctx, p.host)
				if err == nil && len(ips) > 0 {
					break
				}
			}
			if err != nil || len(ips) == 0 {
				if err != nil {
					errs[i] = "resolve: " + err.Error()
				} else {
					errs[i] = "resolve: no A records"
				}
				return
			}
			url := fmt.Sprintf("http://%s%s", ips[0].String(), p.path)
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
			req.Host = p.host
			resp, err := client.Do(req)
			if err != nil {
				errs[i] = err.Error()
				return
			}
			_ = resp.Body.Close()
			oks[i] = resp.StatusCode == p.want
			if !oks[i] {
				errs[i] = fmt.Sprintf("HTTP %d", resp.StatusCode)
			}
		}()
	}
	wg.Wait()

	ok := 0
	var failed []string
	for i, p := range connectivityProbes {
		if oks[i] {
			ok++
		} else {
			failed = append(failed, p.name)
		}
	}
	total := len(connectivityProbes)

	switch ok {
	case total:
		r.Passed = true
		r.Detail = fmt.Sprintf("%d/%d via proxy", ok, total)
	case 0:
		r.Detail = fmt.Sprintf("0/%d reachable via proxy (%s: %s)", total, connectivityProbes[0].name, errs[0])
		r.Warn = !active
	default:
		// Partial success: the proxy works but is unstable - flag it.
		r.Warn = true
		r.Detail = fmt.Sprintf("%d/%d via proxy (flaky: %s)", ok, total, strings.Join(failed, ", "))
	}
	return r
}

func checkIPSet4(ctx context.Context, cfg *config.Config) Result {
	r := Result{Name: "ipset"}
	// Runs inside the daemon too (web diagnostics): release the socket.
	ipset := netfilter.NewIPSet(cfg.IPSet.TableName)
	defer ipset.Close()
	count, err := ipset.Count(ctx)
	if err != nil {
		r.Detail = fmt.Sprintf("table %q: %v", cfg.IPSet.TableName, err)
		return r
	}
	r.Passed = true
	r.Detail = fmt.Sprintf("%d entries in %s", count, cfg.IPSet.TableName)
	return r
}

// checkIPTables4 lists every rule Mode.Reconcile installs that is missing.
// The UDP side (TPROXY rule, mangle jumps, policy route) and the kill switch
// are required, not optional: without them shunted traffic could go direct.
func checkIPTables4(ctx context.Context, cfg *config.Config, run platform.Runner) Result {
	r := Result{Name: "iptables"}
	ipt := &netfilter.IPTables{Runner: run}

	port := fmt.Sprintf("%d", cfg.Routing.ActivePort())
	ipsetName := cfg.IPSet.TableName
	ifaces := cfg.Network.InterceptInterfaces()

	var missing []string

	if exists, _ := ipt.ChainExists(ctx, "nat", "NSHUNT"); !exists {
		missing = append(missing, "NSHUNT chain")
	}

	if !ipt.RuleExists(ctx, "nat", "NSHUNT", "-p", "tcp",
		"-m", "set", "--match-set", ipsetName, "dst",
		"-j", "REDIRECT", "--to-port", port) {
		missing = append(missing, "tcp redirect")
	}

	// jumps checks one PREROUTING jump per intercepted interface (or the
	// unconditional one when there are none).
	jumps := func(table, chain, label string) {
		if len(ifaces) == 0 {
			if !ipt.RuleExists(ctx, table, "PREROUTING", "-j", chain) {
				missing = append(missing, label)
			}
			return
		}
		for _, iface := range ifaces {
			if !ipt.RuleExists(ctx, table, "PREROUTING", "-i", iface, "-j", chain) {
				missing = append(missing, label+" ("+iface+")")
			}
		}
	}
	jumps("nat", "NSHUNT", "prerouting jump")

	for _, iface := range cfg.Network.DNSInterfaces() {
		if !ipt.RuleExists(ctx, "nat", routing.DNSRedirectRule(iface, "udp")...) {
			missing = append(missing, "dns redirect ("+iface+")")
		}
	}

	// UDP: mangle TPROXY rules.
	if exists, _ := ipt.ChainExists(ctx, "mangle", "NSHUNT_UDP"); !exists {
		missing = append(missing, "NSHUNT_UDP chain")
	} else if !ipt.RuleExists(ctx, "mangle", "NSHUNT_UDP", "-p", "udp",
		"-m", "set", "--match-set", ipsetName, "dst",
		"-j", "TPROXY", "--on-port", port, "--tproxy-mark", "0x1/0x1") {
		missing = append(missing, "udp tproxy")
	}
	jumps("mangle", "NSHUNT_UDP", "mangle prerouting jump")

	// Marked (DSCP) traffic: redirect, TPROXY and kill-switch drop per mark.
	for _, m := range cfg.Routing.DSCPMarks() {
		label := fmt.Sprintf(" (dscp %d)", m)
		if !ipt.RuleExists(ctx, "nat", append([]string{"NSHUNT"}, routing.DSCPRedirectRule(m, port)...)...) {
			missing = append(missing, "tcp redirect"+label)
		}
		if !ipt.RuleExists(ctx, "mangle", append([]string{"NSHUNT_UDP"}, routing.DSCPTproxyRule(m, port)...)...) {
			missing = append(missing, "udp tproxy"+label)
		}
		if !ipt.RuleExists(ctx, "filter", append([]string{routing.KillSwitchChain}, routing.DSCPDropRule(m)...)...) {
			missing = append(missing, "kill switch drop"+label)
		}
	}

	// Kill switch: its DROP rule, and the jump as FORWARD rule 1 (a jump
	// further down lets NDM's ACCEPTs leak shunted traffic).
	if exists, _ := ipt.ChainExists(ctx, "filter", routing.KillSwitchChain); !exists {
		missing = append(missing, routing.KillSwitchChain+" chain")
	} else if !ipt.RuleExists(ctx, "filter", routing.KillSwitchChain,
		"-m", "set", "--match-set", ipsetName, "dst", "-j", "DROP") {
		missing = append(missing, "kill switch drop")
	}
	if fwd, err := ipt.ListRules(ctx, "filter", "FORWARD"); err != nil || len(fwd) == 0 ||
		strings.Join(fwd[0], " ") != "-j "+routing.KillSwitchChain {
		missing = append(missing, "kill switch jump (FORWARD rule 1)")
	}
	if !routing.TproxyRoutePresent(ctx, run) {
		missing = append(missing, "tproxy policy route")
	}

	if len(missing) == 0 {
		r.Passed = true
		r.Detail = "all rules present"
	} else {
		r.Detail = fmt.Sprintf("missing: %s", strings.Join(missing, ", "))
	}
	return r
}

func checkForwarder(ctx context.Context, cfg *config.Config) Result {
	r := Result{Name: "dns forwarder"}
	resolver := dns.NewResolver(cfg.DNS.ListenAddr)
	_, err := resolver.ResolveToStrings(ctx, "example.com")
	if err != nil {
		r.Detail = fmt.Sprintf("not responding on %s", cfg.DNS.ListenAddr)
		return r
	}
	r.Passed = true
	r.Detail = fmt.Sprintf("responding on %s", cfg.DNS.ListenAddr)
	return r
}

// upstreamProbe queries one upstream; dns.ProbeUpstream in production.
type upstreamProbe func(ctx context.Context, u dns.Upstream) (time.Duration, error)

// checkDNSUpstreams probes every upstream concurrently: all answering
// passes, some answering warns, none answering fails.
func checkDNSUpstreams(ctx context.Context, ups []dns.Upstream, probe upstreamProbe) Result {
	r := Result{Name: "dns upstreams"}
	type outcome struct {
		rtt time.Duration
		err error
	}
	outcomes := make([]outcome, len(ups))
	var wg sync.WaitGroup
	for i, u := range ups {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rtt, err := probe(ctx, u)
			outcomes[i] = outcome{rtt, err}
		}()
	}
	wg.Wait()

	ok := 0
	parts := make([]string, len(ups))
	for i, o := range outcomes {
		if o.err != nil {
			parts[i] = fmt.Sprintf("%s: %v", ups[i].SNI, o.err)
			continue
		}
		ok++
		parts[i] = fmt.Sprintf("%s %dms", ups[i].SNI, o.rtt.Milliseconds())
	}
	r.Detail = fmt.Sprintf("%d/%d answering: %s", ok, len(ups), strings.Join(parts, ", "))
	switch {
	case len(ups) > 0 && ok == len(ups):
		r.Passed = true
	case ok > 0:
		r.Warn = true
	}
	return r
}

// checkShunts counts the enabled shunts and the entries they apply (geosite
// shunts expanded). Enabled geosite shunts without data (database missing,
// category not in it) are a warning naming them: they route nothing.
// Read-only.
func checkShunts(shunts *shunt.Store) Result {
	r := Result{Name: "shunts"}
	_, enabled, entries, err := shunts.Counts()
	if err != nil {
		r.Detail = err.Error()
		return r
	}

	if enabled == 0 {
		r.Detail = "no enabled shunts"
		return r
	}

	r.Detail = fmt.Sprintf("%d enabled, %d entries", enabled, entries)
	missing, err := shunts.GeositeMissing()
	if err != nil {
		r.Detail += "; " + err.Error()
		r.Warn = true
		return r
	}
	if len(missing) > 0 {
		reason := "category not in database"
		if _, err := os.Stat(platform.GeositeFile); err != nil {
			reason = "database not downloaded"
		}
		names := make([]string, len(missing))
		for i, sh := range missing {
			names[i] = sh.Name + " (" + sh.Source + ")"
		}
		r.Warn = true
		r.Detail += fmt.Sprintf("; geosite shunts without data, %s: %s", reason, strings.Join(names, ", "))
		return r
	}
	r.Passed = true
	return r
}

// checkBlocklist reports enabled sources that failed to update or went stale.
// A stale blocklist still blocks, so this is a warning, not a failure.
func checkBlocklist(cfg *config.Config) Result {
	r := Result{Name: "blocklist"}
	if !cfg.Blocklist.Enabled {
		r.Passed = true
		r.Detail = "disabled"
		return r
	}
	states, err := blocklist.ReadStates(platform.BlocklistFile)
	if err != nil {
		r.Detail = err.Error()
		r.Warn = true
		return r
	}

	now := time.Now()
	enabled := 0
	var problems []string
	for _, st := range states {
		if !st.Enabled || blocklist.PresetByID(st.ID) == nil {
			continue
		}
		enabled++
		if p := st.Problem(now); p != "" {
			problems = append(problems, st.ID+": "+p)
		}
	}

	switch {
	case len(problems) > 0:
		r.Warn = true
		r.Detail = strings.Join(problems, "; ")
	case enabled == 0:
		r.Warn = true
		r.Detail = "enabled, but no sources selected"
	default:
		r.Passed = true
		r.Detail = fmt.Sprintf("%d source(s) up to date", enabled)
	}
	return r
}
