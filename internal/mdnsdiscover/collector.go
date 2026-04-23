package mdnsdiscover

import (
	"context"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"mdnsmap/internal/portrange"

	"github.com/grandcat/zeroconf"
)

type Collector struct {
	cidr   netip.Prefix
	ports  portrange.Range
	domain string
	ifaces []net.Interface

	mu sync.Mutex

	// Set of discovered service types.
	ptrTypes map[string]struct{}

	// De-dup by stable key.
	byKey map[string]ServiceAsset

	OnObservation func(Observation)
}

type Option func(*Collector)

func WithIfaces(ifaces []net.Interface) Option {
	return func(c *Collector) {
		// Copy to avoid caller mutation.
		if len(ifaces) == 0 {
			c.ifaces = nil
			return
		}
		c.ifaces = append([]net.Interface(nil), ifaces...)
	}
}

func NewCollector(cidr netip.Prefix, ports portrange.Range, opts ...Option) *Collector {
	c := &Collector{
		cidr:     cidr,
		ports:    ports,
		domain:   "local.",
		ptrTypes: map[string]struct{}{},
		byKey:    map[string]ServiceAsset{},
	}
	for _, o := range opts {
		if o != nil {
			o(c)
		}
	}
	return c
}

func (c *Collector) Run(ctx context.Context) error {
	var resolverOpts []zeroconf.ClientOption
	if len(c.ifaces) > 0 {
		resolverOpts = append(resolverOpts, zeroconf.SelectIfaces(c.ifaces))
	}
	resolver, err := zeroconf.NewResolver(resolverOpts...)
	if err != nil {
		return err
	}

	// Step 1: discover service types via _services._dns-sd._udp.local.
	ptrEntries := make(chan *zeroconf.ServiceEntry, 64)
	go func() {
		for entry := range ptrEntries {
			t := normalizeServiceTypeFromPTR(entry)
			if t == "" {
				continue
			}
			c.mu.Lock()
			_, exists := c.ptrTypes[t]
			if !exists {
				c.ptrTypes[t] = struct{}{}
			}
			c.mu.Unlock()
		}
	}()

	if err := resolver.Browse(ctx, "_services._dns-sd._udp", c.domain, ptrEntries); err != nil {
		return err
	}

	// Step 2: periodically start browsing newly discovered types until ctx ends.
	seen := map[string]struct{}{}
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()

	var wg sync.WaitGroup
	for {
		select {
		case <-ctx.Done():
			// Stop launching new browses; wait briefly for inflight callbacks.
			wg.Wait()
			return nil
		case <-ticker.C:
			types := c.snapshotPTRTypes()
			for _, t := range types {
				if _, ok := seen[t]; ok {
					continue
				}
				seen[t] = struct{}{}

				wg.Add(1)
				go func(service string) {
					defer wg.Done()
					c.browseService(ctx, resolver, service)
				}(t)
			}
		}
	}
}

func (c *Collector) Ingest(obs Observation) {
	// Apply same filters as live mode.
	if obs.Domain == "" {
		obs.Domain = c.domain
	}
	if !c.ports.Contains(obs.Port) {
		return
	}
	if !c.matchesCIDR(obs) {
		return
	}
	c.storeObservation(obs)
}

func (c *Collector) Report() Report {
	c.mu.Lock()
	defer c.mu.Unlock()

	services := make([]ServiceAsset, 0, len(c.byKey))
	for _, v := range c.byKey {
		services = append(services, v)
	}
	sort.Slice(services, func(i, j int) bool {
		if services[i].Port != services[j].Port {
			return services[i].Port < services[j].Port
		}
		if services[i].Proto != services[j].Proto {
			return services[i].Proto < services[j].Proto
		}
		if services[i].ServiceName != services[j].ServiceName {
			return services[i].ServiceName < services[j].ServiceName
		}
		if services[i].Hostname != services[j].Hostname {
			return services[i].Hostname < services[j].Hostname
		}
		return services[i].Name < services[j].Name
	})

	ptr := make([]string, 0, len(c.ptrTypes))
	for t := range c.ptrTypes {
		ptr = append(ptr, t+".local")
	}
	sort.Strings(ptr)

	return Report{Services: services, AnswersPTR: ptr}
}

func (c *Collector) snapshotPTRTypes() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, 0, len(c.ptrTypes))
	for t := range c.ptrTypes {
		out = append(out, t)
	}
	return out
}

func (c *Collector) browseService(ctx context.Context, resolver *zeroconf.Resolver, service string) {
	entries := make(chan *zeroconf.ServiceEntry, 64)
	go func() {
		for entry := range entries {
			obs := observationFromEntry(service, c.domain, entry)
			if !c.ports.Contains(obs.Port) {
				continue
			}
			if !c.matchesCIDR(obs) {
				continue
			}

			if c.OnObservation != nil {
				c.OnObservation(obs)
			}
			c.storeObservation(obs)
		}
	}()

	_ = resolver.Browse(ctx, service, c.domain, entries)
}

func (c *Collector) matchesCIDR(obs Observation) bool {
	for _, a := range obs.IPv4 {
		if c.cidr.Contains(a) {
			return true
		}
	}
	// If CIDR is IPv4-only, we still allow IPv6 to be shown as extra info
	// as long as there is any IPv4 match. If there is only IPv6, treat as not match.
	return false
}

func (c *Collector) storeObservation(obs Observation) {
	asset := toAsset(obs)
	key := dedupKey(asset)

	c.mu.Lock()
	defer c.mu.Unlock()

	// Keep the richer banner if duplicates happen.
	prev, ok := c.byKey[key]
	if !ok || len(asset.Banner) > len(prev.Banner) || (prev.Hostname == "" && asset.Hostname != "") {
		c.byKey[key] = asset
	}

	// Track service types for AnswersPTR output.
	if s := strings.TrimSpace(obs.Service); s != "" {
		c.ptrTypes[s] = struct{}{}
	}
}

func dedupKey(a ServiceAsset) string {
	return strings.Join([]string{
		a.Proto,
		a.ServiceName,
		strconvI(a.Port),
		a.Hostname,
		a.Name,
		strings.Join(a.IPv4, ","),
	}, "|")
}

func strconvI(v int) string {
	// tiny helper to avoid fmt in hot path
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var b [32]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + (v % 10))
		v /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

func normalizeServiceTypeFromPTR(e *zeroconf.ServiceEntry) string {
	// For _services._dns-sd._udp, each instance is the service type, e.g. "_http._tcp".
	if e == nil {
		return ""
	}
	s := strings.TrimSpace(e.Instance)
	s = strings.TrimSuffix(s, ".")
	if s == "" {
		return ""
	}
	if !strings.Contains(s, "._tcp") && !strings.Contains(s, "._udp") {
		return ""
	}
	return s
}

func observationFromEntry(service, domain string, e *zeroconf.ServiceEntry) Observation {
	obs := Observation{
		ObservedAt: time.Now(),
		Service:    service,
		Domain:     domain,
	}
	if e == nil {
		return obs
	}
	obs.Instance = e.Instance
	obs.Hostname = strings.TrimSuffix(e.HostName, ".")
	obs.Port = e.Port
	obs.Text = append([]string(nil), e.Text...)
	// zeroconf's ServiceEntry provides AddrIPv4/AddrIPv6 as net.IP; convert to netip for dataset stability.
	for _, ip := range e.AddrIPv4 {
		if a, ok := netip.AddrFromSlice(ip); ok {
			obs.IPv4 = append(obs.IPv4, a.Unmap())
		}
	}
	for _, ip := range e.AddrIPv6 {
		if a, ok := netip.AddrFromSlice(ip); ok {
			obs.IPv6 = append(obs.IPv6, a)
		}
	}
	// TTL is not always available in zeroconf across platforms; keep optional.
	obs.TTL = int(e.TTL)
	return obs
}

func toAsset(obs Observation) ServiceAsset {
	name, proto := parseService(obs.Service)
	a := ServiceAsset{
		Port:        obs.Port,
		Proto:       proto,
		ServiceName: name,
		Name:        obs.Instance,
		Hostname:    obs.Hostname,
		TTL:         obs.TTL,
		Banner:      normalizeTXT(obs.Text),
	}
	for _, ip := range obs.IPv4 {
		a.IPv4 = append(a.IPv4, ip.String())
	}
	for _, ip := range obs.IPv6 {
		a.IPv6 = append(a.IPv6, ip.String())
	}
	sort.Strings(a.IPv4)
	sort.Strings(a.IPv6)
	return a
}

func parseService(s string) (serviceName, proto string) {
	s = strings.TrimSpace(strings.TrimSuffix(s, "."))
	// expected: _http._tcp
	parts := strings.Split(s, ".")
	if len(parts) >= 2 {
		serviceName = strings.TrimPrefix(parts[0], "_")
		proto = strings.TrimPrefix(parts[1], "_")
	}
	if proto != "tcp" && proto != "udp" {
		proto = "tcp"
	}
	if serviceName == "" {
		serviceName = strings.TrimPrefix(s, "_")
	}
	return
}

func normalizeTXT(txt []string) []string {
	out := make([]string, 0, len(txt))
	for _, t := range txt {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

