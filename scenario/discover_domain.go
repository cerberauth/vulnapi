package scenario

import (
	"context"
	"crypto/rand"
	"errors"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/vulnapi/internal/operation"
	"github.com/cerberauth/vulnapi/internal/request"
	"github.com/cerberauth/vulnapi/scan"
	discoverablegraphql "github.com/cerberauth/vulnapi/scan/discover/discoverable_graphql"
	discoverableopenapi "github.com/cerberauth/vulnapi/scan/discover/discoverable_openapi"
	"github.com/cerberauth/vulnapi/scan/discover/fingerprint"
)

var commonHostnames = []string{"www", "api", "graphql", "graph", "app", "auth", "login", "oauth", "admin", "dashboard", "dev", "staging", "test", "stage", "prod", "production", "uat", "qa", "sandbox", "old", "demo", "blog", "forum", "community", "calendar", "contacts", "chat", "support", "help", "docs"}

type lookupFunc func(host string) ([]net.IP, error)

// wildcardAddresses returns the addresses a name which cannot exist resolves
// to, empty unless the domain has a wildcard record. It asks twice, as such a
// record may answer with different addresses of a pool.
func wildcardAddresses(domain string, lookup lookupFunc) map[string]bool {
	addresses := map[string]bool{}
	for range 2 {
		ips, err := lookup("vulnapi-" + strings.ToLower(rand.Text()) + "." + domain)
		if err != nil {
			continue
		}
		for _, ip := range ips {
			addresses[ip.String()] = true
		}
	}
	return addresses
}

// isWildcardAnswer reports whether ips are only the ones of the wildcard
// record, so that the name does not tell of a host of its own.
func isWildcardAnswer(ips []net.IP, wildcard map[string]bool) bool {
	return len(wildcard) > 0 && !slices.ContainsFunc(ips, func(ip net.IP) bool { return !wildcard[ip.String()] })
}

func searchByCommonHostnames(domain string, lookup lookupFunc) []string {
	wildcard := wildcardAddresses(domain, lookup)
	subdomains := []string{}
	var mu sync.Mutex
	var wg sync.WaitGroup

	for _, hostname := range commonHostnames {
		wg.Add(1)
		go func(hostname string) {
			defer wg.Done()
			subdomain := hostname + "." + domain
			ips, err := lookup(subdomain)
			if err != nil || isWildcardAnswer(ips, wildcard) {
				return
			}

			mu.Lock()
			subdomains = append(subdomains, subdomain)
			mu.Unlock()
		}(hostname)
	}

	wg.Wait()
	return subdomains
}

func searchByLookupIP(rootDomain string) ([]string, error) {
	subdomains := []string{}
	var mu sync.Mutex
	var wg sync.WaitGroup

	ips, err := net.LookupIP(rootDomain)
	if err != nil {
		return subdomains, err
	}

	for _, ip := range ips {
		wg.Add(1)
		go func(ip net.IP) {
			defer wg.Done()
			hosts, err := net.LookupAddr(ip.String())
			if err != nil {
				return
			}

			for _, host := range hosts {
				if len(host) == 0 {
					continue
				}
				subdomain := host[:len(host)-1] // Remove the trailing dot

				mu.Lock()
				subdomains = append(subdomains, subdomain)
				mu.Unlock()
			}
		}(ip)
	}

	wg.Wait()
	return subdomains, nil
}

// isInScope reports whether host is rootDomain or one of its subdomains.
// Reverse DNS often returns hosting provider or CDN names that belong to
// third parties and must not be scanned.
func isInScope(host string, rootDomain string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	rootDomain = strings.TrimSuffix(strings.ToLower(rootDomain), ".")
	return host == rootDomain || strings.HasSuffix(host, "."+rootDomain)
}

// filterFQDNs keeps the in-scope hosts of fqdns, lowercased and without
// duplicates, in their original order.
func filterFQDNs(fqdns []string, rootDomain string) []string {
	seen := map[string]struct{}{}
	filtered := []string{}
	for _, fqdn := range fqdns {
		fqdn = strings.TrimSuffix(strings.ToLower(fqdn), ".")
		if _, ok := seen[fqdn]; ok || !isInScope(fqdn, rootDomain) {
			continue
		}
		seen[fqdn] = struct{}{}
		filtered = append(filtered, fqdn)
	}
	return filtered
}

func getAllFQDNs(domain string) []string {
	fqdns := []string{domain}

	subdomains := searchByCommonHostnames(domain, net.LookupIP)
	slices.Sort(subdomains)
	fqdns = append(fqdns, subdomains...)

	for _, subdomain := range subdomains {
		subdomains, err := searchByLookupIP(subdomain)
		if err != nil {
			continue
		}

		slices.Sort(subdomains)
		fqdns = append(fqdns, subdomains...)
	}

	return filterFQDNs(fqdns, domain)
}

func testFqdnReachable(ctx context.Context, fqdn string, client *request.Client) (*operation.Operation, error) {
	op, err := operation.NewOperation(http.MethodGet, "https://"+fqdn, nil, client)
	if err != nil {
		return nil, err
	}

	if err := op.IsReachable(ctx); err == nil {
		return op, nil
	}

	op, err = operation.NewOperation(http.MethodGet, "http://"+fqdn, nil, client)
	if err != nil {
		return nil, err
	}

	if err := op.IsReachable(ctx); err == nil {
		return op, nil
	}

	return nil, nil
}

func NewDiscoverDomainsScan(ctx context.Context, engine *harnessx.Engine, rootDomain string, client *request.Client, opts *scan.ScanOptions) ([]*scan.Scan, error) {
	if client == nil {
		client = request.NewClient(request.NewClientOptions{})
	}

	if opts != nil && opts.DryRun {
		// finding subdomains takes requests: only the domain itself is planned
		op, err := operation.NewOperation(http.MethodGet, "https://"+rootDomain, nil, client)
		if err != nil {
			return nil, err
		}
		domainScan, err := newDomainScan(engine, op, opts)
		if err != nil {
			return nil, err
		}
		return []*scan.Scan{domainScan}, nil
	}

	domains := getAllFQDNs(rootDomain)
	if len(domains) == 0 {
		return nil, errors.New("no subdomains found")
	}

	domainsScan := []*scan.Scan{}
	for _, domain := range domains {
		if op, err := testFqdnReachable(ctx, domain, client); op != nil && err == nil {
			domainScan, err := newDomainScan(engine, op, opts)
			if err != nil {
				return nil, err
			}
			domainsScan = append(domainsScan, domainScan)
		}
	}

	return domainsScan, nil
}

func newDomainScan(engine *harnessx.Engine, op *operation.Operation, opts *scan.ScanOptions) (*scan.Scan, error) {
	domainScan, err := scan.NewScan(engine, operation.Operations{op}, opts)
	if err != nil {
		return nil, err
	}
	domainScan.AddCheck(fingerprint.Check)
	domainScan.AddCheck(discoverableopenapi.Check)
	domainScan.AddCheck(discoverablegraphql.Check)
	return domainScan, nil
}
