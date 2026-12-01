package proxy

import (
	"math/rand"
	"strings"
	"sync"
)

var encodedCloudflareDomains = []string{
	"virkgj.com", "vmmzovy.com", "mkuosckvso.com", "zaewayzmplad.com",
	"twdmbzcm.com", "awzwsldi.com", "clngqrflngqin.com", "tjacxbqtj.com",
	"bxaxtxmrw.com", "dmohrsgmohcrwb.com", "vwbmtmoi.com", "khgrre.com",
	"ulihssf.com", "tmhqsdqmfpmk.com", "xwuwoqbm.com", "orgcnunpj.com",
	"zhkuldz.com", "zypoljnslxa.com", "efabnxaowuzs.com", "zaftuzsftqdq.com",
}

type domainPool struct {
	mu      sync.Mutex
	domains []string
	active  map[int]string
}

func newDomainPool() *domainPool {
	domains := make([]string, 0, len(encodedCloudflareDomains))
	for _, domain := range encodedCloudflareDomains {
		domains = append(domains, decodeCloudflareDomain(domain))
	}
	return &domainPool{domains: domains, active: make(map[int]string)}
}

func decodeCloudflareDomain(domain string) string {
	if !strings.HasSuffix(domain, ".com") {
		return domain
	}
	prefix := []rune(strings.TrimSuffix(domain, ".com"))
	shift := 0
	for _, char := range prefix {
		if char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' {
			shift++
		}
	}
	for i, char := range prefix {
		base := rune(0)
		if char >= 'a' && char <= 'z' {
			base = 'a'
		} else if char >= 'A' && char <= 'Z' {
			base = 'A'
		}
		if base != 0 {
			prefix[i] = base + (char-base-rune(shift)+26*32)%26
		}
	}
	return string(prefix) + ".co.uk"
}

func (p *domainPool) forDC(dc int) []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	result := append([]string(nil), p.domains...)
	rand.Shuffle(len(result), func(i, j int) {
		result[i], result[j] = result[j], result[i]
	})
	if active := p.active[dc]; active != "" {
		for i, domain := range result {
			if domain == active {
				result[0], result[i] = result[i], result[0]
				break
			}
		}
	}
	return result
}

func (p *domainPool) markActive(dc int, domain string) {
	p.mu.Lock()
	p.active[dc] = domain
	p.mu.Unlock()
}
