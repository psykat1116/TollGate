// Command tollgate is a web application firewall (WAF) that sits in front of one
// origin application.
//
// Usage:
//
//	tollgate --origin <url> [--detector <url>] [--policy <path>] [--listen <addr>]
package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"

	"tollgate/internal/detector"
	"tollgate/internal/policy"
	"tollgate/internal/proxy"
)

func main() {
	listenFlag := flag.String("listen", ":8080", "Address the firewall listens on")
	originFlag := flag.String("origin", "", "Origin web application URL")
	detectorFlag := flag.String("detector", "", "ML detector URL (optional)")
	policyFlag := flag.String("policy", "", "Policy JSON file path (optional; default: block mode, no rules)")
	flag.Parse()

	pol, err := policy.Load(*policyFlag)
	if err != nil {
		fail("invalid --policy %q: %v", *policyFlag, err)
	}

	var p *proxy.Proxy
	if *originFlag != "" {
		origin, err := url.Parse(*originFlag)
		if err != nil || origin.Host == "" {
			fail("invalid --origin %q: %v", *originFlag, err)
		}

		p = proxy.New(origin, pol, detector.New(*detectorFlag))
	}

	log.Printf("tollgate listening on %s (origin=%q detector=%q policy=%q mode=%s)",
		*listenFlag, *originFlag, *detectorFlag, *policyFlag, pol.Mode)
	if err := http.ListenAndServe(*listenFlag, proxy.NewHandler(p)); err != nil {
		fail("%v", err)
	}
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}
