// Command mockdetector runs a stand-in ML detector for the firewall.
//
// Usage:
//
//	mockdetector [--listen :8082] [--score N] [--fail] [--delay 300ms]
//
// Without flags it scores requests with a small keyword "model". Use --score
// to force a fixed score, --fail to answer 503, or --delay to answer slowly
// (anything over 200 ms makes the firewall treat the detector as unavailable).
package main

import (
	"flag"
	"log"
	"net/http"

	"tollgate/internal/mock/detector"
)

func main() {
	listen := flag.String("listen", ":8082", "Address to listen on")
	score := flag.Int("score", -1, "Always answer this score (0-100); -1 uses the keyword model")
	fail := flag.Bool("fail", false, "Answer HTTP 503 to every request")
	delay := flag.Duration("delay", 0, "Wait this long before answering")
	flag.Parse()

	b := detector.Behaviour{Fail: *fail, Delay: *delay}
	if *score >= 0 {
		b.FixedScore = score
	}

	log.Printf("mock detector listening on %s (score=%d fail=%v delay=%v)", *listen, *score, *fail, *delay)
	log.Fatal(http.ListenAndServe(*listen, detector.New(b)))
}
