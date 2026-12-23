// Command mockorigin runs the deliberately vulnerable demo application that
// the firewall protects. See internal/mock/origin for its routes.
//
// Usage:
//
//	mockorigin [--listen :8081]
package main

import (
	"flag"
	"log"
	"net/http"

	"tollgate/internal/mock/origin"
)

func main() {
	listen := flag.String("listen", ":8081", "Address to listen on")
	flag.Parse()

	log.Printf("mock origin listening on %s", *listen)
	log.Fatal(http.ListenAndServe(*listen, origin.New()))
}
