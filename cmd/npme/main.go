// Command npme is a reverse proxy manager.
package main

import (
	"crypto/rand"
	"fmt"
	"io"
	"math/big"
	"os"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/api"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/version"
)

const (
	keyAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	keyLength   = 48
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "genkey":
		if err := genkey(os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "genkey:", err)
			os.Exit(1)
		}
	case "version":
		fmt.Printf("npme %s (%s)\n", version.Version, version.Commit)
	case "openapi":
		_, h := api.New(api.Deps{})
		b, err := api.OpenAPIYAML(h)
		if err != nil {
			fmt.Fprintln(os.Stderr, "openapi:", err)
			os.Exit(1)
		}
		_, _ = os.Stdout.Write(b)
	case "serve", "healthcheck":
		fmt.Fprintf(os.Stderr, "npme %s: not implemented yet\n", os.Args[1])
		os.Exit(2)
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: npme <serve|genkey|openapi|healthcheck|version>")
}

// genkey writes a random master key of keyLength characters from [A-Za-z0-9] plus a newline.
func genkey(w io.Writer) error {
	max := big.NewInt(int64(len(keyAlphabet)))
	key := make([]byte, keyLength)
	for i := range key {
		n, err := rand.Int(rand.Reader, max) // uniform, no modulo bias
		if err != nil {
			return err
		}
		key[i] = keyAlphabet[n.Int64()]
	}
	_, err := fmt.Fprintf(w, "%s\n", key)
	return err
}
