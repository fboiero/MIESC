// Verification helper for Cloudflare CIRCL's ML-DSA, driven by cap87.backends.
//
// Protocol: one request per line on stdin, five space-separated fields
//   <level> <public key hex> <message hex> <signature hex> <context hex>
// where an empty byte string is written as "-". One answer per line on
// stdout: "1" accepted, "0" rejected.
package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

func unhex(s string) ([]byte, bool) {
	if s == "-" {
		return []byte{}, true
	}
	b, err := hex.DecodeString(s)
	return b, err == nil
}

func verify(level string, pk, msg, sig, ctx []byte) bool {
	switch level {
	case "44":
		var k mldsa44.PublicKey
		if k.UnmarshalBinary(pk) != nil {
			return false
		}
		return mldsa44.Verify(&k, msg, ctx, sig)
	case "65":
		var k mldsa65.PublicKey
		if k.UnmarshalBinary(pk) != nil {
			return false
		}
		return mldsa65.Verify(&k, msg, ctx, sig)
	case "87":
		var k mldsa87.PublicKey
		if k.UnmarshalBinary(pk) != nil {
			return false
		}
		return mldsa87.Verify(&k, msg, ctx, sig)
	}
	return false
}

func main() {
	in := bufio.NewReaderSize(os.Stdin, 1<<16)
	out := bufio.NewWriter(os.Stdout)
	for {
		line, err := in.ReadString('\n')
		if line = strings.TrimSpace(line); line != "" {
			ok := false
			f := strings.Split(line, " ")
			if len(f) == 5 {
				pk, a := unhex(f[1])
				msg, b := unhex(f[2])
				sig, c := unhex(f[3])
				ctx, d := unhex(f[4])
				if a && b && c && d {
					func() {
						defer func() { _ = recover() }()
						ok = verify(f[0], pk, msg, sig, ctx)
					}()
				}
			}
			if ok {
				fmt.Fprintln(out, "1")
			} else {
				fmt.Fprintln(out, "0")
			}
			out.Flush()
		}
		if err != nil {
			return
		}
	}
}
