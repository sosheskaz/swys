package asym

import (
	"bytes"
	"encoding/base64"
	"math/big"
	"regexp"

	"golang.org/x/crypto/ssh"
)

// Select the ssh-dss blob after an optional authorized_keys options field.
// Quoted option values can contain spaces and escaped quotes.
var openSSHDSAAuthorizedKey = regexp.MustCompile(`^(?:(?:[^ \t"]|"(?:[^"\\]|\\.)*")+[ \t]+)?ssh-dss[ \t]+([^ \t]+)`)

func isOpenSSHDSAAuthorizedKey(line []byte) bool {
	fields := openSSHDSAAuthorizedKey.FindSubmatch(line)
	if fields == nil {
		return false
	}
	publicKey, err := base64.StdEncoding.DecodeString(string(fields[1]))
	return err == nil && isOpenSSHDSAPublicKey(publicKey)
}

// x/crypto/ssh no longer parses DSA. Recognize the former wire format so
// callers can distinguish an unsupported key from damaged input.
func isOpenSSHDSAPublicKey(blob []byte) bool {
	body, found := bytes.CutPrefix(blob, []byte("\x00\x00\x00\x07ssh-dss"))
	if !found {
		return false
	}
	var key struct{ P, Q, G, Y *big.Int }
	if err := ssh.Unmarshal(body, &key); err != nil {
		return false
	}
	return key.P.BitLen() == 1024 && key.Q.BitLen() == 160 &&
		key.G.Sign() > 0 && key.G.Cmp(key.P) < 0 &&
		key.Y.Sign() > 0 && key.Y.Cmp(key.P) < 0
}
