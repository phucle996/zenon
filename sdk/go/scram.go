package zenon

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"strconv"
	"strings"
)

const scramMechanism = "SCRAM-SHA-256"

type scramClient struct {
	password          string
	clientNonce       string
	clientFirstBare   string
	expectedServerSig [32]byte
}

func newScramClient(password string) (*scramClient, []byte, error) {
	var raw [18]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, nil, &Error{Status: StatusAuthFailed, Message: "csprng failure"}
	}
	nonce := base64.StdEncoding.EncodeToString(raw[:])
	bare := "n=,r=" + nonce
	first := "n,," + bare

	payload := make([]byte, 0, len(scramMechanism)+1+4+len(first))
	payload = append(payload, scramMechanism...)
	payload = append(payload, 0)
	payload = binary.BigEndian.AppendUint32(payload, uint32(len(first)))
	payload = append(payload, first...)
	return &scramClient{
		password:        password,
		clientNonce:     nonce,
		clientFirstBare: bare,
	}, payload, nil
}

func pbkdf2SHA256(password, salt []byte, iter int) [32]byte {
	mac := hmac.New(sha256.New, password)
	var u, t [32]byte
	mac.Write(salt)
	mac.Write([]byte{0, 0, 0, 1})
	copy(u[:], mac.Sum(nil))
	t = u
	for i := 1; i < iter; i++ {
		mac.Reset()
		mac.Write(u[:])
		copy(u[:], mac.Sum(nil))
		for j := range 32 {
			t[j] ^= u[j]
		}
	}
	return t
}

func hmacSHA256(key, msg []byte) [32]byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(msg)
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

func (c *scramClient) handleServerFirst(serverFirst string) ([]byte, error) {
	var fullNonce, saltB64 string
	var iters int
	for _, part := range strings.Split(serverFirst, ",") {
		switch {
		case strings.HasPrefix(part, "r="):
			fullNonce = part[2:]
		case strings.HasPrefix(part, "s="):
			saltB64 = part[2:]
		case strings.HasPrefix(part, "i="):
			v, err := strconv.Atoi(part[2:])
			if err != nil || v <= 0 {
				return nil, &Error{Status: StatusAuthFailed, Message: "invalid SCRAM iterations"}
			}
			iters = v
		}
	}
	if !strings.HasPrefix(fullNonce, c.clientNonce) || iters <= 0 {
		return nil, &Error{Status: StatusAuthFailed, Message: "SCRAM server nonce mismatch"}
	}
	salt, err := base64.StdEncoding.DecodeString(saltB64)
	if err != nil {
		return nil, &Error{Status: StatusAuthFailed, Message: "invalid SCRAM salt base64"}
	}

	salted := pbkdf2SHA256([]byte(c.password), salt, iters)
	clientKey := hmacSHA256(salted[:], []byte("Client Key"))
	serverKey := hmacSHA256(salted[:], []byte("Server Key"))
	storedKey := sha256.Sum256(clientKey[:])
	clear(salted[:])

	withoutProof := "c=biws,r=" + fullNonce
	authMsg := c.clientFirstBare + "," + serverFirst + "," + withoutProof

	clientSig := hmacSHA256(storedKey[:], []byte(authMsg))
	var proof [32]byte
	for i := range 32 {
		proof[i] = clientKey[i] ^ clientSig[i]
	}
	c.expectedServerSig = hmacSHA256(serverKey[:], []byte(authMsg))
	return []byte(withoutProof + ",p=" + base64.StdEncoding.EncodeToString(proof[:])), nil
}

func (c *scramClient) verifyServerFinal(serverFinal string) error {
	if !strings.HasPrefix(serverFinal, "v=") {
		return &Error{Status: StatusAuthFailed, Message: "missing SCRAM server signature"}
	}
	actual, err := base64.StdEncoding.DecodeString(serverFinal[2:])
	if err != nil || len(actual) != 32 {
		return &Error{Status: StatusAuthFailed, Message: "invalid SCRAM server signature"}
	}
	if subtle.ConstantTimeCompare(actual, c.expectedServerSig[:]) != 1 {
		return &Error{Status: StatusAuthFailed, Message: "SCRAM server signature mismatch"}
	}
	return nil
}

func extractScramText(payload []byte) string {
	if len(payload) >= 9 && payload[0] == 'R' {
		code := binary.BigEndian.Uint32(payload[5:9])
		if code == 11 || code == 12 {
			msgLen := int(int32(binary.BigEndian.Uint32(payload[1:5])))
			end := 1 + msgLen
			if end > len(payload) {
				end = len(payload)
			}
			if end >= 9 {
				return string(payload[9:end])
			}
		}
	}
	return string(payload)
}
