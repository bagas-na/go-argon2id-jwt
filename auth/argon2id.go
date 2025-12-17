package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

type HashParams struct {
	Time       uint32 // iterations
	Memory     uint32 // KiB
	Threads    uint8  // parallelism
	KeyLength  uint32 // bytes
	SaltLength uint32 // bytes
}

// Default params according to OWASP Guidance cheat sheet
func DefaultParams() HashParams {
	return HashParams{
		Time:       3,
		Memory:     64 * 1024, // 64 MiB
		Threads:    1,
		KeyLength:  32,
		SaltLength: 16,
	}
}

// Generates an Argon2id hash and encodes using RFC 9106.
// Format: $argon2id$v=VERSION$m=MEMORY,t=ITERATIONS,p=PARALELISM$BASE64(SALT)$BASE64(HASH)
func HashPassword(password string, p HashParams) (string, error) {

	// Generate salt
	salt := make([]byte, p.SaltLength)

	// rand.Read seharusnya tidak akan pernah error. Jika ada error berarti ada kesalahan fatal
	if _, err := rand.Read(salt); err != nil {
		fmt.Println(err)
		return "", err
	}
	saltBase64 := base64.RawStdEncoding.EncodeToString(salt)

	key := argon2.IDKey([]byte(password), salt, p.Time, p.Memory, p.Threads, p.KeyLength)
	keyBase64 := base64.RawStdEncoding.EncodeToString(key)

	encoded := fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s",
		p.Memory, p.Time, p.Threads, saltBase64, keyBase64,
	)

	return encoded, nil
}

// Verify checks a password against a previously generated hash.
func VerifyPassword(password, encoded string) (bool, error) {
	var (
		algorithm          string
		version, mem, time uint32
		threads            uint8
		saltBase64         string
		hashBase64         string
	)
	// log.Println("Verifying password with stored password_hash...")

	// expected Format: $argon2id$v=VERSION$m=MEMORY,t=ITERATIONS,p=PARALELISM$BASE64(SALT)$BASE64(HASH)
	params := strings.Split(encoded, "$")
	// log.Printf("params: %#+v\n", params)
	// 0. ""
	// 1. argon2id
	// 2. v=19
	// 3. m=MEM,t=ITER,p=PAR
	// 4. base64(salt)
	// 5. base64(hash)

	if len(params) != 6 {
		return false, fmt.Errorf("expected Format: $argon2id$v=VERSION$m=MEMORY,t=ITERATIONS,p=PARALELISM$BASE64(SALT)$BASE64(HASH)\n got: %v", encoded)
	}

	algorithm = params[1]
	if algorithm != "argon2id" {
		return false, errors.New("expected argon2id algorithm")
	}

	_, err := fmt.Sscanf(params[2], "v=%d", &version)
	if err != nil {
		return false, err
	} else if version != 19 {
		return false, errors.New("expected argon2id version 19")
	}

	_, err = fmt.Sscanf(params[3], "m=%d,t=%d,p=%d", &mem, &time, &threads)
	if err != nil {
		return false, err
	}

	saltBase64 = params[4]
	hashBase64 = params[5]

	salt, err := base64.RawStdEncoding.DecodeString(saltBase64)
	if err != nil {
		return false, fmt.Errorf("malformed saltB64: %w", err)
	}

	expectedHash, err := base64.RawStdEncoding.DecodeString(hashBase64)
	if err != nil {
		return false, fmt.Errorf("malformed hashB64: %w", err)
	}

	keyLen := len(expectedHash)
	if keyLen == 0 {
		return false, errors.New("keyLen must be larger than zero")
	}
	// log.Printf("saltLen: %v | keyLen: %v\n", len(salt), keyLen)

	key := argon2.IDKey([]byte(password), salt, time, mem, threads, uint32(len(expectedHash)))

	// keyBase64 := base64.RawStdEncoding.EncodeToString(key)
	// log.Printf("Password yang anda masukkan: %q, setelah di hash menjadi (base64):\n%s\n", password, keyBase64)
	// log.Printf("Dibandingkan dengan hash yang ada di database: \n%s\n", hashBase64)

	// Constant-time compare
	if subtle.ConstantTimeCompare(key, expectedHash) == 1 {
		return true, nil
	}

	return false, nil
}
