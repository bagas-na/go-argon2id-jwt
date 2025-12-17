package auth

import (
	"encoding/base64"
	"strings"
	"testing"
)

// Helper function for hashing
func hashOrFail(t *testing.T, password string) string {
	t.Helper()

	hash, err := HashPassword(password, DefaultParams())
	if err != nil {
		t.Fatalf("Hash() returned error: %v", err) // kalau ini error hasil testing lainnya pasti erro
	}
	return hash
}

func TestHash(t *testing.T) {
	t.Run("Every call to hash generates different salt and hash", func(t *testing.T) {
		pw := "abc123"

		h1 := hashOrFail(t, pw)
		h2 := hashOrFail(t, pw)

		if h1 == h2 {
			t.Errorf("Hash() must produce different outputs. Got same:\n%s", h1)
		}
	})

	t.Run("Hash() generates a valid RFC 9106 format", func(t *testing.T) {
		pw := "abc123"
		hash := hashOrFail(t, pw)

		parts := strings.Split(hash, "$")
		// Format: $argon2id$v=VERSION$m=MEMORY,t=ITERATIONS,p=PARALELISM$BASE64(SALT)$BASE64(HASH)
		// 0. ""
		// 1. argon2id
		// 2. v=19
		// 3. m=MEM,t=ITER,p=PAR
		// 4. base64(salt)
		// 5. base64(hash)
		if len(parts) != 6 {
			t.Errorf("Expected 6 parts separated by '$', got %d parts.\nhash: %s", len(parts), hash)
		}

		if parts[1] != "argon2id" {
			t.Errorf("expected algorithm 'argon2id', got %q", parts[1])
		}

		if parts[2] != "v=19" {
			t.Errorf("expected version 'v=19', got %q", parts[2])
		}

		// var mem, time, parallelism string
		mtp := strings.Split(parts[3], ",")
		mem := mtp[0]
		time := mtp[1]
		parallelism := mtp[2]
		if len(mtp) != 3 {
			t.Errorf("expected 'm', 't', and 'p' params, got %q %q %q", mem, time, parallelism)
		}

		if !strings.HasPrefix(mem, "m=") {
			t.Errorf("expected m=..., got %q", mem)
		}

		if !strings.HasPrefix(time, "t=") {
			t.Errorf("expected t=..., got %q", time)
		}

		if !strings.HasPrefix(parallelism, "p=") {
			t.Errorf("expected p=..., got %q", parallelism)
		}

		saltBase64 := parts[4]
		if _, err := base64.RawStdEncoding.DecodeString(saltBase64); err != nil {
			t.Errorf("salt is not valid base64: %v", err)
		}

		hashBase64 := parts[5]
		if _, err := base64.RawStdEncoding.DecodeString(hashBase64); err != nil {
			t.Errorf("hash is not valid base64: %v", err)
		}

	})
}

func TestVerifyPassword(t *testing.T) {
	t.Run("Correct Password", func(t *testing.T) {
		pw := "secret"
		hash := hashOrFail(t, pw)

		ok, err := VerifyPassword(pw, hash)
		if err != nil {
			t.Errorf("VerifyPassword() returned error: %v", err)
		}
		if !ok {
			t.Errorf("VerifyPassword() should return true, got false")
		}
	})

	t.Run("Wrong Password", func(t *testing.T) {
		pw := "super-secret"
		hash := hashOrFail(t, pw)

		ok, err := VerifyPassword("not-secret", hash)
		if err != nil {
			t.Errorf("VerifyPassword() returned error: %v", err)
		}
		if ok {
			t.Errorf("VerifyPassword() should return false, got true")
		}
	})

	t.Run("Invalid Hash Format", func(t *testing.T) {
		badHash := "not a valid hash string"

		ok, err := VerifyPassword(badHash, "anything")
		if err == nil {
			t.Errorf("VerifyPassword() should error for invalid format, got none")
		}
		if ok {
			t.Errorf("VerifyPassword() should return false for malformed hash input")
		}
	})

	t.Run("Malformed format (missing hash part)", func(t *testing.T) {
		pw := "secret"
		hash := hashOrFail(t, pw)

		parts := strings.SplitAfter(hash, "$")
		parts[5] = ""
		badHash := strings.Join(parts, "")

		ok, err := VerifyPassword("pw", badHash)
		if err == nil {
			t.Errorf("VerifyPassword() should error for malformed format, got none")
		}
		if ok {
			t.Errorf("VerifyPassword() should return false for malformed hash input")
		}
	})

	t.Run("Wrong Algorithm", func(t *testing.T) {
		pw := "secret"
		hash := hashOrFail(t, pw)
		badHash := strings.Replace(hash, "argon2id", "argon2i", 1)

		ok, err := VerifyPassword("pw", badHash)
		if err == nil {
			t.Errorf("VerifyPassword() should error for malformed format, got none")
		}
		if ok {
			t.Errorf("VerifyPassword() should return false for malformed hash input")
		}
	})

	t.Run("Wrong Version", func(t *testing.T) {
		pw := "secret"
		hash := hashOrFail(t, pw)
		badHash := strings.Replace(hash, "v=19", "v=17", 1)

		ok, err := VerifyPassword("pw", badHash)
		if err == nil {
			t.Errorf("VerifyPassword() should error for malformed format, got none")
		}
		if ok {
			t.Errorf("VerifyPassword() should return false for malformed hash input")
		}
	})

	t.Run("Malformed Base64 Encoding of Salt", func(t *testing.T) {
		pw := "secret"
		hash := hashOrFail(t, pw)
		parts := strings.Split(hash, "$")
		parts[4] = "1234567890-=" // '-' dan '=' bukan encoding base64 yang valid
		badHash := strings.Join(parts, "$")

		ok, err := VerifyPassword("pw", badHash)
		if err == nil {
			t.Errorf("VerifyPassword() should error for malformed format, got none")
		}
		if ok {
			t.Errorf("VerifyPassword() should return false for malformed hash input")
		}
	})

	t.Run("Malformed Base64 Encoding of Hash", func(t *testing.T) {
		pw := "secret"
		hash := hashOrFail(t, pw)
		parts := strings.Split(hash, "$")
		parts[5] = "1234567890-=" // '-' dan '=' bukan encoding base64 yang valid
		badHash := strings.Join(parts, "$")

		ok, err := VerifyPassword("pw", badHash)
		if err == nil {
			t.Errorf("VerifyPassword() should error for malformed format, got none")
		}
		if ok {
			t.Errorf("VerifyPassword() should return false for malformed hash input")
		}
	})
}
