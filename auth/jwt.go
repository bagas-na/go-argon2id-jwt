package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	ErrInvalidToken  = errors.New("invalid token")
	ErrTokenExpired  = errors.New("token has expired")
	ErrInvalidClaims = errors.New("invalid token claims")
)

var jwtSecret = []byte("rahasiajwt")  // replace with env derived string
const JWT_TTL = 15 * 60 * time.Second // jwt expired dalam waktu 15 menit

// Payload isi JWT, minimum perlu ada id, exp (expired at), dan Iat (issued at)
type Claims struct {
	UserID string `json:"user_id"`
	Exp    int64  `json:"exp"` // Unix timestamp
	Iat    int64  `json:"iat"`
}

// Header JWT, deskripsi algoritma yang dipakai
type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
}

// Padding menggunakan '='
func safeBase64UrlEncode(data []byte) string {
	return strings.TrimRight(base64.URLEncoding.EncodeToString(data), "=")
}

// base64url encoding harus kelipatan 4
func safeBase64UrlDecode(s string) ([]byte, error) {
	if m := len(s) % 4; m != 0 {
		s += strings.Repeat("=", 4-m)
	}
	return base64.URLEncoding.DecodeString(s)
}

func signHS256(data string, secret []byte) (string, error) {
	h := hmac.New(sha256.New, secret)
	_, err := h.Write([]byte(data))
	if err != nil {
		return "", err
	}
	return safeBase64UrlEncode(h.Sum(nil)), nil
}

func GenerateAccessToken(userID string) (string, error) {
	if userID == "" {
		return "", fmt.Errorf("userID cannot be empty")
	}

	header := jwtHeader{
		Alg: "HS256",
		Typ: "JWT",
	}

	claims := Claims{
		UserID: userID,
		Exp:    time.Now().Add(JWT_TTL).Unix(),
		Iat:    time.Now().Unix(),
	}

	headerJSON, err := json.Marshal(header)
	if err != nil {
		return "", err
	}

	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}

	headerPart := safeBase64UrlEncode(headerJSON)
	payloadPart := safeBase64UrlEncode(claimsJSON)

	signingInput := headerPart + "." + payloadPart

	signature, err := signHS256(signingInput, jwtSecret)
	if err != nil {
		return "", err
	}

	return headerPart + "." + payloadPart + "." + signature, nil
}

func VerifyAccessToken(token string) (*Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, ErrInvalidToken
	}

	headerPart := parts[0]
	payloadPart := parts[1]
	signaturePart := parts[2]

	signingInput := headerPart + "." + payloadPart

	expectedSig, err := signHS256(signingInput, jwtSecret)
	if err != nil {
		return nil, err
	}

	if !hmac.Equal([]byte(expectedSig), []byte(signaturePart)) {
		return nil, ErrInvalidToken
	}

	payloadJSON, err := safeBase64UrlDecode(payloadPart)
	if err != nil {
		return nil, err
	}

	var claims Claims
	if err := json.Unmarshal(payloadJSON, &claims); err != nil {
		return nil, err
	}

	if claims.Exp < time.Now().Unix() {
		return nil, ErrTokenExpired
	}

	if claims.UserID == "" {
		return nil, ErrInvalidClaims
	}

	return &claims, nil
}
