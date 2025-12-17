package auth

import (
	"encoding/base64"
	"strings"
)

var jwtSecret = []byte("rahasiajwt") // replace with env derived string

// Payload isi JWT, minimum perlu ada id, exp (expired at), dan Iat (issued at)
type Claims struct {
	UserID string `json:"user_id"`
	Exp    int64  `json:"exp"` // Unix timestamp
	Iat    int64  `json:"iat"`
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

func GenerateAccessToken(userID string) (string, error) {
	base64.URLEncoding.DecodeString()
}
func VerifyAccessToken(token string) (*Claims, error) {

}
