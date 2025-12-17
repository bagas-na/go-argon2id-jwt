package handler

import (
	"authjwt/repo"
	"encoding/json"
	"net/http"
)

type Server struct {
	Store *repo.Store
}

func (s *Server) Register(w http.ResponseWriter, r *http.Request) {
	// parse email/password, hash password, insert user
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) Login(w http.ResponseWriter, r *http.Request) {
	// validate user/password
	// revoke existing refresh tokens
	// issue new refresh + access token
	json.NewEncoder(w).Encode(map[string]string{
		"access_token":  "...",
		"refresh_token": "...",
	})
}

func (s *Server) Refresh(w http.ResponseWriter, r *http.Request) {
	// hash incoming refresh token
	// validate + revoke
	// issue new refresh + new access token
	json.NewEncoder(w).Encode(map[string]string{
		"access_token":  "...",
		"refresh_token": "...",
	})
}
