package repo

import (
	"database/sql"
	"time"
)

type Store struct {
	DB *sql.DB
}

func (s *Store) RevokeUserRefreshTokens(userID string) error {
	_, err := s.DB.Exec(
		`UPDATE refresh_tokens
		 SET revoked_at = ?
		 WHERE user_id = ? AND revoked_at IS NULL`,
		time.Now().Unix(),
		userID,
	)
	return err
}
