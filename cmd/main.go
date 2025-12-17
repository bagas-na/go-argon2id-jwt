package main

import (
	"authjwt/handler"
	"authjwt/repo"
	"database/sql"
	"log"
	"net/http"

	_ "github.com/mattn/go-sqlite3"
)

func main() {
	// Connect to SQLite database (creates file if not exists)
	db, err := sql.Open("sqlite3", "./data_db.db")
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()

	store := &repo.Store{DB: db}
	server := &handler.Server{Store: store}

	mux := http.NewServeMux()
	mux.HandleFunc("/register", server.Register)
	mux.HandleFunc("/login", server.Login)
	mux.HandleFunc("/refresh", server.Refresh)

	log.Println("listening on :8080")
	log.Fatal(http.ListenAndServe(":8080", mux))
}
