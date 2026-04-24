package main

import (
	"database/sql"
	"errors"

	_ "github.com/mattn/go-sqlite3"
)

type Database interface {
	Open(path string, key []byte) error
	Close() error
	Execute(query string, args ...interface{}) (sql.Result, error)
	Query(query string, args ...interface{}) (*sql.Rows, error)
}

type sqlcipherDB struct {
	db   *sql.DB
	path string
	key  []byte
}

func NewSQLCipher() Database {
	return &sqlcipherDB{}
}

func (d *sqlcipherDB) Open(path string, key []byte) error {
	if d.db != nil {
		d.db.Close()
	}

	d.path = path
	d.key = key

	db, err := sql.Open("sqlite3", path)
	if err != nil {
		return err
	}

	// For standard sqlite3 - key is not used (SQLCipher feature)
	// Just ping to verify connection
	if err := db.Ping(); err != nil {
		db.Close()
		return err
	}

	d.db = db
	return nil
}

func (d *sqlcipherDB) Close() error {
	if d.db == nil {
		return nil
	}
	err := d.db.Close()
	d.db = nil
	return err
}

func (d *sqlcipherDB) Execute(query string, args ...interface{}) (sql.Result, error) {
	if d.db == nil {
		return nil, errDBNotOpened
	}
	return d.db.Exec(query, args...)
}

func (d *sqlcipherDB) Query(query string, args ...interface{}) (*sql.Rows, error) {
	if d.db == nil {
		return nil, errDBNotOpened
	}
	return d.db.Query(query, args...)
}

var errDBNotOpened = errors.New("database not opened")
