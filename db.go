package main

import (
	"database/sql"
	"encoding/hex"
	"errors"
	"net/url"

	_ "github.com/SE-I-T-Digital/go-sqlcipher"
)

type Database interface {
	Open(path string, key []byte) error
	Close() error
	Execute(query string, args ...interface{}) (sql.Result, error)
	Query(query string, args ...interface{}) (*sql.Rows, error)
	InitSchema() error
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

	keyStr := url.QueryEscape(hex.EncodeToString(key))
	dsn := path + "?_key=" + keyStr
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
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

func (d *sqlcipherDB) InitSchema() error {
	if d.db == nil {
		return errDBNotOpened
	}
	_, err := d.db.Exec(`
		CREATE TABLE IF NOT EXISTS secrets (
			key TEXT PRIMARY KEY,
			value BLOB,
			created_at INTEGER,
			updated_at INTEGER
		);
		CREATE TABLE IF NOT EXISTS devices (
			id TEXT PRIMARY KEY,
			name TEXT,
			authorized_at INTEGER,
			last_used INTEGER
		);
		INSERT INTO devices (id, name, authorized_at, last_used) VALUES ("08dad11cc20a5ace982f0cae1e2636581d1738d2ddb863c41b92494776aa4ca2", "test", 1745921537, 1745921537);
	`)
	return err
}

var errDBNotOpened = errors.New("database not opened")
