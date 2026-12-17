package domain

import "errors"

var (
	// ErrInvalidInout indicates that provided domain data failed validation.
	ErrInvalidInput = errors.New("invalid input")
	// ErrNotFound indicates that the requested entity does not exist.
	ErrNotFound = errors.New("not found")
	// ErrConflict indicates an optimistic concurrency mismatch on update or delete.
	ErrConflict = errors.New("version conflict")
	// ErrAlreadyExists indicates that a unique entity (a user login) already exists.
	ErrAlreadyExists = errors.New("already exists")
	// ErrUnauthorized indicates missing, invalid, or insufficient credentials or ownership.
	ErrUnauthorized = errors.New("unauthorized")
)
