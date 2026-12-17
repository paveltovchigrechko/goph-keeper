// Package secrets implements the authenticated HTTP API for storing, retrieving,
// updating, deleting, and syncronizing client-encrypted secret records. All
// operations are scoped to the authenticated owner, and updated/deletes use
// optimistic concurrency via a version number.
package secrets
