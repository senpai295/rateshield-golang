// Package postgres provides a Store backed by PostgreSQL.
//
// The store uses a fixed window that starts with the first request for a key.
// Counts are updated with an atomic INSERT ... ON CONFLICT statement, so they
// stay correct across multiple server instances. Apply schema.sql before use.
// Expired rows are reset on the next request but are not deleted automatically;
// schedule a cleanup job.
package postgres
