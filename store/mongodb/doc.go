// Package mongodb provides a Store backed by MongoDB.
//
// The store uses a fixed window that starts with the first request for a key.
// Counts are updated with an atomic pipeline update. This requires MongoDB 4.2
// or later. Expired documents are reset on the next request but are not deleted
// automatically; schedule a cleanup job.
package mongodb
