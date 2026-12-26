// Package store defines the Store interface used by the rate limiter and the
// Decision it returns. It also provides MemoryStore, an in-memory implementation
// that is safe for concurrent use. Its state is not shared between processes.
//
// To use a different backend, implement the Store interface. The postgres and
// mongodb subpackages provide persistent backends.
package store
