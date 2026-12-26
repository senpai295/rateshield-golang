// Package banlist provides an in-memory list of temporarily and permanently
// banned keys, such as client IP addresses or API key identifiers.
//
// Pass a *BanList to nethttp.Options.BanList. The middleware checks it before
// counting a request, so banned requests do not use up the rate limit. Banned
// clients receive 403 Forbidden.
//
// BanList is safe for concurrent use. Its state is not shared between processes.
package banlist
