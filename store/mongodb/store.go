//Copyright (c) 2026 Muhammed Ahmed

package mongodb

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/mongo/readpref"

	"github.com/senpai295/rateshield-golang/store"
)

// Store is a fixed-window rate limit store backed by MongoDB.
type Store struct {
	client *mongo.Client
	col    *mongo.Collection
	log    *slog.Logger
}

type rateLimitDoc struct {
	Key       string    `bson:"_id"`
	Count     int       `bson:"count"`
	ResetAt   time.Time `bson:"reset_at"`
	UpdatedAt time.Time `bson:"updated_at"`
}

var _ store.Store = (*Store)(nil)

// New creates and initializes a MongoDB-backed Store.
//
// It requires a MongoDB connection URL and database name.
// If colName is empty, the default collection name "rate_limits" is used.
//
// New connects to MongoDB and verifies the connection using a ping.
// It returns an error if the configuration is invalid or the connection fails.
func New(ctx context.Context, mongoURL, dbName, colName string) (*Store, error) {
	if mongoURL == "" {
		return nil, errors.New("mongodb URL is required")
	}
	if dbName == "" {
		return nil, errors.New("mongodb database name is required")
	}
	if colName == "" {
		colName = "rate_limits"
	}

	opts := options.Client().ApplyURI(mongoURL)

	client, err := mongo.Connect(opts)
	if err != nil {
		return nil, fmt.Errorf("create mongodb client: %w", err)
	}

	if err := client.Ping(ctx, readpref.Primary()); err != nil {
		_ = client.Disconnect(ctx)
		return nil, fmt.Errorf("connect to mongodb: %w", err)
	}

	return &Store{
		client: client,
		col:    client.Database(dbName).Collection(colName),
	}, nil
}

// Allow checks whether a request identified by key is allowed under the
// specified rate limit.
//
// It atomically increments the request counter and resets the counter when
// the current rate limit window expires.
//
// It returns a Decision containing the rate limit status, remaining requests,
// reset time, and retry-after duration.
//
// An error is returned if the input is invalid or the MongoDB operation fails.
func (s *Store) Allow(ctx context.Context, key string, limit int, window time.Duration) (store.Decision, error) {
	if key == "" {
		return store.Decision{}, errors.New("key is required")
	}

	if limit <= 0 {
		return store.Decision{}, errors.New("limit must be greater than zero")
	}

	if window <= 0 {
		return store.Decision{}, errors.New("window must be greater than zero")
	}

	now := time.Now().UTC()
	newResetAt := now.Add(window)

	// Pipeline update gives atomic conditional reset-or-increment in MongoDB 4.2+.
	pipeline := mongo.Pipeline{
		{{Key: "$set", Value: bson.D{
			{Key: "count", Value: bson.D{
				{Key: "$cond", Value: bson.A{
					bson.D{{Key: "$lte", Value: bson.A{"$reset_at", "$$NOW"}}},
					1,
					bson.D{{Key: "$add", Value: bson.A{bson.D{{Key: "$ifNull", Value: bson.A{"$count", 0}}}, 1}}},
				}},
			}},
			{Key: "reset_at", Value: bson.D{
				{Key: "$cond", Value: bson.A{
					bson.D{{Key: "$lte", Value: bson.A{"$reset_at", "$$NOW"}}},
					newResetAt,
					bson.D{{Key: "$ifNull", Value: bson.A{"$reset_at", newResetAt}}},
				}},
			}},
			{Key: "updated_at", Value: now},
		}}},
	}

	opts := options.FindOneAndUpdate().
		SetUpsert(true).                 // add new if got 404
		SetReturnDocument(options.After) // return updated / added doc

	var doc rateLimitDoc
	err := s.col.FindOneAndUpdate(ctx, bson.M{"_id": key}, pipeline, opts).Decode(&doc)
	if err != nil {
		return store.Decision{}, fmt.Errorf("execute rate limit query: %w", err)
	}

	allowed := doc.Count <= limit
	remaining := max(0, limit-doc.Count)
	var retryAfter time.Duration
	if !allowed {
		retryAfter = time.Until(doc.ResetAt)
		if retryAfter < 0 {
			retryAfter = 0
		}
	}

	return store.Decision{
		Allowed:    allowed,
		Limit:      limit,
		Remaining:  remaining,
		ResetAt:    doc.ResetAt,
		RetryAfter: retryAfter,
	}, nil
}

// Reset removes the rate limit record associated with the given key.
//
// The next request for this key starts with a new rate limit window.
//
// It returns an error if the key is empty or the MongoDB operation fails.
func (s *Store) Reset(ctx context.Context, key string) error {
	if key == "" {
		return errors.New("key is required")
	}

	_, err := s.col.DeleteOne(ctx, bson.M{"_id": key})
	if err != nil {
		return fmt.Errorf("reset rate limit: %w", err)
	}

	return nil
}

// Close disconnects the Store from MongoDB and releases its resources.
//
// It returns an error if the MongoDB client fails to disconnect.
func (s *Store) Close() error {
	if s.client != nil {
		return s.client.Disconnect(context.Background())
	}

	return nil
}

// SetLogger sets the logger used by the store.
func (s *Store) SetLogger(log *slog.Logger) {

	s.log = log

}
