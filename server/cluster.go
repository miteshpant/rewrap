// SPDX-License-Identifier: FSL-1.1-ALv2

package server

import (
	"context"
	"hash/fnv"
	"sync"
	"time"
)

// Several servers can share one PostgreSQL database behind a load
// balancer. Work that must happen once, not once per server (syncing
// tickets, forwarding the audit log), takes a cluster lock first: a
// PostgreSQL advisory lock, released when the work ends or, if the server
// dies, when its connection closes. With SQLite there is one server, and the
// lock is an ordinary one.

var localLocks sync.Map // name → *sync.Mutex

// TryClusterLock takes the named lock if no server holds it. unlock must be
// called when ok.
func (s *Server) TryClusterLock(name string) (unlock func(), ok bool) {
	if !s.db.pg {
		m, _ := localLocks.LoadOrStore(s.cfg.DBPath+"\x00"+name, &sync.Mutex{})
		mu := m.(*sync.Mutex)
		if !mu.TryLock() {
			return nil, false
		}
		return mu.Unlock, true
	}
	h := fnv.New64a()
	h.Write([]byte("rewrap cluster lock: " + name))
	key := int64(h.Sum64())
	ctx := context.Background()
	conn, err := s.db.DB.Conn(ctx)
	if err != nil {
		return nil, false
	}
	var got bool
	if err := conn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock($1)`, key).Scan(&got); err != nil || !got {
		conn.Close()
		return nil, false
	}
	return func() {
		conn.ExecContext(ctx, `SELECT pg_advisory_unlock($1)`, key)
		conn.Close()
	}, true
}

// ClusterLock waits up to wait for the named lock.
func (s *Server) ClusterLock(name string, wait time.Duration) (unlock func(), ok bool) {
	deadline := time.Now().Add(wait)
	for {
		if unlock, ok := s.TryClusterLock(name); ok {
			return unlock, true
		}
		if time.Now().After(deadline) {
			return nil, false
		}
		time.Sleep(200 * time.Millisecond)
	}
}
