package nat

import (
	"net"
	"sync"
	"sync/atomic"

	"github.com/metacubex/mihomo/common/xsync"
	C "github.com/metacubex/mihomo/constant"
)

type Table struct {
	mapping xsync.Map[string, *entry]
}

type entry struct {
	PacketSender C.PacketSender
	local        atomic.Pointer[localMaps]
}

// Only transparent proxy sessions need an extra socket for each remote address.
type localMaps struct {
	conns xsync.Map[string, *net.UDPConn]
	locks xsync.Map[string, *sync.Cond]
}

func (t *Table) GetOrCreate(key string, maker func() C.PacketSender) (C.PacketSender, bool) {
	item, loaded := t.mapping.LoadOrCompute(key, func() (*entry, bool) {
		sender := maker()
		if sender == nil {
			return nil, true // admission declined; leave the key free for a retry
		}
		return &entry{PacketSender: sender}, false
	})
	if item == nil {
		return nil, false
	}
	return item.PacketSender, loaded
}

func (t *Table) Delete(key string) {
	t.mapping.Delete(key)
}

func (t *Table) GetForLocalConn(lAddr, rAddr string) *net.UDPConn {
	if local := t.getLocalMaps(lAddr, false); local != nil {
		conn, _ := local.conns.Load(rAddr)
		return conn
	}
	return nil
}

func (t *Table) AddForLocalConn(lAddr, rAddr string, conn *net.UDPConn) bool {
	local := t.getLocalMaps(lAddr, true)
	if local == nil {
		return false
	}
	local.conns.Store(rAddr, conn)
	return true
}

func (t *Table) RangeForLocalConn(lAddr string, f func(key string, value *net.UDPConn) bool) {
	if local := t.getLocalMaps(lAddr, false); local != nil {
		local.conns.Range(f)
	}
}

func (t *Table) GetOrCreateLockForLocalConn(lAddr, key string) (*sync.Cond, bool) {
	local := t.getLocalMaps(lAddr, true)
	if local == nil {
		return nil, false
	}
	return local.locks.LoadOrStoreFn(key, makeLock)
}

func (t *Table) DeleteForLocalConn(lAddr, key string) {
	if local := t.getLocalMaps(lAddr, false); local != nil {
		local.conns.Delete(key)
	}
}

func (t *Table) DeleteLockForLocalConn(lAddr, key string) {
	if local := t.getLocalMaps(lAddr, false); local != nil {
		local.locks.Delete(key)
	}
}

func (t *Table) getLocalMaps(key string, create bool) *localMaps {
	entry, ok := t.mapping.Load(key)
	if !ok {
		return nil
	}
	local := entry.local.Load()
	if local == nil && create {
		local = new(localMaps)
		if !entry.local.CompareAndSwap(nil, local) {
			local = entry.local.Load()
		}
	}
	return local
}

func makeLock() *sync.Cond {
	return sync.NewCond(&sync.Mutex{})
}

// New return *Cache
func New() *Table {
	return &Table{}
}
