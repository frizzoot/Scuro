package peer

import (
	"errors"
	"net"
	"sync"
	"time"
)

// Links binds each live stream to the exact host key that root saved for it.
// A missing, unreadable or malformed store revokes all tracked connections.
// Refresh and Track serialize store reads, so an older read cannot reinstate
// trust after a newer revocation. No disk reads occur in the data path.
type Links struct {
	dir  string
	mu   sync.Mutex
	live map[*trackedConn]Peer
}

func NewLinks(dir string) *Links { return &Links{dir: dir, live: make(map[*trackedConn]Peer)} }

func (l *Links) Refresh() error {
	l.mu.Lock()
	_, stale, err := l.refreshLocked()
	l.mu.Unlock()
	closeLinks(stale)
	return err
}

func (l *Links) refreshLocked() (*Store, []*trackedConn, error) {
	st, err := LoadStore(l.dir)
	var stale []*trackedConn
	for c, p := range l.live {
		current, ok := Peer{}, false
		if err == nil {
			current, ok = st.Find(p.Name)
		}
		if !ok || current.Fingerprint != p.Fingerprint {
			delete(l.live, c)
			stale = append(stale, c)
		}
	}
	return st, stale, err
}

// Track rechecks the pin after the transport handshake, before any guest data
// is released. Closing the returned connection unregisters it.
func (l *Links) Track(c net.Conn, name, fp string) (net.Conn, error) {
	l.mu.Lock()
	st, stale, err := l.refreshLocked()
	if err == nil {
		p, ok := st.Find(name)
		if !ok || p.Fingerprint != fp {
			err = errors.New("the paired hosts changed while the connection opened")
		}
	}
	var tracked *trackedConn
	if err == nil {
		tracked = &trackedConn{Conn: c, links: l}
		l.live[tracked] = Peer{Name: name, Fingerprint: fp}
	}
	l.mu.Unlock()
	closeLinks(stale)
	if err != nil {
		c.SetDeadline(time.Now())
		c.Close()
		return nil, err
	}
	return tracked, nil
}

func closeLinks(cs []*trackedConn) {
	for _, c := range cs {
		c.SetDeadline(time.Now())
		c.Close()
	}
}

type trackedConn struct {
	net.Conn
	links *Links
}

func (c *trackedConn) Close() error {
	c.links.mu.Lock()
	delete(c.links.live, c)
	c.links.mu.Unlock()
	return c.Conn.Close()
}
func (c *trackedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}
