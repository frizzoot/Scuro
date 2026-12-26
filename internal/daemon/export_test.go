package daemon

import "scuro/internal/helperipc"

// Do handles one request as root.
func (d *Daemon) Do(req helperipc.Request) helperipc.Response { return d.DoAs(0, req) }
