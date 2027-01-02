package daemon

import (
	"cmp"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"time"

	"scuro/internal/helperipc"
	"scuro/internal/router"
)

// netActivity answers OpNetActivity from the memory of the router.
func (d *Daemon) netActivity(uid int, req helperipc.Request) helperipc.Response {
	fail := func(err error) helperipc.Response { return helperipc.Response{Error: err.Error()} }
	if !reflect.DeepEqual(req, helperipc.Request{Op: req.Op, Name: req.Name, ExpectedInstance: req.ExpectedInstance}) {
		return fail(errors.New("daemon: net-activity accepts only a VM and its instance"))
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.canManage(uid, req.Name); err != nil {
		return fail(err)
	}
	v, ok := d.VMs.ByName(req.Name)
	if !ok {
		return fail(fmt.Errorf("%s is not running. Network activity is kept only while a VM runs", req.Name))
	}
	if req.ExpectedInstance != "" && v.Instance != req.ExpectedInstance {
		return fail(fmt.Errorf("%s has restarted or was replaced since instance %s", req.Name, req.ExpectedInstance))
	}
	return helperipc.Response{NetActivity: netRows(v, v.Activity(), d.allowReadCheck(v))}
}

// netRows is the activity a of v, newest first. can says whether OpAllowRead
// can add a rule for a site.
func netRows(v *router.VM, a router.Activity, can func(host string, port int) bool) *helperipc.NetActivity {
	at := func(t time.Time) time.Time { return t.UTC().Truncate(time.Second) }
	out := &helperipc.NetActivity{Instance: v.Instance, Epoch: a.Epoch, Seq: a.Seq, Since: at(a.Since), Dropped: a.Dropped,
		Events:  helperipc.NetActivityEvents(a.Events),
		Entries: make([]helperipc.NetActivityRow, 0, len(a.Entries))}
	for _, e := range a.Entries {
		out.Entries = append(out.Entries, helperipc.NetActivityRow{Host: e.Host, Port: e.Port, Kind: string(e.Kind), Code: string(e.Code),
			Count: e.Count, FirstSeen: at(e.FirstSeen), LastSeen: at(e.LastSeen), LastSeq: e.LastSeq,
			// A rule of the site for other ports does not decide about this one.
			CanAllowRead: (e.Code == router.NoRule || e.Code == router.PortNotInRule) && e.Port == 443 && can(e.Host, e.Port)})
	}
	slices.SortFunc(out.Entries, func(x, y helperipc.NetActivityRow) int { return cmp.Compare(y.LastSeq, x.LastSeq) })
	return out
}
