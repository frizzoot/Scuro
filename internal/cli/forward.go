package cli

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"scuro/internal/accept"
	"scuro/internal/app"
	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/proto"
	"scuro/internal/sdnotify"
	"scuro/internal/term"
)

var forwardUsage = SynopsisOf("forward")

// forwardCmd listens here rather than in the daemon. The listener then runs as
// the person who asked for it and stops with them, and the host firewall can
// keep refusing the daemon's uid any loopback traffic.
//
// A loopback port is open to every process on this machine and to any web page
// in a local browser, so by default this is an HTTP proxy that wants a key made
// for this run. The key stays out of the guest, so VMs reach the same service
// on their policy alone.
func forwardCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) == 3 && args[0] == "-stdio" {
		return forwardStdio(args[1], "", args[2], false, stderr)
	}
	// -login is for the ssh that scuro ssh and scuro cp start without a tunnel.
	login := len(args) == 6 && args[0] == "-stdio" && args[1] == "-login"
	if login {
		args = append([]string{"-stdio"}, args[2:]...)
	}
	if len(args) == 5 && args[0] == "-stdio" && args[1] == "-instance" {
		if !validInstance(args[2]) {
			term.UIErr(stderr, fmt.Sprintf("bad instance ID %q", args[2]))
			return 2
		}
		return forwardStdio(args[3], args[2], args[4], login, stderr)
	}
	switch {
	case len(args) > 0 && args[0] == "check":
		return forwardCheck(args[1:], stdout, stderr)
	case len(args) == 1 && args[0] == "ls":
		return forwardList(false, stdout, stderr)
	case len(args) == 2 && args[0] == "ls" && (args[1] == "-json" || args[1] == "--json"):
		return forwardList(true, stdout, stderr)
	case len(args) == 3 && args[0] == "stop":
		unit, err := app.ForwardUnit(args[1], args[2])
		if err != nil {
			term.UIErr(stderr, term.ErrText(err))
			return 2
		}
		if rc := app.RunTool(stdout, stderr, "/usr/bin/systemctl", "--user", "stop", unit); rc != 0 {
			term.UIErr(stderr, fmt.Sprintf("no background forward to %s:%s was stopped", args[1], args[2]), "List background forwards: scuro forward ls")
			return rc
		}
		term.UIOK(stdout, "stopped the forward to %s:%s", args[1], args[2])
		return 0
	}
	a, err := parseForward(args, stderr, resolveName)
	if err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			msg, hint := errHint(err)
			term.UIErr(stderr, msg, hint)
		}
		return 2
	}
	dial := func() (net.Conn, error) { return dialForward(app.DaemonSocket, a.Name, a.Port) }
	// Ask once now, so a port the policy refuses is an error here rather than on
	// the first connection. A guest still booting is not an error.
	c, err := dial()
	if reportDaemonDial(stderr, err) {
		return 1
	}
	switch {
	case err == nil:
		c.Close()
	case strings.Contains(err.Error(), proto.CodeConnectFailed):
		term.UIWarn(stderr, "%v. Connections retry while the VM starts", err)
	default:
		term.UIErr(stderr, term.ErrText(err), "Run scuro ps to check that the VM runs. Run scuro info "+a.Name+" to check that its policy lets this host reach the port")
		return 1
	}
	if a.Background {
		return app.ForwardBackground(a, stdout, stderr)
	}
	l, err := net.Listen("tcp", a.Listen)
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	go func() { <-sig; l.Close() }()

	// scuro forward -d waits for this.
	ready := func() bool {
		if err := sdnotify.Ready(); err != nil {
			term.UIErr(stderr, "Cannot tell systemd that the forward is ready. "+term.ErrText(err))
			return false
		}
		return true
	}
	if a.Raw {
		if !ready() {
			return 1
		}
		term.UIWarn(stderr, "Forwarding %s to %s:%d without a key. Any process on this host can connect. Press Ctrl-C here to stop forwarding", l.Addr(), a.Name, a.Port)
		serveForward(l, dial, stderr)
		return 0
	}
	key, err := newForwardKey(a.KeyFile)
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	defer os.Remove(a.KeyFile)
	if !ready() {
		return 1
	}
	writeForwardReady(stderr, l.Addr().String(), a)
	srv := &http.Server{
		Handler:           forwardHandler(key, l.Addr(), a.Name, a.Port, dial, stderr),
		ReadHeaderTimeout: 10 * time.Second,
	}
	if err := srv.Serve(l); err != nil && !errors.Is(err, net.ErrClosed) {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	return 0
}

func forwardCheck(args []string, stdout, stderr io.Writer) int {
	args, asJSON := jsonFlag(args)
	if len(args) != 2 {
		fmt.Fprint(stderr, SynopsisOf("forward check"))
		return 2
	}
	m, ok := vmArg(args[0], stderr)
	if !ok {
		return 1
	}
	name := m.Name
	port, err := strconv.Atoi(args[1])
	if err != nil || port < 1 || port > 65535 {
		term.UIErr(stderr, fmt.Sprintf("bad port %q", args[1]))
		return 2
	}
	resp, err := daemon.CallTimeout(app.DaemonSocket, helperipc.Request{Op: helperipc.OpForwardCheck, Name: name, Port: port}, 15*time.Second)
	if err != nil {
		app.DaemonUnreachable(stderr, err)
		return 1
	}
	code := resp.ForwardCode
	if code == "" {
		term.UIErr(stderr, resp.Error)
		return 1
	}
	if asJSON {
		if rc := writeJSONObject(stdout, stderr, map[string]any{"name": name, "port": port, "code": code}); rc != 0 {
			return rc
		}
	}
	if code == proto.CodeOK {
		if !asJSON {
			term.UIOK(stdout, "TCP connection to %s:%d succeeded", name, port)
		}
		return 0
	}
	term.UIErr(stderr, resp.Error, app.ForwardCheckHint(code, resp.Error))
	return 1
}

// writeForwardReady names the key file, never the key, and points people at another
// terminal because this command keeps running.
func writeForwardReady(w io.Writer, addr string, a app.ForwardArgs) {
	term.UIOK(w, "Forwarding http://%s to %s:%d", addr, a.Name, a.Port)
	term.UIRows(w, [2]string{"Key File", a.KeyFile},
		[2]string{"Example", fmt.Sprintf(`curl -H "Authorization: Bearer $(cat %s)" http://%s/`, a.KeyFile, addr)})
	term.UINote(w, "Send requests from another terminal. Press Ctrl-C here to stop forwarding")
}

// forwardStdio joins stdin and stdout to a port in a VM, for ssh's ProxyCommand. No
// port opens here, so no key is needed: only uids allowed to use the CLI get this far.
// With an instance, the stream opens only to that boot of the VM.
func forwardStdio(name, instance, port string, login bool, stderr io.Writer) int {
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		term.UIErr(stderr, fmt.Sprintf("bad port %q", port))
		return 2
	}
	c, err := dialForwardTo(app.DaemonSocket, name, instance, p, login)
	if reportDaemonDial(stderr, err) {
		return 1
	}
	if err != nil {
		if instanceChanged(err) {
			term.UIErr(stderr, replacedText(name))
			return 1
		}
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	defer c.Close()
	done := make(chan struct{}, 2)
	go func() {
		io.Copy(c, os.Stdin)
		if cw, ok := c.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		}
	}()
	go func() { io.Copy(os.Stdout, c); done <- struct{}{} }()
	<-done
	return 0
}

// ParseForward takes NAME and PORT, with flags before or after them.
func ParseForward(args []string, stderr io.Writer) (app.ForwardArgs, error) {
	return parseForward(args, stderr, nil)
}

// parseForward is ParseForward with resolve, when set, turning the VM
// operand (a label or a hostname) into a hostname.
func parseForward(args []string, stderr io.Writer, resolve func(string) (string, error)) (app.ForwardArgs, error) {
	var a app.ForwardArgs
	fs := flag.NewFlagSet("forward", flag.ContinueOnError)
	fs.Usage = flagUsage(fs, stderr)
	fs.SetOutput(stderr)
	lf := fs.String("listen", "", "local address, on loopback (default 127.0.0.1:PORT)")
	kf := fs.String("key-file", "", "where to write this run's key (default ~/.config/scuro/forward-NAME-PORT.key)")
	raw := fs.Bool("raw", false, "forward plain TCP with no key. Any local program can connect")
	bg := fs.Bool("d", false, "keep running in the background, as a systemd user service")
	if err := fs.Parse(args); err != nil {
		return a, err
	}
	rest := fs.Args()
	if len(rest) > 2 {
		if err := fs.Parse(rest[2:]); err != nil {
			return a, err
		}
		if fs.NArg() != 0 {
			fmt.Fprint(stderr, forwardUsage)
			return a, flag.ErrHelp
		}
	}
	if len(rest) < 2 {
		fmt.Fprint(stderr, forwardUsage)
		return a, flag.ErrHelp
	}
	port, err := strconv.Atoi(rest[1])
	if err != nil || port < 1 || port > 65535 {
		return a, fmt.Errorf("bad port %q", rest[1])
	}
	name := vmName(rest[0])
	if resolve != nil {
		if name, err = resolve(rest[0]); err != nil {
			return a, err
		}
	}
	if !policy.ValidName(name) {
		return a, fmt.Errorf("%s is not a VM hostname", term.Quote(rest[0]))
	}
	listen := *lf
	if listen == "" {
		listen = net.JoinHostPort("127.0.0.1", rest[1])
	}
	ap, err := netip.ParseAddrPort(listen)
	if err != nil {
		return a, fmt.Errorf("-listen %q must be IP:PORT", listen)
	}
	if !ap.Addr().Unmap().IsLoopback() {
		return a, fmt.Errorf("-listen %q is not a loopback address", listen)
	}
	keyFile := *kf
	if keyFile == "" {
		keyFile = filepath.Join(app.DefaultKeyDir(), fmt.Sprintf("forward-%s-%d.key", name, port))
	}
	return app.ForwardArgs{Name: name, Port: port, Listen: listen, KeyFile: keyFile, Raw: *raw, Background: *bg}, nil
}

// newForwardKey makes a random key and writes it where only this user can read it.
func newForwardKey(path string) (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	key := hex.EncodeToString(b)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	// Remove first: an existing file might be readable by others, and a symlink
	// must not be written through.
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if _, err := f.WriteString(key + "\n"); err != nil {
		return "", err
	}
	return key, nil
}

// forwardHosts are the Host values that a request to the forward may carry: the
// names of loopback and the address the forward listens on, with its port. A
// client leaves out port 80, so there the bare names count too.
func forwardHosts(listen net.Addr) map[string]bool {
	a, ok := listen.(*net.TCPAddr)
	if !ok {
		return nil
	}
	hosts := map[string]bool{}
	for _, h := range []string{"127.0.0.1", "localhost", "::1", a.IP.String()} {
		hosts[net.JoinHostPort(h, strconv.Itoa(a.Port))] = true
		if a.Port == 80 {
			hosts[strings.TrimSuffix(net.JoinHostPort(h, ""), ":")] = true
		}
	}
	return hosts
}

// forwardHandler checks each request, then proxies it to the VM. The Host check
// stops DNS rebinding, where a web page reaches loopback under its own name. The
// key is what stops everything else, CORS preflights included.
func forwardHandler(key string, listen net.Addr, name string, port int, dial func() (net.Conn, error), stderr io.Writer) http.Handler {
	target := &url.URL{Scheme: "http", Host: net.JoinHostPort(name+".scuro", strconv.Itoa(port))}
	proxy := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(target)
			r.Out.Host = net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
			r.Out.Header.Del("Authorization")
		},
		Transport: &http.Transport{
			DialContext:       func(context.Context, string, string) (net.Conn, error) { return dial() },
			DisableKeepAlives: true,
		},
		FlushInterval: -1, // token streams must arrive as they are made
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			term.UIErr(stderr, term.ErrText(err))
			http.Error(w, "could not reach the VM", http.StatusBadGateway)
		},
	}
	want := []byte("Bearer " + key)
	hosts := forwardHosts(listen)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !hosts[strings.ToLower(r.Host)] {
			http.Error(w, "wrong Host", http.StatusForbidden)
			return
		}
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), want) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "this forward needs its key", http.StatusUnauthorized)
			return
		}
		proxy.ServeHTTP(w, r)
	})
}

// dialForward asks the daemon for a stream to a port in a VM.
func dialForward(socket, name string, port int) (net.Conn, error) {
	return dialForwardTo(socket, name, "", port, false)
}

// dialForwardTo opens a stream to a port in one boot of a VM: the daemon
// refuses it when instance is no longer the boot running under name. An
// empty instance takes whichever boot runs. login marks an SSH login without a
// tunnel, see helperipc.OpForwardLogin.
func dialForwardTo(socket, name, instance string, port int, login bool) (net.Conn, error) {
	if instance == "" {
		return app.DialStream(socket, helperipc.Request{Op: helperipc.OpForward, Name: name, Port: port})
	}
	req := helperipc.Request{Op: helperipc.OpForwardBound, Name: name, Port: port, ExpectedInstance: instance}
	if login {
		req.Op = helperipc.OpForwardLogin
		c, err := app.DialStream(socket, req)
		if err == nil || !helperipc.IsOldDaemon(req.Op, err.Error()) {
			return c, err
		}
		// A service from before the block of one VM: a login is a forward there.
		req.Op = helperipc.OpForwardBound
	}
	return app.DialStream(socket, req)
}

// instanceChanged reports a refusal because the VM restarted or another
// boot took its name.
func instanceChanged(err error) bool {
	return err != nil && strings.HasSuffix(err.Error(), ": "+proto.CodeInstanceChanged)
}

// replacedText says that a connection was cancelled because the VM changed.
func replacedText(name string) string {
	return "Cannot connect to " + name + ". The VM restarted or was replaced after it was selected"
}

// validInstance reports whether s can be a boot's instance ID.
func validInstance(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

func serveForward(l net.Listener, dial func() (net.Conn, error), stderr io.Writer) {
	for {
		c, err := accept.Next(l, nil)
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			out, err := dial()
			if err != nil {
				term.UIErr(stderr, term.ErrText(err))
				return
			}
			defer out.Close()
			pipeForward(c, out)
		}()
	}
}

func pipeForward(a, b net.Conn) {
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		}
		done <- struct{}{}
	}
	go cp(a, b)
	go cp(b, a)
	<-done
	<-done
}
