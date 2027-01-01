package cli

import (
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/term"
)

var consoleUsage = usageOf("console")

// detachKey is Ctrl-]. Typed once, it starts the leave sequence: "q" leaves, also
// with Ctrl still held or as a capital, a second Ctrl-] sends one Ctrl-] to the
// guest, anything else is passed on. The other way out is the one ssh uses, for
// keyboards without an easy Ctrl-]: at the start of a line, "~" then "." leaves,
// and "~" and any other key are passed on. Inside an ssh session, ssh reads "~."
// first, so there it is "~~.", of which ssh passes "~." on. Without ssh, "~~."
// leaves too, so the messages name only that one: over ssh, "~." would end the
// ssh session.
const detachKey = 0x1d

// consoleKeys filters what is typed at the terminal before it reaches the guest.
type consoleKeys struct {
	// tildeOnly: Ctrl-] is a key like any other. Programs with a terminal use it.
	tildeOnly bool

	ctrl    bool // Ctrl-] was typed
	tildes  int  // how many "~" were typed at the start of a line and are held back
	midLine bool // the last key sent was not a line break
}

// feed returns the bytes to send to the guest and whether the user asked to
// leave. Bytes after the leave sequence are dropped.
func (k *consoleKeys) feed(in []byte) (out []byte, leave bool) {
	send := func(b ...byte) {
		out = append(out, b...)
		last := b[len(b)-1]
		k.midLine = last != '\r' && last != '\n'
	}
	for _, b := range in {
		switch {
		case k.ctrl:
			k.ctrl = false
			switch b {
			case 'q', 'Q', 'q' & 0x1f:
				return out, true
			case detachKey:
				send(detachKey)
			default:
				send(detachKey, b)
			}
		case k.tildes > 0:
			switch {
			case b == '.':
				return out, true
			case b == '~' && k.tildes == 1:
				k.tildes = 2
				continue
			}
			k.tildes = 0
			send('~', b) // also for "~~"
		case b == detachKey && !k.tildeOnly:
			k.ctrl = true
		case b == '~' && !k.midLine:
			k.tildes = 1
		default:
			send(b)
		}
	}
	return out, false
}

// consoleFlush is how long the guest gets to take what was typed before the keys
// to leave.
const consoleFlush = time.Second

// streamConsole joins in and out to the guest's serial port on conn until the
// guest side ends, which is no error, the user leaves, or the guest takes nothing
// of a large input. conn is closed on return.
func streamConsole(conn net.Conn, in io.Reader, out io.Writer) error {
	typed := newTypedInput()
	shown, sent := make(chan struct{}), make(chan struct{})
	ended := make(chan error, 1)
	go func() {
		var keys consoleKeys
		buf := make([]byte, 4<<10)
		for {
			n, err := in.Read(buf)
			b, leave := keys.feed(buf[:n])
			if !typed.add(b, shown) {
				ended <- errInputStuck
				return
			}
			if leave || err != nil { // or the terminal went away
				ended <- errLeftTerminal
				return
			}
		}
	}()
	done := make(chan struct{})
	go func() {
		defer close(sent)
		typed.send(done, 4<<10, func(b []byte) error {
			_, err := conn.Write(b)
			if err != nil {
				conn.Close() // the guest side ended
			}
			return err
		})
	}()
	go func() {
		io.Copy(out, conn)
		close(shown)
	}()
	var err error
	select {
	case err = <-ended:
	case <-shown:
	}
	close(done)
	if err == errLeftTerminal {
		select {
		case <-sent:
		case <-shown:
		case <-time.After(consoleFlush):
		}
	}
	conn.Close()
	<-shown
	return err
}

// termReader reads keys from a terminal in raw mode and gives up (io.EOF) once
// stop is closed, so a reader left over after the session never eats a key
// meant for the shell.
type termReader struct {
	f    *os.File
	stop <-chan struct{}
}

func (r termReader) Read(p []byte) (int, error) {
	for {
		select {
		case <-r.stop:
			return 0, io.EOF
		default:
		}
		n, err := term.ReadInput(r.f, p)
		if n > 0 || err != nil {
			return n, err
		}
	}
}

func consoleCmd(args []string, stdout, stderr io.Writer) int {
	raw := false
	if len(args) == 2 && args[0] == "-raw" {
		raw, args = true, args[1:]
	}
	if len(args) != 1 || args[0] == "" || args[0][0] == '-' {
		fmt.Fprint(stderr, consoleUsage)
		return 2
	}
	name := args[0]
	conn, err := app.DialStream(app.DaemonSocket, helperipc.Request{Op: helperipc.OpConsole, Name: name})
	if reportDaemonDial(stderr, err) {
		return 1
	}
	if err != nil {
		term.UIErr(stderr, term.ErrText(err), "Check that the VM is running: scuro ps")
		return 1
	}
	_, quit, unwatch := term.WatchSignals()
	defer unwatch() // after the terminal is back
	restore, err := term.MakeRaw(int(os.Stdin.Fd()))
	if err != nil {
		conn.Close()
		term.UIErr(stderr, "the console needs a terminal")
		return 1
	}
	fmt.Fprintf(stderr, "Connected to %s. Press Enter for a prompt. To disconnect, press Ctrl-] then q, or press Enter and type ~~. The VM keeps running.\r\n", name)
	stop := make(chan struct{})
	go func() {
		select {
		case <-quit:
			conn.Close()
		case <-stop:
		}
	}()
	// The guest controls what it prints, so by default escape sequences that act
	// on the terminal (clipboard, title, reports) are removed.
	var shown io.Writer = newConsoleFilter(stdout)
	if raw {
		shown = stdout
	}
	err = streamConsole(conn, termReader{os.Stdin, stop}, shown)
	close(stop)
	if err == errInputStuck {
		discardInput(os.Stdin)
	}
	restoreTerminal(shown)
	restore()
	switch err {
	case errLeftTerminal:
		fmt.Fprintf(stderr, "\nLeft the console of %s.\n", name)
	case errInputStuck:
		fmt.Fprintln(stderr)
		term.UIErr(stderr, fmt.Sprintf("%s did not take the input, so Scuro closed its console. The VM keeps running", name))
		return 1
	default:
		fmt.Fprintf(stderr, "\nThe console of %s closed.\n", name)
	}
	return 0
}
