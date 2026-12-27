// Package quorum runs three real hanzod processes side by side, puts load on
// them with the etcd client K3s uses, disturbs them, and then compares what the
// clients were told with what every store holds.
package quorum

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Node is one hanzod process with a data directory of its own.
type Node struct {
	ID      string
	Etcd    string
	Peer    string
	Metrics string

	bin string
	dir string
	env []string
	cmd *exec.Cmd
}

// Cluster is three nodes that know each other.
type Cluster struct {
	t     *testing.T
	Nodes []*Node
	// Logs is what has been read from each node's log so far.
	Logs map[string][]Event
	// Relays stand between the nodes, one for each direction, if there are any.
	Relays []*Relay
}

// program is the hanzod under test.
func program(t *testing.T) string {
	bin := os.Getenv("HANZOD")
	if bin == "" {
		t.Fatal("HANZOD must name the hanzod binary to test")
	}
	return bin
}

// place gives node i of cluster number net its addresses. On Linux every node
// has two loopback addresses of its own, one that the other nodes know and one
// for its clients, and the ports of production; elsewhere the nodes share
// 127.0.0.1 and differ in the port.
func place(net, i int) (etcd, peer, metrics string) {
	if runtime.GOOS == "linux" {
		known, own := fmt.Sprintf("127.%d.0.%d", 20+net, i+1), fmt.Sprintf("127.%d.1.%d", 20+net, i+1)
		return own + ":2379", known + ":2380", own + ":2381"
	}
	base := 21000 + net*100 + i*10
	at := func(p int) string { return fmt.Sprintf("127.0.0.1:%d", base+p) }
	return at(0), at(1), at(2)
}

// Start brings up three nodes with the timings of production and waits until
// they agree on a writer. Clusters with different numbers do not touch.
func Start(t *testing.T, net int) *Cluster {
	t.Helper()
	return start(t, net, false)
}

// StartRelayed does the same with a relay on every way from one node to another.
func StartRelayed(t *testing.T, net int) *Cluster {
	t.Helper()
	return start(t, net, true)
}

func start(t *testing.T, net int, relayed bool) *Cluster {
	t.Helper()
	bin := program(t)
	c := &Cluster{t: t, Logs: map[string][]Event{}}
	for i, id := range []string{"a", "b", "c"} {
		n := &Node{ID: id, bin: bin, dir: filepath.Join(t.TempDir(), id)}
		n.Etcd, n.Peer, n.Metrics = place(net, i)
		if err := os.MkdirAll(n.dir, 0o700); err != nil {
			t.Fatal(err)
		}
		c.Nodes = append(c.Nodes, n)
	}
	t.Cleanup(c.stop)
	for i, n := range c.Nodes {
		var peers []string
		for j, p := range c.Nodes {
			at := p.Peer
			if relayed && i != j {
				at = between(net, i, j)
				c.Relays = append(c.Relays, relay(t, at, n.ID, p.ID, p.Peer))
			}
			peers = append(peers, p.ID+"@"+at)
		}
		dsn := fmt.Sprintf("quasar://%s?node-id=%s&listen=%s&advertise=%s&peers=%s&quorum=2"+
			"&heartbeat-interval=500ms&lease-timeout=15s&rpc-timeout=15s&sync=true",
			filepath.Join(n.dir, "ha"), n.ID, n.Peer, n.Peer, strings.Join(peers, ","))
		n.env = []string{
			"PATH=" + os.Getenv("PATH"),
			"HOME=" + n.dir,
			"HANZO_DATA_DIR=" + n.dir,
			"HANZO_HA_ENABLED=1",
			"HANZO_HA_ENDPOINT=" + dsn,
			"HANZO_HA_LISTEN_ADDRESS=" + n.Etcd,
			"HANZO_HA_METRICS_BIND_ADDRESS=" + n.Metrics,
			"RUST_BACKTRACE=1",
		}
	}
	for _, n := range c.Nodes {
		n.start(t)
	}
	c.Settled()
	return c
}

func (n *Node) start(t *testing.T) {
	t.Helper()
	out, err := os.OpenFile(n.logfile(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	n.cmd = exec.Command(n.bin, "ha-serve")
	n.cmd.Env, n.cmd.Dir = n.env, n.dir
	// A process group of its own. gVisor, where the runners live, hangs up a whole
	// group when one member stands still and any other ends.
	n.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	n.cmd.Stdout, n.cmd.Stderr = out, out
	if err := n.cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", n.ID, err)
	}
}

func (n *Node) logfile() string { return filepath.Join(n.dir, "hanzod.log") }

// Sleep stops the process where it stands: the kernel still accepts its
// connections, nothing answers, and the clock goes on without it.
func (n *Node) Sleep(t *testing.T) {
	t.Helper()
	if err := n.cmd.Process.Signal(syscall.SIGSTOP); err != nil {
		t.Fatalf("stop %s: %v", n.ID, err)
	}
	for range 100 {
		if n.state() == "T" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%s does not stand still: state %q", n.ID, n.state())
}

// Wake lets the process go on.
func (n *Node) Wake(t *testing.T) {
	t.Helper()
	if err := n.cmd.Process.Signal(syscall.SIGCONT); err != nil {
		t.Fatalf("wake %s: %v", n.ID, err)
	}
}

// Halt ends the process with the signal and waits until it is gone.
func (n *Node) Halt(t *testing.T, sig syscall.Signal) {
	t.Helper()
	if err := n.cmd.Process.Signal(sig); err != nil {
		t.Fatalf("end %s: %v", n.ID, err)
	}
	gone := make(chan struct{})
	go func() {
		_ = n.cmd.Wait()
		close(gone)
	}()
	select {
	case <-gone:
	case <-time.After(time.Minute):
		t.Fatalf("%s is still there a minute after %s", n.ID, sig)
	}
}

// state is the first letter of the process state; T is stopped.
func (n *Node) state() string {
	out, err := exec.Command("ps", "-o", "state=", "-p", fmt.Sprint(n.cmd.Process.Pid)).Output()
	if s := strings.TrimSpace(string(out)); err == nil && s != "" {
		return s[:1]
	}
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", n.cmd.Process.Pid))
	if err != nil {
		return ""
	}
	_, rest, _ := strings.Cut(string(raw), ") ")
	return rest[:min(1, len(rest))]
}

// Status is what a node says about itself.
type Status struct {
	Writer   string   `json:"writer_id"`
	Quorum   bool     `json:"has_quorum"`
	Term     uint64   `json:"term"`
	Revision int64    `json:"current_revision"`
	Alive    []string `json:"alive_peers"`
	Error    string   `json:"last_sync_error"`
}

// Status asks the node; it fails when the node does not answer within a second.
func (n *Node) Status() (Status, error) {
	var st Status
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+n.Metrics+"/healthz", nil)
	if err != nil {
		return st, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return st, err
	}
	defer resp.Body.Close()
	return st, json.NewDecoder(resp.Body).Decode(&st)
}

// Settled waits until every node sees all three and names the same writer, and
// returns that writer. A node that lost writes to a sleeping writer passes it
// over for up to two minutes, so this may take longer than the sleep.
func (c *Cluster) Settled() *Node {
	c.t.Helper()
	const limit = 4 * time.Minute
	deadline := time.Now().Add(limit)
	for {
		writer, agree := "", true
		var seen []string
		for _, n := range c.Nodes {
			st, err := n.Status()
			seen = append(seen, fmt.Sprintf("%s: %+v %v", n.ID, st, err))
			if writer == "" {
				writer = st.Writer
			}
			agree = agree && err == nil && st.Quorum && len(st.Alive) == 3 && st.Writer != "" && st.Writer == writer
		}
		if agree {
			return c.node(writer)
		}
		if time.Now().After(deadline) {
			c.t.Fatalf("no agreement on a writer after %s:\n%s\n%s", limit, strings.Join(seen, "\n"), c.tail(40))
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func (c *Cluster) node(id string) *Node {
	for _, n := range c.Nodes {
		if n.ID == id {
			return n
		}
	}
	c.t.Fatalf("no node %q", id)
	return nil
}

// Others are the nodes besides n.
func (c *Cluster) Others(n *Node) []*Node {
	var out []*Node
	for _, o := range c.Nodes {
		if o != n {
			out = append(out, o)
		}
	}
	return out
}

func (c *Cluster) stop() {
	for _, n := range c.Nodes {
		if n.cmd != nil && n.cmd.Process != nil {
			_ = n.cmd.Process.Signal(syscall.SIGCONT)
			_ = n.cmd.Process.Kill()
			_ = n.cmd.Wait()
		}
	}
	if c.t.Failed() {
		c.t.Log(c.tail(200))
	}
}

// tail is the end of every node's log.
func (c *Cluster) tail(lines int) string {
	var b strings.Builder
	for _, n := range c.Nodes {
		raw, _ := os.ReadFile(n.logfile())
		all := strings.Split(strings.TrimSpace(string(raw)), "\n")
		fmt.Fprintf(&b, "--- %s ---\n%s\n", n.ID, strings.Join(all[max(0, len(all)-lines):], "\n"))
	}
	return b.String()
}
