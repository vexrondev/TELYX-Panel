package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"telyx/internal/manage"
	"telyx/internal/panel"
	"telyx/web"
)

const (
	defaultStateDir = "/var/lib/telyx"
	defaultPanel    = "127.0.0.1:8080"
	shutdownWait    = 10 * time.Second
)

var version = manage.Version

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:], os.Stdin, os.Stdout); err != nil {
		log.Print(err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, input io.Reader, output io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: telyx {serve,set-password,health,--version,--panel-revision}")
	}
	switch args[0] {
	case "serve":
		return serve(ctx, args[1:])
	case "set-password":
		return changePassword(args[1:], input)
	case "health":
		return probe(ctx, args[1:], output)
	case "--version", "version":
		_, err := fmt.Fprintln(output, version)
		return err
	case "--panel-revision":
		_, err := fmt.Fprintln(output, web.PanelRevision())
		return err
	case "--help", "-h", "help":
		_, err := fmt.Fprintln(output, "Usage: telyx {serve,set-password,health,--version,--panel-revision}. Run a command with --help for its options.")
		return err
	default:
		return fmt.Errorf("unknown TELYX command %q", args[0])
	}
}

func parseFlags(flags *flag.FlagSet, args []string) error {
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("%s does not accept positional arguments", flags.Name())
	}
	return nil
}

func panelAddress(value string) (string, error) {
	host, port, err := net.SplitHostPort(value)
	if err != nil {
		return "", fmt.Errorf("invalid panel address: %w", err)
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	address, err := netip.ParseAddrPort(net.JoinHostPort(host, port))
	if err != nil || !address.Addr().IsLoopback() {
		return "", errors.New("panel address must be a loopback IP and numeric port")
	}
	return address.String(), nil
}

func changePassword(args []string, input io.Reader) error {
	flags := flag.NewFlagSet("set-password", flag.ContinueOnError)
	stateDir := flags.String("state-dir", defaultStateDir, "directory for TELYX data")
	username := flags.String("user", "admin", "panel account username")
	readStdin := flags.Bool("password-stdin", false, "read a single password line from standard input")
	replaceUser := flags.String("replace-user", "", "remove this existing administrator after setting the new one")
	if err := parseFlags(flags, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if !*readStdin {
		return errors.New("supply the panel password via --password-stdin")
	}
	const maxInput = 4098
	password, err := bufio.NewReader(io.LimitReader(input, maxInput)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("read password: %w", err)
	}
	if len(password) == maxInput {
		return errors.New("password input is too long")
	}
	password = strings.TrimSuffix(password, "\n")
	return panel.SetPasswordReplacing(*stateDir, *username, password, *replaceUser)
}

type healthReply struct {
	Service       string `json:"service"`
	Status        string `json:"status"`
	Version       string `json:"version"`
	PanelRevision string `json:"panelRevision"`
}

func healthResponse(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-TELYX-Panel-Revision", web.PanelRevision())
	_ = json.NewEncoder(w).Encode(healthReply{Service: "telyx", Status: "ok", Version: version, PanelRevision: web.PanelRevision()})
}

func probe(ctx context.Context, args []string, output io.Writer) error {
	flags := flag.NewFlagSet("health", flag.ContinueOnError)
	panelAddr := flags.String("panel-addr", defaultPanel, "loopback panel address")
	if err := parseFlags(flags, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	address, err := panelAddress(*panelAddr)
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+address+"/healthz", nil)
	if err != nil {
		return err
	}
	client := http.Client{
		Timeout:   2 * time.Second,
		Transport: &http.Transport{},
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("TELYX health check: %w", err)
	}
	defer response.Body.Close()
	var status healthReply
	if response.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(response.Body, 4096)).Decode(&status) != nil || status.Service != "telyx" || status.Status != "ok" {
		return errors.New("unexpected TELYX health response")
	}
	if status.PanelRevision != web.PanelRevision() {
		return errors.New("the running TELYX panel does not match the installed UI build")
	}
	if status.Version != version {
		return fmt.Errorf("running TELYX version %q does not match installed version %q", status.Version, version)
	}
	_, err = fmt.Fprintf(output, "TELYX is listening on both configured addresses. Panel revision: %s\n", status.PanelRevision)
	return err
}

func serve(ctx context.Context, args []string) (result error) {
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	stateDir := flags.String("state-dir", defaultStateDir, "directory for TELYX data")
	panelAddr := flags.String("panel-addr", defaultPanel, "loopback HTTP panel address")
	proxyAddr := flags.String("proxy-addr", ":443", "TCP address for the Telegram proxy")
	publicHost := flags.String("public-host", "", "public proxy host used when generating links")
	if err := parseFlags(flags, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	address, err := panelAddress(*panelAddr)
	if err != nil {
		return err
	}
	panelListener, err := net.Listen("tcp", address)
	if err != nil {
		return fmt.Errorf("listen for panel: %w", err)
	}
	defer panelListener.Close()
	proxyListener, err := net.Listen("tcp", *proxyAddr)
	if err != nil {
		return fmt.Errorf("listen for proxy: %w", err)
	}
	defer proxyListener.Close()
	proxyPort := proxyListener.Addr().(*net.TCPAddr).Port
	store, err := manage.Open(*stateDir, *publicHost, proxyPort)
	if err != nil {
		return fmt.Errorf("load TELYX management state: %w", err)
	}
	store.SetBuildVersion(version)
	if advertised := strings.TrimSpace(os.Getenv("TELYX_MIDDLE_PUBLIC_IP")); advertised != "" {
		if address, err := netip.ParseAddr(advertised); err == nil && address.Zone() == "" && address.IsGlobalUnicast() && !address.IsPrivate() {
			store.SetMiddleProxyPublicIP(address)
		} else {
			log.Print("Ignoring invalid TELYX_MIDDLE_PUBLIC_IP; direct MTProto remains available")
		}
	}
	defer func() { result = errors.Join(result, store.Close()) }()
	panelHandler, err := panel.New(panel.Config{StateDir: *stateDir, Assets: web.Assets(), API: store, SessionTTL: store.SessionTTL})
	if err != nil {
		return fmt.Errorf("load TELYX web panel: %w", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", healthResponse)
	mux.Handle("/", panelHandler)
	server := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	log.Printf("TELYX panel listening on http://%s, proxy listening on %s", panelListener.Addr(), proxyListener.Addr())
	store.SetProxyOnline(true)
	defer store.SetProxyOnline(false)
	return runServers(ctx, server, panelListener, proxyListener, store)
}

func runServers(ctx context.Context, server *http.Server, panelListener, proxyListener net.Listener, store *manage.Store) error {
	child, cancel := context.WithCancel(ctx)
	defer cancel()
	store.StartInbounds(child, proxyListener.Addr().(*net.TCPAddr))
	results := make(chan error, 2)
	go func() {
		err := server.Serve(panelListener)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			results <- fmt.Errorf("panel service: %w", err)
			return
		}
		results <- nil
	}()
	go func() {
		err := store.ServeProxy(child, proxyListener)
		if err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, context.Canceled) {
			results <- fmt.Errorf("proxy service: %w", err)
			return
		}
		results <- nil
	}()
	var runErr error
	pending := 2
	select {
	case <-ctx.Done():
	case runErr = <-results:
		pending--
		if runErr == nil && ctx.Err() == nil {
			runErr = errors.New("a TELYX service exited unexpectedly")
		}
	}
	cancel()
	_ = proxyListener.Close()
	shutdown, stop := context.WithTimeout(context.Background(), shutdownWait)
	defer stop()
	if err := server.Shutdown(shutdown); err != nil {
		_ = server.Close()
		runErr = errors.Join(runErr, err)
	}
	for ; pending > 0; pending-- {
		select {
		case err := <-results:
			runErr = errors.Join(runErr, err)
		case <-shutdown.Done():
			return errors.Join(runErr, shutdown.Err())
		}
	}
	return runErr
}
