// Hakhamaneh Tunnel control panel.
//
// Subcommands:
//
//	hakhamaneh-panel serve --config FILE
//	hakhamaneh-panel setup --config FILE --address ADDR --port PORT --username USER --cert FILE --key FILE
//	    (the password is read from stdin, first line)
//	hakhamaneh-panel engine                 (tunnel core; answers are read from stdin)
//	hakhamaneh-panel random-engine          (Random Tunnel core; JSON config on stdin)
//	hakhamaneh-panel version
package main

import (
	"bufio"
	"crypto/tls"
	"flag"
	"fmt"
	"os"
	"strings"
)

// version is injected at build time with -ldflags "-X main.version=vX.Y.Z".
var version = "dev"

func usage() {
	fmt.Fprintln(os.Stderr, "Hakhamaneh Tunnel panel", version)
	fmt.Fprintln(os.Stderr, "usage:")
	fmt.Fprintln(os.Stderr, "  hakhamaneh-panel serve --config FILE")
	fmt.Fprintln(os.Stderr, "  hakhamaneh-panel setup --config FILE --address ADDR --port PORT --username USER --cert FILE --key FILE")
	fmt.Fprintln(os.Stderr, "  hakhamaneh-panel engine")
	fmt.Fprintln(os.Stderr, "  hakhamaneh-panel random-engine")
	fmt.Fprintln(os.Stderr, "  hakhamaneh-panel version")
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "serve":
		err = cmdServe(os.Args[2:])
	case "engine":
		err = runEngine(os.Stdin)
	case "random-engine":
		err = runRandomEngine(os.Stdin)
	case "setup":
		err = cmdSetup(os.Args[2:])
	case "version", "--version", "-v":
		fmt.Println(version)
	default:
		usage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfigPath, "path to the config file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		return err
	}
	return runServer(*cfgPath, cfg)
}

func cmdSetup(args []string) error {
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfigPath, "path to the config file")
	address := fs.String("address", "", "domain or IPv4 address of this server")
	port := fs.Int("port", 8443, "HTTPS port of the panel")
	username := fs.String("username", "admin", "administrator username")
	cert := fs.String("cert", "", "TLS certificate file (PEM)")
	key := fs.String("key", "", "TLS private key file (PEM)")
	keep := fs.Bool("keep-credentials", false, "keep the existing administrator username and password")
	if err := fs.Parse(args); err != nil {
		return err
	}

	addr := strings.ToLower(strings.TrimSpace(*address))
	if !validAddress(addr) {
		return fmt.Errorf("invalid address %q: use a domain or an IPv4 address", *address)
	}
	if *port < 1 || *port > 65535 {
		return fmt.Errorf("port must be between 1 and 65535")
	}
	if *port == 80 {
		return fmt.Errorf("port 80 is reserved for certificate renewal; choose another port")
	}
	for _, p := range []string{*cert, *key} {
		info, err := os.Stat(p)
		if err != nil {
			return fmt.Errorf("file not found: %w", err)
		}
		if info.IsDir() {
			return fmt.Errorf("%s is a directory, not a certificate file", p)
		}
	}
	if _, err := tls.LoadX509KeyPair(*cert, *key); err != nil {
		return fmt.Errorf("the certificate and key do not form a valid pair: %w", err)
	}

	var user, hash string
	if *keep {
		old, err := loadConfig(*cfgPath)
		if err != nil {
			return fmt.Errorf("the existing configuration cannot be read: %w", err)
		}
		if old.Username == "" || old.PasswordHash == "" {
			return fmt.Errorf("no administrator account exists yet")
		}
		user, hash = old.Username, old.PasswordHash
	} else {
		if !usernameRe.MatchString(*username) {
			return fmt.Errorf("username must be 3-32 letters, digits, dot, dash or underscore")
		}
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && line == "" {
			return fmt.Errorf("the password must be provided on stdin")
		}
		password := strings.TrimRight(line, "\r\n")
		if err := validatePassword(password); err != nil {
			return err
		}
		h, err := hashPassword(password)
		if err != nil {
			return err
		}
		user, hash = *username, h
	}

	cfg := &Config{
		Address:      addr,
		Port:         *port,
		Username:     user,
		PasswordHash: hash,
		CertFile:     *cert,
		KeyFile:      *key,
		ProfilesDir:  defaultProfilesDir,
		Healthcheck:  Healthcheck{Enabled: false, Interval: 1},
	}
	// Keep the auto-restart settings and profiles directory if the file
	// already exists (re-running setup must not orphan existing tunnels).
	if old, err := loadConfig(*cfgPath); err == nil {
		cfg.Healthcheck = old.Healthcheck
		if old.ProfilesDir != "" {
			cfg.ProfilesDir = old.ProfilesDir
		}
	}

	if err := saveConfig(*cfgPath, cfg); err != nil {
		return err
	}
	fmt.Println("panel settings saved to", *cfgPath)
	return nil
}
