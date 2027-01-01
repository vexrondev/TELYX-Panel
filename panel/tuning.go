package main

import (
	"log"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"
)

const bbrModulesFile = "/etc/modules-load.d/hakhamaneh-tunnel-bbr.conf"

var kernelReleaseRe = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,128}$`)

// tuningJob is the single background job that applies the TCP settings.
type tuningJob struct {
	mu      sync.Mutex
	state   string // idle | running | done | partial | failed
	message string
	bbr     bool
}

// tuningStatus is the copy of the job state sent to the browser.
type tuningStatus struct {
	State   string `json:"state"`
	Message string `json:"message"`
	BBR     bool   `json:"bbr"`
}

func (j *tuningJob) set(state, message string, bbr bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.state = state
	j.message = message
	j.bbr = bbr
}

func (j *tuningJob) snapshot() tuningStatus {
	j.mu.Lock()
	defer j.mu.Unlock()
	return tuningStatus{State: j.state, Message: j.message, BBR: j.bbr}
}

func (s *server) handleTuningStart(w http.ResponseWriter, r *http.Request) {
	s.tuning.mu.Lock()
	if s.tuning.state == "running" {
		s.tuning.mu.Unlock()
		writeError(w, http.StatusConflict, "Tuning is already in progress.")
		return
	}
	s.tuning.state = "running"
	s.tuning.message = "Starting…"
	s.tuning.mu.Unlock()

	go s.guardTuning(s.applyTuning)
	writeJSON(w, http.StatusAccepted, map[string]bool{"ok": true})
}

func (s *server) handleTuningStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.tuning.snapshot())
}

func hasCommand(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

func bbrLoaded() bool {
	available, _ := kernelBBR()
	return available
}

// ensureBBR makes BBR available if at all possible. It tries, in order:
// loading the module, then installing linux-modules-extra for the running
// kernel and loading it. If both fail it returns false with the reason.
func ensureBBR(progress func(string), aptMu *sync.Mutex) (bool, string) {
	if bbrLoaded() {
		return true, ""
	}

	progress("Loading the BBR module…")
	_, _ = runCombined(time.Minute, "modprobe", "tcp_bbr")
	if bbrLoaded() {
		return true, ""
	}

	release, err := exec.Command("uname", "-r").Output()
	kernel := strings.TrimSpace(string(release))
	if err == nil && kernelReleaseRe.MatchString(kernel) && hasCommand("apt-get") {
		progress("Installing the kernel module package. This can take a few minutes…")
		// aptMu is shared with the domain job: two apt runs at once would
		// fight over the dpkg lock and both fail.
		aptMu.Lock()
		defer aptMu.Unlock()
		_, _ = runCombined(aptTimeout, "apt-get", "update")
		// Ubuntu ships the module in linux-modules-extra, Debian in the
		// kernel image package itself.
		installed := false
		for _, pkg := range []string{"linux-modules-extra-" + kernel, "linux-image-" + kernel} {
			if out, ierr := runCombined(aptTimeout, "apt-get", "install", "-y", pkg); ierr != nil {
				log.Printf("%s install failed: %s", pkg, out)
			} else {
				installed = true
				break
			}
		}
		_ = installed
		progress("Loading the BBR module…")
		_, _ = runCombined(time.Minute, "modprobe", "tcp_bbr")
		if bbrLoaded() {
			return true, ""
		}
	}

	return false, "BBR cannot be enabled on this server. Its kernel does not provide the BBR module, and it could not be installed. This usually happens on shared or custom VPS kernels. The buffer settings were applied instead."
}

func (s *server) applyTuning() {
	ok, reason := ensureBBR(func(msg string) { s.tuning.set("running", msg, false) }, &s.aptMu)

	content := sysctlBuffers
	persistent := true
	if ok {
		content = sysctlBBR
		if err := os.MkdirAll("/etc/modules-load.d", 0o755); err != nil {
			log.Printf("could not create /etc/modules-load.d: %v", err)
			persistent = false
		} else if err := os.WriteFile(bbrModulesFile, []byte("tcp_bbr\n"), 0o644); err != nil {
			log.Printf("could not make the BBR module persistent: %v", err)
			persistent = false
		}
	}
	if err := os.WriteFile(sysctlFile, []byte(content), 0o644); err != nil {
		log.Printf("could not write %s: %v", sysctlFile, err)
		s.tuning.set("failed", "The TCP settings file could not be written. See the panel logs.", false)
		return
	}

	if ok {
		if out, err := runCombined(time.Minute, "sysctl", "-w",
			"net.core.default_qdisc=fq", "net.ipv4.tcp_congestion_control=bbr"); err != nil {
			log.Printf("sysctl -w failed: %s", out)
		}
	}
	if out, err := runCombined(time.Minute, "sysctl", "-p", sysctlFile); err != nil {
		log.Printf("sysctl -p failed: %s", out)
		s.tuning.set("failed", "The TCP settings could not be applied. See the panel logs.", ok)
		return
	}

	if !ok {
		s.tuning.set("partial", reason, false)
		return
	}
	if _, active := kernelBBR(); active {
		if persistent {
			s.tuning.set("done", "BBR is active. The setting is kept after a reboot.", true)
		} else {
			s.tuning.set("partial", "BBR is active now, but it could not be made persistent, so it may not survive a reboot. See the panel logs.", true)
		}
		return
	}
	s.tuning.set("failed", "BBR is loaded but not active yet. Reboot the server, then apply again.", true)
}

// handleTuningDisable returns the server to the standard congestion control.
func (s *server) handleTuningDisable(w http.ResponseWriter, r *http.Request) {
	s.tuning.mu.Lock()
	if s.tuning.state == "running" {
		s.tuning.mu.Unlock()
		writeError(w, http.StatusConflict, "Tuning is already in progress.")
		return
	}
	s.tuning.state = "running"
	s.tuning.message = "Starting…"
	s.tuning.mu.Unlock()

	go s.guardTuning(s.disableBBR)
	writeJSON(w, http.StatusAccepted, map[string]bool{"ok": true})
}

// disableBBR removes the BBR settings and switches to cubic. The buffer
// settings are kept, and the module is left loaded because it is harmless.
func (s *server) disableBBR() {
	s.tuning.set("running", "Restoring the standard congestion control…", true)

	if err := os.Remove(bbrModulesFile); err != nil && !os.IsNotExist(err) {
		log.Printf("could not remove %s: %v", bbrModulesFile, err)
	}
	if err := os.WriteFile(sysctlFile, []byte(sysctlBuffers), 0o644); err != nil {
		log.Printf("could not write %s: %v", sysctlFile, err)
		s.tuning.set("failed", "The TCP settings file could not be written. See the panel logs.", true)
		return
	}
	if out, err := runCombined(time.Minute, "sysctl", "-w",
		"net.ipv4.tcp_congestion_control=cubic", "net.core.default_qdisc=fq_codel"); err != nil {
		log.Printf("sysctl -w failed: %s", out)
	}
	if out, err := runCombined(time.Minute, "sysctl", "-p", sysctlFile); err != nil {
		log.Printf("sysctl -p failed: %s", out)
		s.tuning.set("failed", "The TCP settings could not be applied. See the panel logs.", true)
		return
	}
	if _, active := kernelBBR(); active {
		s.tuning.set("partial", "BBR is still active. Reboot the server to finish disabling it.", true)
		return
	}
	s.tuning.set("done", "BBR is disabled. The standard congestion control is active.", false)
}

// guardTuning runs a tuning job and turns a panic into a visible failure,
// instead of leaving the job stuck in the running state.
func (s *server) guardTuning(run func()) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("tuning job failed: %v", r)
			s.tuning.set("failed", "The job stopped unexpectedly. See the panel logs.", false)
		}
	}()
	run()
}

// guardDomain does the same for the certificate job.
func (s *server) guardDomain(domain string) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("certificate job failed: %v", r)
			s.job.set("failed", "The certificate job stopped unexpectedly. See the panel logs.", domain)
		}
	}()
	s.issueDomainCertificate(domain)
}
