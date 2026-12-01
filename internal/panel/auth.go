package panel

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
	"unicode/utf8"
)

const (
	authName                  = "auth.json"
	authByteLimit             = 1 << 20
	passwordIterations        = 310_000
	minimumPasswordRunes      = 8
	maximumPasswordBytes      = 4096
	maximumPasswordRunes      = 1024
	minimumAcceptedIterations = 100_000
	maximumAcceptedIterations = 2_000_000
)

var usernamePattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,32}$`)

type passwordRecord struct {
	Salt       string `json:"salt"`
	Iterations int    `json:"iterations"`
	Hash       string `json:"hash"`
}

type authFile struct {
	Users map[string]passwordRecord `json:"users"`
}

type authStore struct {
	directory string
}

func readableStateFile(path string, flags int) (*os.File, os.FileInfo, error) {
	file, err := os.OpenFile(path, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, nil, err
	}
	info, err := file.Stat()
	if err == nil && (!info.Mode().IsRegular() || info.Mode().Perm()&0o027 != 0) {
		err = errors.New("authentication state must be a regular file with private permissions")
	}
	if err != nil {
		file.Close()
		return nil, nil, err
	}
	return file, info, nil
}

func (s authStore) load() (authFile, os.FileInfo, error) {
	f, info, err := readableStateFile(filepath.Join(s.directory, authName), os.O_RDONLY)
	if errors.Is(err, os.ErrNotExist) {
		return authFile{Users: make(map[string]passwordRecord)}, nil, nil
	}
	if err != nil {
		return authFile{}, nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, authByteLimit+1))
	if err != nil {
		return authFile{}, nil, err
	}
	if len(data) > authByteLimit {
		return authFile{}, nil, errors.New("authentication state is too large")
	}
	var credentials authFile
	if err := json.Unmarshal(data, &credentials); err != nil || credentials.Users == nil {
		return authFile{}, nil, errors.New("invalid authentication state")
	}
	return credentials, info, nil
}

func verifyPassword(password string, record passwordRecord) bool {
	salt, saltErr := hex.DecodeString(record.Salt)
	expected, hashErr := hex.DecodeString(record.Hash)
	if saltErr != nil || hashErr != nil || len(salt) < 16 || len(salt) > 64 ||
		len(expected) != sha256.Size || record.Iterations < minimumAcceptedIterations ||
		record.Iterations > maximumAcceptedIterations {
		return false
	}
	digest, err := pbkdf2.Key(sha256.New, password, salt, record.Iterations, sha256.Size)
	return err == nil && subtle.ConstantTimeCompare(digest, expected) == 1
}

func validatePassword(password string) bool {
	length := utf8.RuneCountInString(password)
	return utf8.ValidString(password) && len(password) <= maximumPasswordBytes &&
		length >= minimumPasswordRunes && length <= maximumPasswordRunes
}

func ensureStateDirectory(path string) (os.FileInfo, error) {
	if err := os.MkdirAll(path, 0o700); err != nil {
		return nil, fmt.Errorf("create authentication state directory: %w", err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("inspect authentication state directory: %w", err)
	}
	if !info.IsDir() || info.Mode().Perm()&0o022 != 0 {
		return nil, errors.New("authentication state directory must be a directory without group or public write access")
	}
	if owner, ok := info.Sys().(*syscall.Stat_t); ok && os.Geteuid() != 0 &&
		owner.Uid != 0 && owner.Uid != uint32(os.Geteuid()) {
		return nil, errors.New("authentication state directory must be owned by root or the server user")
	}
	return info, nil
}

func syncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// SetPassword creates or updates an administrator using an atomic password file replacement.
func SetPassword(stateDir, username, password string) error {
	return SetPasswordReplacing(stateDir, username, password, "")
}

// SetPasswordReplacing creates or updates an administrator. When replaceUser names another
// existing administrator, that account is removed in the same atomic write, so a renamed
// login cannot keep working.
func SetPasswordReplacing(stateDir, username, password, replaceUser string) error {
	if stateDir == "" {
		return errors.New("state directory is required")
	}
	if !usernamePattern.MatchString(username) {
		return errors.New("username requires 1–32 ASCII letters, digits, dots, underscores or dashes")
	}
	if !validatePassword(password) {
		return fmt.Errorf("password must be valid UTF-8 and contain %d–%d characters", minimumPasswordRunes, maximumPasswordRunes)
	}
	dirInfo, err := ensureStateDirectory(stateDir)
	if err != nil {
		return err
	}
	lock, _, err := readableStateFile(filepath.Join(stateDir, ".auth.lock"), os.O_CREATE|os.O_RDWR)
	if err != nil {
		return fmt.Errorf("open authentication lock: %w", err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return fmt.Errorf("lock authentication state: %w", err)
	}

	credentials, previous, err := (authStore{directory: stateDir}).load()
	if err != nil {
		return fmt.Errorf("read authentication state: %w", err)
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	digest, err := pbkdf2.Key(sha256.New, password, salt, passwordIterations, sha256.Size)
	if err != nil {
		return err
	}
	if replaceUser != "" && replaceUser != username {
		if _, ok := credentials.Users[replaceUser]; !ok {
			return fmt.Errorf("administrator %q does not exist", replaceUser)
		}
		delete(credentials.Users, replaceUser)
	}
	credentials.Users[username] = passwordRecord{
		Salt: hex.EncodeToString(salt), Hash: hex.EncodeToString(digest), Iterations: passwordIterations,
	}
	data, err := json.Marshal(credentials)
	if err != nil {
		return err
	}
	if len(data)+1 > authByteLimit {
		return errors.New("authentication state exceeds its size limit")
	}
	tmp, err := os.CreateTemp(stateDir, ".auth-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	owner, mode := dirInfo, os.FileMode(0o600)
	if previous != nil {
		owner, mode = previous, previous.Mode().Perm()&0o640
	}
	if os.Geteuid() == 0 {
		if stat, ok := owner.Sys().(*syscall.Stat_t); ok {
			if err := tmp.Chown(int(stat.Uid), int(stat.Gid)); err != nil {
				return err
			}
			if err := lock.Chown(int(stat.Uid), int(stat.Gid)); err != nil {
				return err
			}
		}
	}
	if err := tmp.Chmod(mode); err != nil {
		return err
	}
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), filepath.Join(stateDir, authName)); err != nil {
		return err
	}
	return syncDirectory(stateDir)
}
