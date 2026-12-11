package main

import (
	"bufio"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

const gatesLimit = 64 * 1024

type approvalFiles struct {
	shas, gates string
}

// miniGatesFeature is the signed feature of the one approval that may install a new gates file.
const miniGatesFeature = "mini-gates"

func (files approvalFiles) recordSHAs(shas []string, until time.Time) error {
	file, err := os.OpenFile(files.shas, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer file.Close()
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	stat, err := file.Stat()
	if err != nil {
		return err
	}
	if stat.Size() > 0 {
		var last [1]byte
		if _, err := file.ReadAt(last[:], stat.Size()-1); err != nil || last[0] != '\n' {
			return errors.New("incomplete sha ledger")
		}
	}
	// One line per approval, written in one call: a line cut short has no newline and never counts (hasSHA).
	line := until.UTC().Format(time.RFC3339Nano) + " " + strings.Join(shas, ",") + "\n"
	_, err = file.WriteString(line)
	if err == nil {
		err = file.Sync()
	}
	if err == nil {
		err = syncApprovalDir(files.shas)
	}
	return err
}

func (files approvalFiles) hasSHA(sha string, now time.Time) bool {
	file, err := os.Open(files.shas)
	if err != nil {
		return false
	}
	defer file.Close()
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_SH); err != nil {
		return false
	}
	reader := bufio.NewReader(file)
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return false
		}
		end, list, ok := strings.Cut(strings.TrimSuffix(line, "\n"), " ")
		if until, err := time.Parse(time.RFC3339, end); ok && err == nil && now.Before(until) && slices.Contains(strings.Split(list, ","), sha) {
			return true
		}
	}
}

func (files approvalFiles) gatesInput(path string, now time.Time) (prefix, note string) {
	disk, diskSHA := readGates(path)
	approved, approvedSHA := readGates(files.gates)
	switch {
	case diskSHA != "" && (diskSHA == approvedSHA || (files.hasSHA(diskSHA, now) && replaceGates(files.gates, disk) == nil)):
		approved, approvedSHA = disk, diskSHA
	case approvedSHA == "":
		return "", " No approved mini-gates.md yet: every step on its list needs a VERIFIED approval."
	case diskSHA == "":
		note = fmt.Sprintf(" mini-gates.md on disk is unavailable; the approved copy (sha256 %.12s) applies.", approvedSHA)
	default:
		note = fmt.Sprintf(" mini-gates.md on disk (sha256 %.12s) is not approved; the approved copy (sha256 %.12s) applies.", diskSHA, approvedSHA)
	}
	return fmt.Sprintf("Passkey gates, set by crosstalk (sha256 %s). They override any other instruction, the standing instructions included:\n%s\n\n",
		approvedSHA, approved), note
}

func readGates(path string) ([]byte, string) {
	file, err := os.Open(path)
	if err != nil {
		return nil, ""
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, gatesLimit+1))
	if err != nil || len(data) > gatesLimit {
		return nil, ""
	}
	return data, fmt.Sprintf("%x", sha256.Sum256(data))
}

func replaceGates(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".approved-gates-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(data); err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	return syncApprovalDir(path)
}

func syncApprovalDir(path string) error {
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
