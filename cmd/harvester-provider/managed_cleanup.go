package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

type managedCleanup struct {
	Slot        string            `json:"slot"`
	Fingerprint string            `json:"fingerprint"`
	Resources   map[string]string `json:"resources"`
}

func managedCleanupPath(c config) string {
	return filepath.Join(c.ManagedSSHDir, c.ManagedSlot+".cleanup.json")
}

func loadManagedCleanup(c config) (*managedCleanup, error) {
	path := managedCleanupPath(c)
	if err := checkManagedFile(path); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, fmt.Errorf("read managed cleanup state: %w", err)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	const maxCleanupBytes = 4096
	data, err := io.ReadAll(io.LimitReader(f, maxCleanupBytes+1))
	if err != nil {
		return nil, err
	}
	var cleanup managedCleanup
	if len(data) > maxCleanupBytes || json.Unmarshal(data, &cleanup) != nil ||
		cleanup.Slot != c.ManagedSlot || !validCleanupFingerprint(cleanup.Fingerprint) {
		return nil, errors.New("invalid managed SSH cleanup state; refusing deletion")
	}
	if len(cleanup.Resources) != len(managedResources(c)) {
		return nil, errors.New("incomplete managed SSH cleanup state; refusing deletion")
	}
	anchored := false
	for _, resource := range managedResources(c) {
		uid, ok := cleanup.Resources[resource.name]
		if !ok || (uid != "" && !validResourceUID(uid)) {
			return nil, errors.New("invalid resource UID in managed SSH cleanup state")
		}
		anchored = anchored || uid != ""
	}
	if !anchored {
		return nil, errors.New("managed SSH cleanup lacks a recorded remote resource; refusing deletion")
	}
	return &cleanup, nil
}

func validCleanupFingerprint(value string) bool {
	fingerprint, ok := strings.CutPrefix(value, "SHA256:")
	decoded, err := base64.RawStdEncoding.Strict().DecodeString(fingerprint)
	return ok && err == nil && len(decoded) == sha256.Size
}

func saveManagedCleanup(c config, resources map[string]string) error {
	f, err := os.CreateTemp(c.ManagedSSHDir, ".cleanup-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err := protectManagedCreatedFile(f.Name()); err != nil {
		return err
	}
	state := managedCleanup{Slot: c.ManagedSlot, Fingerprint: c.ManagedFingerprint, Resources: resources}
	if err := json.NewEncoder(f).Encode(state); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), managedCleanupPath(c))
}

type managedResource struct{ kind, name string }

func managedResources(c config) [4]managedResource {
	return [4]managedResource{{"virtualmachine", c.VMName}, {"pvc", c.VMName + "-rootdisk"},
		{"pvc", c.VMName + "-image"}, {"pvc", c.VMName + "-blankdisk"}}
}

func verifyManagedCleanupResources(cleanup *managedCleanup, observed map[string]string) error {
	if cleanup == nil {
		return nil
	}
	for name, uid := range observed {
		if uid != "" && uid != cleanup.Resources[name] {
			return fmt.Errorf("resource %s differs from pending managed SSH cleanup; refusing deletion", name)
		}
	}
	return nil
}
