package main

import (
	"context"
	"encoding/json"
	"github.com/jackc/pgx/v5"
	"testing"
	"time"
)

type memory struct {
	s     snapshot
	now   time.Time
	keys  map[credential]record
	fail  bool
	count int
}

func (m *memory) read(context.Context) (snapshot, error) { return m.s, nil }
func (m *memory) patch(_ context.Context, ver string, d map[string]any) error {
	if ver != m.s.Metadata.Version || m.fail {
		return invalid
	}
	m.s.Metadata.Version += "1"
	for k, v := range d {
		if v == nil {
			delete(m.s.Data, k)
		} else {
			m.s.Data[k] = v.([]byte)
		}
	}
	return nil
}
func (m *memory) lookup(_ context.Context, c credential) (record, error) {
	r, ok := m.keys[c]
	if !ok {
		return r, pgx.ErrNoRows
	}
	r.now = m.now
	return r, nil
}
func (m *memory) enroll(_ context.Context, c credential, at time.Time) error {
	m.count++
	m.keys[c] = record{start: at, end: at.Add(lifetime)}
	return nil
}
func fixture(t *testing.T) (*memory, credential) {
	c, e := fresh()
	if e != nil {
		t.Fatal(e)
	}
	m := &memory{now: time.Now(), keys: map[credential]record{}}
	m.keys[c] = record{start: m.now.Add(-lifetime + time.Hour), end: m.now.Add(time.Hour)}
	raw, _ := json.Marshal(c)
	m.s.Metadata.Version = "1"
	m.s.Data = map[string][]byte{active: raw, "salt": []byte("unchanged")}
	return m, c
}
func TestRotation(t *testing.T) {
	m, c := fixture(t)
	step := func(want string, ok bool) {
		t.Helper()
		stage, e := rotate(t.Context(), m, m)
		if stage != want || (e == nil) != ok {
			t.Fatal(stage, e)
		}
	}
	m.now = m.now.Add(-72 * time.Hour)
	step("healthy", true)
	m.now = m.now.Add(72 * time.Hour)
	m.fail = true
	step("stage", false)
	if m.count != 0 {
		t.Fatal("enrolled before persistence")
	}
	m.fail = false
	step("prepared", true)
	step("prepared", true)
	m.now = m.keys[c].end.Add(-overlap)
	m.fail = true
	step("switch", false)
	m.now = m.now.Add(11 * time.Minute)
	m.fail = false
	step("switch", true)
	step("healthy", true)
	if m.count != 1 || m.s.Data[pending] != nil || string(m.s.Data["salt"]) != "unchanged" {
		t.Fatal("unexpected state")
	}
}
func TestFailuresClosed(t *testing.T) {
	for _, kind := range []string{"revoked", "expired", "invalid", "owner", "late"} {
		m, c := fixture(t)
		switch kind {
		case "revoked":
			delete(m.keys, c)
		case "expired":
			m.now = m.keys[c].end
		case "invalid":
			m.s.Data[pending] = []byte("{}")
		case "owner":
			r, _ := json.Marshal(stage{Owner: "other", Next: c})
			m.s.Data[pending] = r
		case "late":
			if _, err := rotate(t.Context(), m, m); err != nil {
				t.Fatal(err)
			}
			m.now = m.now.Add(31 * 24 * time.Hour)
		}
		if _, e := rotate(t.Context(), m, m); e == nil {
			t.Fatal(kind)
		}
	}
}
