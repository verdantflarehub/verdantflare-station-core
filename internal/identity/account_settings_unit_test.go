package identity

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestValidPasswordChangeBoundaries(t *testing.T) {
	valid := "abcdefghijkl" // 12 ASCII runes
	for _, in := range []PasswordChangeRequest{
		{"x", valid},
		{strings.Repeat("a", 72), valid},
		{"current", strings.Repeat("b", 72)},
		{"current", strings.Repeat("中", 12)}, // 12 runes, 36 bytes
		{"current", strings.Repeat("中", 24)}, // 72 bytes exactly
		{" current ", " padded-new-password "},
	} {
		if !ValidPasswordChange(in) {
			t.Fatalf("valid change rejected: %d/%d bytes", len(in.CurrentPassword), len(in.NewPassword))
		}
	}
	for _, in := range []PasswordChangeRequest{
		{"", valid},
		{strings.Repeat("a", 73), valid},
		{"\xff\xfe", valid},
		{"current", "abcdefghijk"},                 // 11 runes
		{"current", strings.Repeat("中", 11)},       // 11 runes multibyte
		{"current", strings.Repeat("b", 73)},       // 73 bytes
		{"current", strings.Repeat("中", 24) + "x"}, // 73 bytes
		{"current", "\xff" + valid},
		{valid, valid}, // same as current
	} {
		if ValidPasswordChange(in) {
			t.Fatalf("invalid change accepted: %d/%d bytes", len(in.CurrentPassword), len(in.NewPassword))
		}
	}
}

func TestNormalizeStationDisplayName(t *testing.T) {
	for in, want := range map[string]string{
		"":                            "",
		"   ":                         "",
		"  绿焰工作站 ":                    "绿焰工作站",
		"\tStudio\n":                  "Studio",
		strings.Repeat("名", 64):       strings.Repeat("名", 64),
		" " + strings.Repeat("名", 64): strings.Repeat("名", 64),
		"a b":                         "a b",
	} {
		got, ok := NormalizeStationDisplayName(in)
		if !ok || got != want {
			t.Fatalf("%q => %q %v, want %q", in, got, ok, want)
		}
	}
	for _, in := range []string{strings.Repeat("名", 65), "bad\x01", "bad\x7f", "ba\u0085d", "bad\u009f", "\xff"} {
		if _, ok := NormalizeStationDisplayName(in); ok {
			t.Fatalf("%q accepted", in)
		}
	}
}

func TestEffectiveStationNamePriority(t *testing.T) {
	s := &Service{}
	if got := s.EffectiveStationName("", "Org A"); got != "Org A 服务器" {
		t.Fatal("organization derivation", got)
	}
	s.StationName = "Env Name"
	if got := s.EffectiveStationName("", "Org A"); got != "Env Name" {
		t.Fatal("environment fallback", got)
	}
	if got := s.EffectiveStationName("Custom", "Org A"); got != "Custom" {
		t.Fatal("display name priority", got)
	}
}

func TestIdentityContextOptionalWireFields(t *testing.T) {
	raw, _ := json.Marshal(IdentityContext{})
	if strings.Contains(string(raw), "station_name") || strings.Contains(string(raw), "identity_kind") {
		t.Fatal("empty optional fields must be omitted", string(raw))
	}
	raw, _ = json.Marshal(IdentityContext{StationName: "S", IdentityKind: "local_password"})
	if !strings.Contains(string(raw), `"station_name":"S"`) || !strings.Contains(string(raw), `"identity_kind":"local_password"`) {
		t.Fatal("new fields missing", string(raw))
	}
	settings, _ := json.Marshal(StationSettings{})
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(settings, &keys); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"station_id", "display_name", "effective_name", "core_version", "revision", "updated_at"} {
		if _, ok := keys[k]; !ok {
			t.Fatal("settings key missing", k)
		}
	}
	if len(keys) != 6 {
		t.Fatal("settings wire shape", string(settings))
	}
	changed, _ := json.Marshal(PasswordChange{Changed: true})
	if string(changed) != `{"changed":true}` {
		t.Fatal("password wire shape", string(changed))
	}
}

func TestUserLockOrderIsSortedAndDeduplicated(t *testing.T) {
	ids := []string{"0199a3c2-0000-7000-8000-000000000003", "0199a3c2-0000-7000-8000-000000000001", "0199a3c2-0000-7000-8000-000000000002"}
	order := userLockOrder(map[string]bool{ids[0]: true, ids[1]: false, ids[2]: true, "": true})
	if len(order) != 3 || order[0] != ids[1] || order[1] != ids[2] || order[2] != ids[0] {
		t.Fatal("unexpected lock order", order)
	}
}

// Static CX02 guard: every identity function that locks or updates existing
// station.sessions rows must first take the owning user row lock through one
// of the approved entry points, so no path holds a session while waiting for
// a user. lockOwnedCredential is only called after credentialActor has locked
// the same owner's user row (and the owner advisory lock).
func TestSessionLocksFollowUserFirstOrder(t *testing.T) {
	userLockCalls := map[string]bool{"lockTokenUsers": true, "lockUsers": true, "credentialActor": true, "lockedCredentialActor": true, "localMemberManager": true}
	allowed := map[string]string{
		"lockOwnedCredential": "callers hold credentialActor + owner advisory lock",
		"tokenOwner":          "read-only lookup without row locks",
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	checked := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		file, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			firstLock := token.NoPos
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				var called string
				switch f := call.Fun.(type) {
				case *ast.Ident:
					called = f.Name
				case *ast.SelectorExpr:
					called = f.Sel.Name
				}
				if userLockCalls[called] && (firstLock == token.NoPos || call.Pos() < firstLock) {
					firstLock = call.Pos()
				}
				return true
			})
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				lit, ok := n.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					return true
				}
				sql, err := strconv.Unquote(lit.Value)
				if err != nil {
					return true
				}
				locksSession := strings.Contains(sql, "UPDATE station.sessions") ||
					(strings.Contains(sql, "station.sessions") && (strings.Contains(sql, "FOR UPDATE") || strings.Contains(sql, "FOR SHARE")))
				if !locksSession {
					return true
				}
				checked++
				if _, ok := allowed[fn.Name.Name]; ok {
					return true
				}
				if firstLock == token.NoPos || firstLock > lit.Pos() {
					t.Errorf("%s: %s locks station.sessions before any user row lock", fset.Position(lit.Pos()), fn.Name.Name)
				}
				return true
			})
		}
	}
	if checked < 8 {
		t.Fatal("lock-order guard inspected too few statements", checked)
	}
}
