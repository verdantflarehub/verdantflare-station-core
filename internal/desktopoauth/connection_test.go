package desktopoauth

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestConnectionContextConsumerRejectsForeignAndAmbiguousFacts(t *testing.T) {
	id := func() string { return uuid.Must(uuid.NewV7()).String() }
	surface, e := NewSurface("https://studio.example.invalid")
	if e != nil {
		t.Fatal(e)
	}
	client := &ConnectionClient{station: id(), surface: surface}
	connection := id()
	valid := ConnectionContext{connection, client.station, id(), id(), strings.Repeat("a", 32), "workbuddy", strings.Repeat("b", 32), "active", 1, 1, "https://studio.example.invalid/mcp/desktop/" + connection}
	raw, _ := json.Marshal(valid)
	if out, e := client.decode(raw, connection); e != nil || out != valid {
		t.Fatal("authoritative exact context refused", e)
	}
	for _, mutate := range []func(*ConnectionContext){
		func(c *ConnectionContext) { c.ConnectionID = id() }, func(c *ConnectionContext) { c.StationID = id() }, func(c *ConnectionContext) { c.OrganizationID = "self-reported" }, func(c *ConnectionContext) { c.OwnerUserID = "email@example.invalid" }, func(c *ConnectionContext) { c.DeviceID = "../path" }, func(c *ConnectionContext) { c.ScopeID = "other/scope" }, func(c *ConnectionContext) { c.HostProductID = "unknown" }, func(c *ConnectionContext) { c.Status = "deleted" }, func(c *ConnectionContext) { c.Status = "pending" }, func(c *ConnectionContext) { c.Revision = 0 }, func(c *ConnectionContext) { c.AuthorizationEpoch = 0 }, func(c *ConnectionContext) { c.Resource = "https://other.example.invalid/mcp/desktop/" + connection },
	} {
		bad := valid
		mutate(&bad)
		b, _ := json.Marshal(bad)
		if _, e := client.decode(b, connection); !errors.Is(e, ErrConnectionDenied) {
			t.Fatal("foreign or inactive connection facts accepted", e)
		}
	}
	for _, bad := range [][]byte{
		bytes.Replace(raw, []byte(`"status":"active"`), []byte(`"status":"active","status":"deleted"`), 1),
		bytes.Replace(raw, []byte(`"status":"active"`), []byte(`"Status":"active"`), 1),
		bytes.Replace(raw, []byte(`"status":"active",`), nil, 1),
		bytes.Replace(raw, []byte(`"status":"active"`), []byte(`"status":null`), 1),
		append(append([]byte{}, raw...), []byte(`{}`)...),
		append([]byte(strings.Repeat(" ", 16<<10)), raw...),
	} {
		if _, e := client.decode(bad, connection); !errors.Is(e, ErrConnectionUnavailable) {
			t.Fatal("ambiguous service schema accepted", e)
		}
	}
}
