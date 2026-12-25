package routes

import (
	"path/filepath"
	"slices"
	"testing"
)

func TestLoadsTheTable(t *testing.T) {
	table, err := Load(filepath.Join("..", "..", "..", "protocol", "routes.yaml"))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if table.Version != 1 || table.Prefix != "/api/auth" {
		t.Fatalf("header: %+v", table)
	}
	if len(table.Routes) != 75 {
		t.Fatalf("want 75 routes, got %d", len(table.Routes))
	}
	r := table.ByID("sign-in.email")
	if r == nil || r.Method != "POST" || r.Path != "/sign-in/email" {
		t.Fatalf("sign-in.email: %+v", r)
	}
	if !r.Needs("crosssite") || !r.Needs("json") || r.Needs("session") {
		t.Fatalf("needs: %v", r.NeedsList)
	}
	if r.Body["email"].Type != "email" || !r.Body["email"].Required {
		t.Fatalf("body: %+v", r.Body)
	}
	if r.Success.Status != 200 || r.Success.Fields["status"] != "string" || r.Success.Fields["session"] != "object?" {
		t.Fatalf("success: %+v", r.Success)
	}
}

// Every sign-in that Cauthy may answer with a second step says so: no session
// yet, and the step cookie set.
func TestSignInsThatMayOweASecondStep(t *testing.T) {
	table, err := Load(filepath.Join("..", "..", "..", "protocol", "routes.yaml"))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	for _, id := range []string{"sign-in.email", "sign-in.invitation_accept", "sign-in.magic_link_verify", "sign-in.email_code"} {
		r := table.ByID(id)
		if r == nil || r.Success.Fields["session"] != "object?" || r.Success.Fields["method"] != "string?" || !slices.Contains(r.Sets, "step") {
			t.Errorf("%s: %+v", id, r)
		}
	}
	for _, id := range []string{"sign-in.email_code", "sign-in.mfa", "sign-in.mfa_push_finish"} {
		if r := table.ByID(id); r == nil || r.Success.Fields["returnTo"] != "string?" {
			t.Errorf("%s: %+v", id, r)
		}
	}
}

func TestRejectsDuplicateIDs(t *testing.T) {
	_, err := Parse([]byte("version: 1\nprefix: /api/auth\nroutes:\n  - {id: a.b, method: GET, path: /x, group: other, level: basic}\n  - {id: a.b, method: GET, path: /y, group: other, level: basic}\n"))
	if err == nil {
		t.Fatal("want an error for a duplicate id")
	}
}

func TestRejectsInvalidRoutes(t *testing.T) {
	base := func(route string) []byte {
		return []byte("version: 1\nprefix: /api/auth\nroutes:\n  - " + route + "\n")
	}
	cases := map[string]string{
		"unknown method":         `{id: a.b, method: PUT, path: /x, group: other, level: basic, success: {status: 200}}`,
		"failures retry":         `{id: a.b, method: GET, path: /x, group: other, level: basic, success: {status: 200}, failures: retry}`,
		"missing path":           `{id: a.b, method: GET, group: other, level: basic, success: {status: 200}}`,
		"path without slash":     `{id: a.b, method: GET, path: x, group: other, level: basic, success: {status: 200}}`,
		"typo key":               `{id: a.b, method: GET, path: /x, group: other, level: basic, need: [tenant], success: {status: 200}}`,
		"unknown body type":      `{id: a.b, method: POST, path: /x, group: other, level: basic, needs: [json], body: {a: {type: text}}, success: {status: 200}}`,
		"optional body type":     `{id: a.b, method: POST, path: /x, group: other, level: basic, needs: [json], body: {a: {type: "string?"}}, success: {status: 200}}`,
		"unknown success type":   `{id: a.b, method: GET, path: /x, group: other, level: basic, success: {status: 200, fields: {a: "str?"}}}`,
		"unknown need":           `{id: a.b, method: GET, path: /x, group: other, level: basic, needs: [admin], success: {status: 200}}`,
		"success is empty":       `{id: a.b, method: GET, path: /x, group: other, level: basic, success: {}}`,
		"success is both":        `{id: a.b, method: GET, path: /x, group: other, level: basic, success: {status: 200, redirect: true}}`,
		"body without json":      `{id: a.b, method: POST, path: /x, group: other, level: basic, body: {a: {type: string}}, success: {status: 200}}`,
		"unknown group":          `{id: a.b, method: GET, path: /x, group: misc, level: basic, success: {status: 200}}`,
		"unknown level":          `{id: a.b, method: GET, path: /x, group: other, level: pro, success: {status: 200}}`,
		"unknown cookie in sets": `{id: a.b, method: GET, path: /x, group: other, level: basic, sets: [jar], success: {status: 200}}`,
		"unknown cookie cleared": `{id: a.b, method: GET, path: /x, group: other, level: basic, clears: [jar], success: {status: 200}}`,
		"stream and redirect":    `{id: a.b, method: GET, path: /x, group: other, level: basic, stream: true, success: {redirect: true}}`,
		"json on GET":            `{id: a.b, method: GET, path: /x, group: other, level: basic, needs: [json], success: {status: 200}}`,
	}
	for name, route := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Parse(base(route))
			if err == nil {
				t.Fatal("want an error")
			}
		})
	}
	if _, err := Parse(base(`{id: a.b, method: GET, path: /x, group: other, level: basic, success: {status: 200, fields: {a: "string?"}}}`)); err != nil {
		t.Fatalf("a valid route was rejected: %v", err)
	}
}

func TestRejectsInvalidHeader(t *testing.T) {
	route := "routes:\n  - {id: a.b, method: GET, path: /x, group: other, level: basic, success: {status: 200}}\n"
	for name, head := range map[string]string{
		"version 2":       "version: 2\nprefix: /api/auth\n",
		"prefix no slash": "version: 1\nprefix: api/auth\n",
		"prefix missing":  "version: 1\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(head + route)); err == nil {
				t.Fatal("want an error")
			}
		})
	}
}
