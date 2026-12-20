package server

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Kori1c/ecs-controller/internal/app"
	"github.com/Kori1c/ecs-controller/internal/cloud"
	"github.com/Kori1c/ecs-controller/internal/store"
)

// countingSyncClient records which access keys listed their instances.
type countingSyncClient struct {
	*fakeSyncClient
	accessKey string
	calls     *syncCalls
}

type syncCalls struct {
	mu     sync.Mutex
	byKey  map[string]int
	arrive func()
}

func (c *syncCalls) count(key string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.byKey[key]
}

func (c *syncCalls) total() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	sum := 0
	for _, n := range c.byKey {
		sum += n
	}
	return sum
}

func (c countingSyncClient) DescribeInstances(ctx context.Context, region string) ([]cloud.Instance, error) {
	c.calls.mu.Lock()
	c.calls.byKey[c.accessKey]++
	arrive := c.calls.arrive
	c.calls.mu.Unlock()
	if arrive != nil {
		arrive()
	}
	return c.fakeSyncClient.DescribeInstances(ctx, region)
}

func newSaveSyncServer(t *testing.T, failing map[string]bool) (*Server, *store.Store, *syncCalls) {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	srv := New(st, t.TempDir(), "", "setup-token", nil)
	calls := &syncCalls{byKey: map[string]int{}}
	srv.CloudFactory = func(a app.Account) cloud.Client {
		fake := &fakeSyncClient{instances: []cloud.Instance{{ID: "i-" + a.AccessKeyID, Status: "Running"}}}
		if failing[a.AccessKeyID] {
			fake = &fakeSyncClient{describeErr: errors.New("temporary failure")}
		}
		return countingSyncClient{fakeSyncClient: fake, accessKey: a.AccessKeyID, calls: calls}
	}
	return srv, st, calls
}

// savedAccounts is the Accounts section the page sends back after loading the
// configuration: every secret masked, every group under its key.
func savedAccounts(t *testing.T, st *store.Store, edit func(group map[string]any)) []any {
	t.Helper()
	groups, err := st.LoadGroups()
	if err != nil {
		t.Fatal(err)
	}
	accounts := make([]any, 0, len(groups))
	for _, group := range groups {
		row := map[string]any{"groupKey": group.GroupKey, "AccessKeyId": group.AccessKeyID, "AccessKeySecret": "********", "regionId": group.RegionID, "siteType": group.SiteType, "maxTraffic": group.MaxTraffic, "remark": group.Remark}
		if edit != nil {
			edit(row)
		}
		accounts = append(accounts, row)
	}
	return accounts
}

func TestSaveConfigOnlySyncsChangedGroups(t *testing.T) {
	srv, st, calls := newSaveSyncServer(t, nil)
	if err := srv.saveConfig(map[string]any{"Accounts": []any{
		map[string]any{"AccessKeyId": "ak1", "AccessKeySecret": "sk1", "regionId": "cn-hongkong", "maxTraffic": 200, "remark": "one"},
		map[string]any{"AccessKeyId": "ak2", "AccessKeySecret": "sk2", "regionId": "cn-hongkong", "maxTraffic": 200, "remark": "two"},
	}}); err != nil {
		t.Fatal(err)
	}
	if calls.count("ak1") != 1 || calls.count("ak2") != 1 {
		t.Fatalf("new groups were not synced once each: %#v", calls.byKey)
	}

	// Editing settings that stay local, such as a remark, must not call the cloud.
	accounts := savedAccounts(t, st, func(row map[string]any) {
		if row["AccessKeyId"] == "ak1" {
			row["remark"] = "renamed"
		}
	})
	if err := srv.saveConfig(map[string]any{"traffic_threshold": 90, "Accounts": accounts}); err != nil {
		t.Fatal(err)
	}
	if calls.total() != 2 {
		t.Fatalf("unchanged groups were synced again: %#v", calls.byKey)
	}
	loaded, err := st.LoadAccounts(false)
	if err != nil {
		t.Fatal(err)
	}
	renamed := false
	for _, a := range loaded {
		if a.InstanceID == "i-ak1" && a.Remark == "renamed" {
			renamed = true
		}
		if a.AccessKeySecret != "sk1" && a.AccessKeySecret != "sk2" {
			t.Fatalf("masked secret replaced the stored one: %q", a.AccessKeySecret)
		}
	}
	if !renamed {
		t.Fatalf("group settings were not applied without a sync: %#v", loaded)
	}

	// A new secret is a reason to look at the cloud again, for that group only.
	accounts = savedAccounts(t, st, func(row map[string]any) {
		if row["AccessKeyId"] == "ak2" {
			row["AccessKeySecret"] = "sk2-rotated"
		}
	})
	if err := srv.saveConfig(map[string]any{"Accounts": accounts}); err != nil {
		t.Fatal(err)
	}
	if calls.count("ak1") != 1 || calls.count("ak2") != 2 {
		t.Fatalf("only the group with the new secret should sync: %#v", calls.byKey)
	}
}

func TestSaveConfigRetriesGroupWithoutKnownInstances(t *testing.T) {
	failing := map[string]bool{"ak1": true}
	srv, st, calls := newSaveSyncServer(t, failing)
	if err := srv.saveConfig(map[string]any{"Accounts": []any{
		map[string]any{"AccessKeyId": "ak1", "AccessKeySecret": "sk1", "regionId": "cn-hongkong", "maxTraffic": 200},
	}}); err != nil {
		t.Fatal(err)
	}
	if calls.count("ak1") != 1 {
		t.Fatalf("new group was not synced: %#v", calls.byKey)
	}

	delete(failing, "ak1")
	if err := srv.saveConfig(map[string]any{"Accounts": savedAccounts(t, st, nil)}); err != nil {
		t.Fatal(err)
	}
	if calls.count("ak1") != 2 {
		t.Fatalf("a group whose first sync failed was not retried: %#v", calls.byKey)
	}
	loaded, err := st.LoadAccounts(false)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded) != 1 || loaded[0].InstanceID != "i-ak1" {
		t.Fatalf("retried sync did not record the instance: %#v", loaded)
	}
}

func TestSaveConfigSyncsGroupsInParallel(t *testing.T) {
	srv, _, calls := newSaveSyncServer(t, nil)
	const groups = 3
	var arrived, timedOut atomic.Int32
	everyone := make(chan struct{})
	calls.arrive = func() {
		if arrived.Add(1) == groups {
			close(everyone)
		}
		select {
		case <-everyone:
		case <-time.After(3 * time.Second):
			timedOut.Add(1)
		}
	}
	accounts := make([]any, 0, groups)
	for _, key := range []string{"ak1", "ak2", "ak3"} {
		accounts = append(accounts, map[string]any{"AccessKeyId": key, "AccessKeySecret": "sk", "regionId": "cn-hongkong", "maxTraffic": 200})
	}
	if err := srv.saveConfig(map[string]any{"Accounts": accounts}); err != nil {
		t.Fatal(err)
	}
	if timedOut.Load() != 0 || calls.total() != groups {
		t.Fatalf("groups were synced one after another: calls=%#v timedOut=%d", calls.byKey, timedOut.Load())
	}
}
