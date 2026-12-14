package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Kori1c/ecs-controller/internal/app"
	"github.com/Kori1c/ecs-controller/internal/cloud"
	"github.com/Kori1c/ecs-controller/internal/dns"
	"github.com/Kori1c/ecs-controller/internal/notify"
	"github.com/Kori1c/ecs-controller/internal/reach"
)

// ipWatchTick is how often the scheduled check looks at whether a round is due.
var ipWatchTick = time.Minute

const (
	// ipWatchStaleAfter is how long the scheduled check trusts the status the
	// cloud last confirmed. The monitor reads every instance at least hourly
	// and the inventory every ten minutes, so anything older means the panel
	// has lost track of the machine.
	ipWatchStaleAfter = 90 * time.Minute
	// ipWatchHeldKey stores, per account ID, why the last round left a machine
	// alone, so a machine that stays held is reported once, not every round.
	ipWatchHeldKey = "ipcheck_auto_held"
	// ipWatchProbeUnconfirmed is the hold reason for a lone blocked machine
	// when nothing shows the probe itself can still reach abroad.
	ipWatchProbeUnconfirmed = "probe_unconfirmed"
	// ipWatchBaselineTries caps how many other machines are dialed to confirm
	// the probe still has a route abroad.
	ipWatchBaselineTries = 3
)

// RunIPWatch checks every running instance from mainland China on the
// configured interval and swaps the public IP of any that are blocked.
func (s *Server) RunIPWatch(ctx context.Context) {
	ticker := time.NewTicker(ipWatchTick)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			cfg := s.ipCheckSettings()
			if !cfg.enabled() || cfg.Interval <= 0 {
				continue
			}
			last, _ := strconv.ParseInt(s.Store.GetSetting("ipcheck_auto_last", "0"), 10, 64)
			if now.Unix()-last < int64(cfg.Interval)*60 {
				continue
			}
			_ = s.Store.SetSetting("ipcheck_auto_last", strconv.FormatInt(now.Unix(), 10))
			s.ipWatchRound(ctx, cfg, now)
		}
	}
}

// ipWatchCandidate reports whether the scheduled check should look at a and
// could swap its IP if it is blocked. Excluded machines are not even checked.
func (s *Server) ipWatchCandidate(cfg ipCheckSettings, a app.Account, now time.Time) bool {
	if a.InstanceID == "" || cfg.Exclude[dns.InstanceKey(a)] || a.IsDeleted != 0 || a.CloudPresence == "missing" || a.InstanceStatus != "Running" {
		return false
	}
	if !dns.IsPublicIPv4(a.PublicIP) || s.Store.InstanceExpiry(a.InstanceID).Expired(now) {
		return false
	}
	return a.PublicIPMode == "eip" || a.SiteType == cloud.SiteAWS
}

// ipWatchHold explains why the scheduled check must leave a candidate alone
// for now, or returns "". After a dead key or a failed status read the stored
// "Running" may no longer be true: the machine may be offline, and an offline
// machine is unreachable from everywhere, not blocked.
func ipWatchHold(a app.Account, now time.Time) string {
	switch {
	case a.ProtectionSuspendReason == "credential_invalid":
		return "AccessKey 失效或权限不足"
	case a.HealthStatus != "ok":
		return "最近一次从云端读取实例状态失败"
	case now.Sub(time.Unix(a.LastSeenAt, 0)) > ipWatchStaleAfter:
		return fmt.Sprintf("超过 %d 分钟没有从云端确认实例状态", int(ipWatchStaleAfter/time.Minute))
	}
	return ""
}

// probeReachesAnother reports whether the probe can still reach some running
// machine other than the blocked ones. A lone blocked machine looks the same
// as a probe that has lost its own route abroad; another machine answering
// tells them apart. Machines the scheduled check skips count too: this only
// dials them and records nothing.
func (s *Server) probeReachesAnother(ctx context.Context, cfg ipCheckSettings, accounts, blocked []app.Account) bool {
	skip := map[string]bool{}
	for _, a := range blocked {
		skip[a.PublicIP] = true
	}
	tries := 0
	for _, a := range accounts {
		if tries >= ipWatchBaselineTries || ctx.Err() != nil {
			break
		}
		if a.InstanceID == "" || a.IsDeleted != 0 || a.CloudPresence == "missing" || a.InstanceStatus != "Running" || !dns.IsPublicIPv4(a.PublicIP) || skip[a.PublicIP] {
			continue
		}
		skip[a.PublicIP] = true
		tries++
		response, err := cfg.probe().Check(ctx, reach.CheckRequest{IP: a.PublicIP, Port: cfg.Port, Attempts: 3, TimeoutMS: 3000})
		if err == nil && response.Reachable {
			return true
		}
	}
	return false
}

func (s *Server) ipWatchRound(ctx context.Context, cfg ipCheckSettings, now time.Time) {
	accounts, err := s.Store.LoadAccounts(false)
	if err != nil {
		return
	}
	previous, held := map[string]string{}, map[string]string{}
	_ = json.Unmarshal([]byte(s.Store.GetSetting(ipWatchHeldKey, "{}")), &previous)
	// hold marks a machine as left alone this round and reports whether that
	// is news, so a machine that stays held is logged only once.
	hold := func(a app.Account, reason string) bool {
		key := strconv.FormatInt(a.ID, 10)
		held[key] = reason
		return previous[key] != reason
	}
	defer func() {
		if ctx.Err() != nil {
			return
		}
		if encoded, _ := json.Marshal(held); string(encoded) != s.Store.GetSetting(ipWatchHeldKey, "{}") {
			_ = s.Store.SetSetting(ipWatchHeldKey, string(encoded))
		}
	}()
	var blocked []app.Account
	checked, reachable := 0, 0
	for _, a := range accounts {
		if ctx.Err() != nil {
			return
		}
		if !s.ipWatchCandidate(cfg, a, now) {
			continue
		}
		if _, busy := s.ipReplacing.Load(a.ID); busy {
			continue
		}
		if reason := ipWatchHold(a, now); reason != "" {
			if hold(a, reason) {
				s.Store.AddLog("warning", fmt.Sprintf("定时被墙检测：%s %s，恢复之前不检测、不自动更换公网 IP", accountDisplay(a), reason))
			}
			continue
		}
		checkCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
		result := s.checkIP(checkCtx, cfg, a.PublicIP, ipCheckManualSettle)
		cancel()
		if ctx.Err() != nil {
			return
		}
		s.saveIPCheck(a.ID, a.PublicIP, result)
		switch result.Status {
		case ipCheckOK:
			checked++
			reachable++
		case ipCheckBlocked:
			checked++
			blocked = append(blocked, a)
		}
	}
	if len(blocked) == 0 {
		return
	}
	names := make([]string, 0, len(blocked))
	for _, a := range blocked {
		names = append(names, fmt.Sprintf("%s(%s)", accountDisplay(a), a.PublicIP))
	}
	// Most machines going dark at once points at the probe's own network,
	// not at the IPs; swapping them all would only burn addresses.
	if len(blocked) >= 2 && len(blocked)*2 > checked {
		s.Store.AddLog("warning", fmt.Sprintf("定时被墙检测：%d/%d 台同时在国内不可达，疑似探测机网络问题，本轮不自动更换 IP：%s", len(blocked), checked, strings.Join(names, "、")))
		return
	}
	// With nothing else reachable this round, make sure the probe can still
	// reach some other machine before blaming the IP.
	if reachable == 0 && !s.probeReachesAnother(ctx, cfg, accounts, blocked) {
		if ctx.Err() != nil {
			return
		}
		for _, a := range blocked {
			if !hold(a, ipWatchProbeUnconfirmed) {
				continue
			}
			reason := "没有其他机器能确认探测机自身网络正常，未自动更换公网 IP；确认被墙请手动更换"
			name := accountDisplay(a)
			s.Store.AddLog("warning", fmt.Sprintf("定时被墙检测：%s 的 %s 在国内不可达，但%s", name, a.PublicIP, reason))
			s.dispatchEvent(ctx, notify.Event{Title: "疑似被墙，未自动更换公网 IP", Summary: fmt.Sprintf("%s 的 %s 在国内不可达", name, a.PublicIP), AccountID: name, Lines: append(notify.InstanceLines(name, a.InstanceID, a.RegionID), notify.L("公网 IP", a.PublicIP), notify.L("原因", reason)), Fields: map[string]string{"ip": a.PublicIP, "instance_id": a.InstanceID}})
		}
		return
	}
	for _, a := range blocked {
		if ctx.Err() != nil {
			return
		}
		if _, busy := s.ipReplacing.LoadOrStore(a.ID, true); busy {
			continue
		}
		s.Store.AddLog("warning", fmt.Sprintf("定时被墙检测：%s 的 %s 在国内不可达，开始自动更换公网 IP", accountDisplay(a), a.PublicIP))
		s.replaceUntilReachable(a.ID, cfg, true)
		s.ipReplacing.Delete(a.ID)
	}
}
