package engine

import (
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/CFM503/goPass/internal/process"
)

type ProcessStatus struct {
	Process     string   `json:"process"`
	PID         uint32   `json:"pid"`
	Status      string   `json:"status"`
	Connections int      `json:"connections"`
	Targets     []string `json:"targets"`
}

// 白名单只决定新连接。按原始四元组匹配尚存的映射，同一个 PID 可以同时有代理和直连。
func (i *Interceptor) processStatuses(entries []process.Entry) []ProcessStatus {
	type group struct {
		pid   uint32
		proxy bool
	}
	rows := make([]ProcessStatus, 0)
	indices := make(map[group]int)
	for _, e := range entries {
		f := e.Flow
		// 跳过监听端口和 GoPass 自己的转发、控制台连接。
		if f.RemoteIP == 0 || f.RemotePort == 0 || e.Name == "" || e.PID == i.selfPID || strings.EqualFold(e.Name, i.selfExe) {
			continue
		}
		dst := ipFromUint32(f.RemoteIP).String()
		key := OrigFlowKey{ipFromUint32(f.LocalIP).String(), f.LocalPort, dst, f.RemotePort}
		i.tracker.mu.RLock()
		_, proxy := i.tracker.orig[key]
		i.tracker.mu.RUnlock()
		g := group{e.PID, proxy}
		index, ok := indices[g]
		if !ok {
			index = len(rows)
			indices[g] = index
			status := "direct"
			if proxy {
				status = "proxy"
			}
			rows = append(rows, ProcessStatus{Process: e.Name, PID: e.PID, Status: status})
		}
		row := &rows[index]
		row.Connections++
		row.Targets = append(row.Targets, net.JoinHostPort(dst, strconv.Itoa(int(f.RemotePort))))
	}
	for n := range rows {
		slices.Sort(rows[n].Targets)
		rows[n].Targets = slices.Compact(rows[n].Targets)
	}
	return rows
}
