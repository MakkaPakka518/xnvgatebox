package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// defaultExitTarget 是未配置 FANOUT_DEFAULT_SLOTS 时的兼容默认值。
// 安装器会按机器内存写入更保守的值，避免 1GB 机器首次直接拉起 16 个出口。
const defaultExitTarget = 16

func configuredDefaultExitTarget() int {
	raw := strings.TrimSpace(os.Getenv("FANOUT_DEFAULT_SLOTS"))
	if raw == "" {
		return defaultExitTarget
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 {
		return defaultExitTarget
	}
	if n > defaultExitTarget {
		return defaultExitTarget
	}
	return n
}

// Caller holds targetMu. Run after state restore, and only when a candidate
// pool exists. Existing plans and legacy Slots represent user intent.
func (c *Console) initializeDefaultTarget() error {
	if c.plan != nil || len(c.m.Tunnels()) != 0 || currentPanelMode() != "native" {
		return nil
	}
	nodes, _ := c.m.Nodes()
	if len(nodes) == 0 {
		return nil
	}
	target := configuredDefaultExitTarget()
	p := ExitPlan{Count: target, Policy: defaultSlotPolicyForMode("", false)}
	if panel, err := openPanel(); err == nil {
		if n, ok := panel.(*Native); ok {
			n.mu.Lock()
			for _, ib := range n.store.Inbounds {
				if ib.Reality != nil && len(ib.Reality.ServerNames) > 0 {
					p.ServerName = ib.Reality.ServerNames[0]
					break
				}
			}
			n.mu.Unlock()
		}
	}
	if err := validateExitPlan(&p, c.m.maxSlots); err != nil {
		return fmt.Errorf("默认 %d 个出口无法初始化: %w", target, err)
	}
	return c.savePlan(p)
}
