package dashboard

import (
	"context"
	"fmt"
	"strings"

	"github.com/meijia115/2028vpshub/internal/core/sysops"
)

// ServiceMeta 定义允许在仪表盘查看和控制的底座核心服务清单。
type ServiceMeta struct {
	ID          string `json:"id"`
	Unit        string `json:"unit"`
	DisplayName string `json:"display_name"`
	Description string `json:"description"`
	CanStop     bool   `json:"can_stop"`
}

// BaseServices 为 M1.2 底座三大核心服务白名单。
var BaseServices = []ServiceMeta{
	{
		ID:          "vpshub",
		Unit:        "vpshub.service",
		DisplayName: "VPS Hub 面板",
		Description: "当前控制面板主服务（只支持重启，防止误停导致网页失联）",
		CanStop:     false,
	},
	{
		ID:          "xray",
		Unit:        "xray.service",
		DisplayName: "Xray 代理底座",
		Description: "独占 TCP 443 入口，负责代理与向 Caddy 透传真实访客 IP（初始无默认节点）",
		CanStop:     true,
	},
	{
		ID:          "caddy",
		Unit:        "caddy.service",
		DisplayName: "Caddy 网页底座",
		Description: "监听 TCP 80 与本机 127.0.0.1:8443，负责站点转发与证书验证目录",
		CanStop:     true,
	},
}

// ServiceView 返回给前端的单个服务运行状态。
type ServiceView struct {
	ServiceMeta
	Status    sysops.UnitStatus `json:"status"`
	Available bool              `json:"available"`
	Message   string            `json:"message,omitempty"`
}

// LookupBaseService 按 id 精确匹配底座服务白名单。
func LookupBaseService(id string) (ServiceMeta, bool) {
	key := strings.ToLower(strings.TrimSpace(id))
	for _, s := range BaseServices {
		if s.ID == key {
			return s, true
		}
	}
	return ServiceMeta{}, false
}

// QueryBaseServices 批量查询底座服务运行状态。
func QueryBaseServices(ctx context.Context, run sysops.Runner) []ServiceView {
	out := make([]ServiceView, 0, len(BaseServices))
	for _, meta := range BaseServices {
		st, err := sysops.QueryUnitStatusWithRunner(ctx, meta.Unit, run)
		view := ServiceView{
			ServiceMeta: meta,
			Status:      st,
			Available:   err == nil && st.LoadState != "not-found" && st.LoadState != "unavailable",
		}
		if err != nil {
			view.Message = err.Error()
		} else if st.LoadState == "not-found" {
			view.Message = "系统尚未安装该服务单元"
		}
		out = append(out, view)
	}
	return out
}

// ValidateBaseServiceAction 校验针对底座服务的操作是否符合白名单与防误停保护。
func ValidateBaseServiceAction(id, action string) (ServiceMeta, string, error) {
	meta, ok := LookupBaseService(id)
	if !ok {
		return ServiceMeta{}, "", fmt.Errorf("不支持的服务标识 %q", id)
	}
	act, err := sysops.ValidateControlAction(action)
	if err != nil {
		return ServiceMeta{}, "", err
	}
	if act == "stop" && !meta.CanStop {
		return ServiceMeta{}, "", fmt.Errorf("为防止失联，禁止直接停止 %s，如需生效请使用重启", meta.DisplayName)
	}
	return meta, act, nil
}
