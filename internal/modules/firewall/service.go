package firewall

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/meijia115/2028vpshub/internal/core/atomic"
	"github.com/meijia115/2028vpshub/internal/core/store"
)

const DefaultNFTMainConfPath = "/etc/nftables.conf"

// Runner 抽象 nft 命令执行器，支持单元测试在无 root / 无 nft 的开发机上完整模拟校验与回滚。
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

func defaultRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

// Service 管理基于 nftables 独立表的防火墙规则。
type Service struct {
	mu                sync.Mutex
	Store             *store.Store
	NFTPath           string
	NFTMainConf       string
	SSHDConfig        string
	SSHDConfigDir     string
	PanelPortOverride int
	Run               Runner
}

// NewService 创建默认系统路径的防火墙服务。
func NewService(st *store.Store) *Service {
	return &Service{
		Store:         st,
		NFTPath:       DefaultNFTPath,
		SSHDConfig:    DefaultSSHDConfig,
		SSHDConfigDir: DefaultSSHDConfigDir,
		Run:           defaultRunner,
	}
}

// ProtectedPorts 返回当前探测到的受保护 SSH 端口与面板端口。
func (s *Service) ProtectedPorts(ctx context.Context) ProtectedPorts {
	sshPorts := DetectSSHPorts(s.SSHDConfig, s.SSHDConfigDir)
	panelPort := 0
	if s.PanelPortOverride > 0 {
		panelPort = s.PanelPortOverride
	} else if s.Store != nil {
		if settings, err := s.Store.LoadSettings(ctx); err == nil {
			panelPort = settings.Port
		}
	}
	return ProtectedPorts{
		SSHPorts:  sshPorts,
		PanelPort: panelPort,
	}
}

// ListRules 返回合并后的防火墙规则视图（受保护的 SSH 与面板端口始终带锁置顶）。
func (s *Service) ListRules(ctx context.Context) ([]RuleView, ProtectedPorts, error) {
	pp := s.ProtectedPorts(ctx)
	userRules, err := s.Store.ListFirewallRules(ctx)
	if err != nil {
		return nil, pp, err
	}

	views := make([]RuleView, 0, len(pp.SSHPorts)+1+len(userRules))
	for _, sp := range pp.SSHPorts {
		views = append(views, RuleView{
			ID:       0,
			Protocol: "tcp",
			PortSpec: fmt.Sprintf("%d", sp),
			Action:   "accept",
			Comment:  "SSH 远程登录（系统自动识别并锁定，严禁删除或封禁）",
			Locked:   true,
			Source:   "system_ssh",
		})
	}
	if pp.PanelPort > 0 {
		views = append(views, RuleView{
			ID:       0,
			Protocol: "tcp",
			PortSpec: fmt.Sprintf("%d", pp.PanelPort),
			Action:   "accept",
			Comment:  "VPS Hub 面板管理端口（系统锁定，改端口时自动联动放行）",
			Locked:   true,
			Source:   "system_panel",
		})
	}

	for _, r := range userRules {
		locked := false
		if r.Protocol == "tcp" {
			if pr, _, err := ParsePortSpec(r.PortSpec); err == nil {
				if isProt, _ := pp.IsProtectedTCP(pr); isProt {
					locked = true
				}
			}
		}
		views = append(views, RuleView{
			ID:        r.ID,
			Protocol:  r.Protocol,
			PortSpec:  r.PortSpec,
			Action:    r.Action,
			Comment:   r.Comment,
			Locked:    locked,
			Source:    "user",
			CreatedAt: r.CreatedAt,
		})
	}
	return views, pp, nil
}

// AddRule 校验并新增防火墙规则，然后以 AtomicWriteAndReload + `nft -c -f` 原子应用。
// 若底层 nft 校验或加载失败，自动回滚文件并撤销数据库新插入的规则，保持前后端一致。
func (s *Service) AddRule(ctx context.Context, protocol, portSpec, action, comment string) (store.FirewallRule, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	proto, err := ValidateProtocol(protocol)
	if err != nil {
		return store.FirewallRule{}, err
	}
	pr, normSpec, err := ParsePortSpec(portSpec)
	if err != nil {
		return store.FirewallRule{}, err
	}
	act, err := ValidateAction(action)
	if err != nil {
		return store.FirewallRule{}, err
	}
	cleanComment := SanitizeComment(comment)

	pp := s.ProtectedPorts(ctx)
	if proto == "tcp" && act == "drop" {
		if blocked, reason := pp.IsProtectedTCP(pr); blocked {
			return store.FirewallRule{}, errors.New(reason)
		}
		if pr.Contains(80) || pr.Contains(443) {
			return store.FirewallRule{}, errors.New("TCP 80 与 443 为系统核心 Web/证书/代理端口，严禁通过防火墙直接封禁；如需下线站点请在「网站管理」停用")
		}
	}

	existing, err := s.Store.ListFirewallRules(ctx)
	if err != nil {
		return store.FirewallRule{}, err
	}
	candidate := store.FirewallRule{Protocol: proto, PortSpec: normSpec, Action: act, Comment: cleanComment}
	for _, r := range existing {
		if r.Protocol == proto && r.PortSpec == normSpec && r.Action == act {
			return store.FirewallRule{}, fmt.Errorf("规则 %s/%s（%s）已存在，无需重复添加", proto, normSpec, act)
		}
	}
	if err := s.applyContentLocked(ctx, pp, append(append([]store.FirewallRule{}, existing...), candidate)); err != nil {
		return store.FirewallRule{}, err
	}

	created, err := s.Store.AddFirewallRule(ctx, proto, normSpec, act, cleanComment)
	if err != nil {
		// DB 写入失败则重新应用原有规则以回滚防火墙
		_ = s.applyContentLocked(ctx, pp, existing)
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return store.FirewallRule{}, fmt.Errorf("规则 %s/%s（%s）已存在，无需重复添加", proto, normSpec, act)
		}
		return store.FirewallRule{}, err
	}
	return created, nil
}

// DeleteRule 校验防锁死并删除指定 ID 的自定义规则，然后原子重载 nftables。
func (s *Service) DeleteRule(ctx context.Context, id int64) (store.FirewallRule, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if id <= 0 {
		return store.FirewallRule{}, errors.New("系统自动锁定的 SSH / 面板端口规则严禁删除")
	}
	target, err := s.Store.GetFirewallRule(ctx, id)
	if err != nil {
		return store.FirewallRule{}, err
	}
	pp := s.ProtectedPorts(ctx)
	if target.Protocol == "tcp" {
		if pr, _, err := ParsePortSpec(target.PortSpec); err == nil {
			if blocked, reason := pp.IsProtectedTCP(pr); blocked {
				return store.FirewallRule{}, errors.New(reason)
			}
		}
	}

	if err := s.Store.DeleteFirewallRule(ctx, id); err != nil {
		return store.FirewallRule{}, err
	}
	if err := s.applyLocked(ctx, pp); err != nil {
		// 恢复被删记录，保持一致性
		_, _ = s.Store.AddFirewallRule(ctx, target.Protocol, target.PortSpec, target.Action, target.Comment)
		return store.FirewallRule{}, err
	}
	return target, nil
}

// SyncPanelPort 在面板设置修改监听端口前调用：先将新端口作为放行目标写入并应用 nftables，
// 确保改端口后用户不会被防火墙挡在外面。
func (s *Service) SyncPanelPort(ctx context.Context, newPort int) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if newPort < 1 || newPort > 65535 {
		return fmt.Errorf("非法的面板端口：%d", newPort)
	}
	pp := s.ProtectedPorts(ctx)
	// 同时保留旧面板端口与新面板端口，切换窗口期两端都可达
	extraPort := newPort
	rules, err := s.Store.ListFirewallRules(ctx)
	if err != nil {
		return err
	}
	tempRules := append([]store.FirewallRule{}, rules...)
	tempRules = append(tempRules, store.FirewallRule{
		Protocol: "tcp",
		PortSpec: fmt.Sprintf("%d", extraPort),
		Action:   "accept",
		Comment:  "VPS Hub 新面板端口（切换放行）",
	})
	return s.applyContentLocked(ctx, pp, tempRules)
}

// Apply 将当前数据库规则与受保护端口渲染并原子加载至 nftables。
func (s *Service) Apply(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.applyLocked(ctx, s.ProtectedPorts(ctx))
}

func (s *Service) applyLocked(ctx context.Context, pp ProtectedPorts) error {
	rules, err := s.Store.ListFirewallRules(ctx)
	if err != nil {
		return err
	}
	return s.applyContentLocked(ctx, pp, rules)
}

func (s *Service) applyContentLocked(ctx context.Context, pp ProtectedPorts, rules []store.FirewallRule) error {
	content := RenderNFTables(pp, rules)
	run := s.run()

	if err := atomic.AtomicWriteAndReload(atomic.WriteOptions{
		Path:    s.NFTPath,
		Content: []byte(content),
		Perm:    0o644,
		Validate: func(tmpPath string) error {
			cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			out, err := run(cctx, "nft", "-c", "-f", tmpPath)
			if err != nil {
				return fmt.Errorf("nftables 语法校验失败: %w (%s)", err, strings.TrimSpace(string(out)))
			}
			return nil
		},
		Reload: func() error {
			cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			out, err := run(cctx, "nft", "-f", s.NFTPath)
			if err != nil {
				return fmt.Errorf("加载 nftables 规则失败: %w (%s)", err, strings.TrimSpace(string(out)))
			}
			return nil
		},
	}); err != nil {
		return err
	}
	s.ensureMainConfInclude()
	return nil
}

func (s *Service) ensureMainConfInclude() {
	confPath := strings.TrimSpace(s.NFTMainConf)
	if confPath == "" {
		if s.NFTPath != DefaultNFTPath {
			return
		}
		confPath = DefaultNFTMainConfPath
	}
	includeLine := fmt.Sprintf(`include "%s"`, s.NFTPath)
	raw, err := os.ReadFile(confPath)
	if err != nil {
		if os.IsNotExist(err) {
			_ = atomic.AtomicWriteAndReload(atomic.WriteOptions{
				Path:    confPath,
				Content: []byte("#!/usr/sbin/nft -f\n" + includeLine + "\n"),
				Perm:    0o644,
			})
		}
		return
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) == includeLine {
			return
		}
	}
	next := string(raw)
	if next != "" && !strings.HasSuffix(next, "\n") {
		next += "\n"
	}
	next += includeLine + "\n"
	_ = atomic.AtomicWriteAndReload(atomic.WriteOptions{
		Path:    confPath,
		Content: []byte(next),
		Perm:    0o644,
	})
}

func (s *Service) run() Runner {
	if s.Run != nil {
		return s.Run
	}
	return defaultRunner
}

// ManagedUDPRule 描述由业务模块（如 Hysteria 2）自动联动的 UDP 放行规则。
type ManagedUDPRule struct {
	PortSpec string
	Comment  string
}

// SyncManagedUDPRules 幂等同步某业务模块自动管理的 UDP accept 规则：
// - 仅清理 oldSpecs 中且备注前缀匹配 commentPrefix 的旧规则（绝不误删用户手工规则与受保护端口）。
// - 缺失的 newRules 自动补齐；变更时通过 AtomicWriteAndReload + `nft -c -f` 原子应用，失败自动回滚。
func (s *Service) SyncManagedUDPRules(ctx context.Context, oldSpecs []string, newRules []ManagedUDPRule, commentPrefix string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.Store == nil {
		return errors.New("防火墙服务缺少有效的 Store")
	}

	prefix := strings.TrimSpace(commentPrefix)
	desired := map[string]string{}
	var desiredOrder []string
	for _, r := range newRules {
		_, norm, err := ParsePortSpec(r.PortSpec)
		if err != nil {
			return fmt.Errorf("联动放行端口格式不合法：%w", err)
		}
		if _, exists := desired[norm]; !exists {
			desiredOrder = append(desiredOrder, norm)
		}
		comment := SanitizeComment(r.Comment)
		if prefix != "" && !strings.HasPrefix(comment, prefix) {
			comment = SanitizeComment(prefix + " " + comment)
		}
		desired[norm] = comment
	}

	oldSet := map[string]bool{}
	for _, spec := range oldSpecs {
		if _, norm, err := ParsePortSpec(spec); err == nil {
			oldSet[norm] = true
		}
	}

	existing, err := s.Store.ListFirewallRules(ctx)
	if err != nil {
		return err
	}

	existingAcceptUDP := map[string]store.FirewallRule{}
	var toDelete []store.FirewallRule
	for _, r := range existing {
		if r.Protocol != "udp" || r.Action != "accept" {
			continue
		}
		existingAcceptUDP[r.PortSpec] = r
		_, stillWanted := desired[r.PortSpec]
		if !stillWanted && oldSet[r.PortSpec] {
			if prefix == "" || strings.HasPrefix(r.Comment, prefix) {
				toDelete = append(toDelete, r)
			}
		}
	}

	var toAdd []ManagedUDPRule
	for _, norm := range desiredOrder {
		if _, exists := existingAcceptUDP[norm]; !exists {
			toAdd = append(toAdd, ManagedUDPRule{PortSpec: norm, Comment: desired[norm]})
		}
	}

	if len(toDelete) == 0 && len(toAdd) == 0 {
		return nil
	}

	var addedIDs []int64
	var deletedRules []store.FirewallRule
	rollbackDB := func() {
		for _, id := range addedIDs {
			_ = s.Store.DeleteFirewallRule(ctx, id)
		}
		for _, r := range deletedRules {
			_, _ = s.Store.AddFirewallRule(ctx, r.Protocol, r.PortSpec, r.Action, r.Comment)
		}
	}

	for _, r := range toDelete {
		if err := s.Store.DeleteFirewallRule(ctx, r.ID); err != nil {
			rollbackDB()
			return err
		}
		deletedRules = append(deletedRules, r)
	}
	for _, r := range toAdd {
		created, err := s.Store.AddFirewallRule(ctx, "udp", r.PortSpec, "accept", r.Comment)
		if err != nil {
			rollbackDB()
			return err
		}
		addedIDs = append(addedIDs, created.ID)
	}

	pp := s.ProtectedPorts(ctx)
	if err := s.applyLocked(ctx, pp); err != nil {
		rollbackDB()
		return err
	}
	return nil
}

// CheckNFTAvailable 检测本机是否安装 nft 命令（供前端状态提示）。
func (s *Service) CheckNFTAvailable() bool {
	_, err := exec.LookPath("nft")
	return err == nil
}
