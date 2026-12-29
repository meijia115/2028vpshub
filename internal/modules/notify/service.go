package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/meijia115/2028vpshub/internal/core/audit"
	"github.com/meijia115/2028vpshub/internal/core/store"
)

// SenderFunc 抽象邮件发送实现（方便单元测试注入 mock 或自定义 TLS 配置）。
type SenderFunc func(ctx context.Context, cfg SMTPConfig, subject, body string, attachments []Attachment, opts SendOptions) error

// Service 管理模块 10.2 SMTP 配置、7 类告警事件开关与对外告警接口。
type Service struct {
	Store         *store.Store
	Audit         *audit.Logger
	Sender        SenderFunc
	AlertCooldown time.Duration

	coolMu   sync.Mutex
	lastSent map[string]time.Time
}

// NewService 创建邮件通知服务。
func NewService(st *store.Store, aud *audit.Logger) *Service {
	if aud == nil && st != nil {
		aud = audit.New(st)
	}
	return &Service{
		Store:  st,
		Audit:  aud,
		Sender: SendMail,
	}
}

func (s *Service) sender() SenderFunc {
	if s.Sender != nil {
		return s.Sender
	}
	return SendMail
}

// LoadConfig 读取持久化 SMTP 配置与告警事件开关。
func (s *Service) LoadConfig(ctx context.Context) (SMTPConfig, map[string]bool, error) {
	cfg := SMTPConfig{
		Encryption: EncryptionSSL,
		Port:       465,
	}
	events := DefaultEventMap()

	if s.Store == nil {
		return cfg, events, nil
	}

	if raw, ok, err := s.Store.GetSetting(ctx, SettingKeySMTP); err != nil {
		return cfg, events, err
	} else if ok && strings.TrimSpace(raw) != "" {
		if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
			return cfg, events, fmt.Errorf("解析已保存 SMTP 配置失败: %w", err)
		}
		cfg.Encryption = normalizeEncryption(cfg.Encryption)
		if cfg.Port == 0 {
			cfg.Port = defaultPortForEncryption(cfg.Encryption)
		}
	}

	if raw, ok, err := s.Store.GetSetting(ctx, SettingKeyEvents); err != nil {
		return cfg, events, err
	} else if ok && strings.TrimSpace(raw) != "" {
		var saved map[string]bool
		if err := json.Unmarshal([]byte(raw), &saved); err == nil {
			for k, v := range saved {
				if _, known := events[k]; known {
					events[k] = v
				}
			}
		}
	}

	return cfg, events, nil
}

// Snapshot 返回前端所需脱敏快照。
func (s *Service) Snapshot(ctx context.Context) (StatusSnapshot, error) {
	cfg, events, err := s.LoadConfig(ctx)
	if err != nil {
		return StatusSnapshot{}, err
	}
	return StatusSnapshot{
		SMTP:      cfg.ToView(),
		Events:    events,
		EventMeta: AllEvents,
	}, nil
}

// SaveConfig 保存 SMTP 配置（密码留空时保留旧密码）与 7 类告警开关。
func (s *Service) SaveConfig(ctx context.Context, req UpdateConfigRequest) (StatusSnapshot, error) {
	prev, prevEvents, err := s.LoadConfig(ctx)
	if err != nil {
		return StatusSnapshot{}, err
	}

	next := SMTPConfig{
		Enabled:    req.Enabled,
		Host:       req.Host,
		Port:       req.Port,
		Encryption: req.Encryption,
		Username:   req.Username,
		Password:   prev.Password,
		From:       req.From,
		FromName:   req.FromName,
		To:         req.To,
	}
	if req.ClearPassword {
		next.Password = ""
	} else if req.Password != "" {
		next.Password = req.Password
	}

	if err := next.Validate(next.Enabled); err != nil {
		return StatusSnapshot{}, err
	}

	nextEvents := DefaultEventMap()
	for k, v := range prevEvents {
		nextEvents[k] = v
	}
	for k, v := range req.Events {
		if _, known := nextEvents[k]; known {
			nextEvents[k] = v
		}
	}

	smtpJSON, err := json.Marshal(next)
	if err != nil {
		return StatusSnapshot{}, err
	}
	eventsJSON, err := json.Marshal(nextEvents)
	if err != nil {
		return StatusSnapshot{}, err
	}

	if s.Store != nil {
		if err := s.Store.SetSettings(ctx, map[string]string{
			SettingKeySMTP:   string(smtpJSON),
			SettingKeyEvents: string(eventsJSON),
		}); err != nil {
			return StatusSnapshot{}, err
		}
	}

	s.audit(ctx, req.Actor, req.ClientIP, "save_config",
		fmt.Sprintf("已更新 SMTP 通知配置（启用=%v，主机=%s:%d，加密=%s）", next.Enabled, next.Host, next.Port, next.Encryption))

	return StatusSnapshot{
		SMTP:      next.ToView(),
		Events:    nextEvents,
		EventMeta: AllEvents,
	}, nil
}

// SendTest 发送一封测试邮件，支持指定临时收件人覆盖。
func (s *Service) SendTest(ctx context.Context, overrideTo, actor, clientIP string) error {
	cfg, _, err := s.LoadConfig(ctx)
	if err != nil {
		return err
	}
	if err := cfg.Validate(true); err != nil {
		return err
	}

	var opts SendOptions
	target := strings.TrimSpace(overrideTo)
	if target != "" {
		rcpts, err := ParseRecipients(target)
		if err != nil {
			return err
		}
		if len(rcpts) == 0 {
			return fmt.Errorf("测试收件人邮箱不能为空")
		}
		opts.To = rcpts
	} else {
		target = cfg.To
	}

	subject := "[VPS Hub] SMTP 测试邮件"
	now := time.Now()
	body := fmt.Sprintf("您好，这是一封来自 VPS Hub 面板的测试邮件。\n\nSMTP 服务器：%s:%d（%s）\n发送时间：%s\n\n收到本邮件说明邮件告警通道已正常工作。",
		cfg.Host, cfg.Port, strings.ToUpper(cfg.Encryption), now.Format("2006-01-02 15:04:05 MST"))
	opts.Event = "test_mail"
	opts.TriggeredAt = now

	if err := s.sender()(ctx, cfg, subject, body, nil, opts); err != nil {
		s.audit(ctx, actor, clientIP, "test_failed", "测试邮件发送失败："+err.Error())
		return err
	}
	s.audit(ctx, actor, clientIP, "test_ok", "已成功发送测试邮件至 "+target)
	return nil
}

// SendAlert 是暴露给 M3.2 流量预警及 M4–M5 模块的统一内部告警接口。
// 若 SMTP 未启用或指定事件开关已关闭，则安全跳过并返回 nil。
func (s *Service) SendAlert(ctx context.Context, event, subject, body string, attachments ...Attachment) error {
	cfg, events, err := s.LoadConfig(ctx)
	if err != nil {
		return err
	}
	if !cfg.Enabled {
		return nil
	}
	if event != "" {
		if on, exists := events[event]; exists && !on {
			return nil
		}
	}
	if err := cfg.Validate(true); err != nil {
		return err
	}
	if strings.TrimSpace(subject) == "" {
		subject = "[VPS Hub] 系统告警"
	}

	cooldown := s.AlertCooldown
	if cooldown <= 0 {
		cooldown = 5 * time.Minute
	}
	coolKey := event + "|" + strings.TrimSpace(subject)
	now := time.Now()
	s.coolMu.Lock()
	if s.lastSent == nil {
		s.lastSent = map[string]time.Time{}
	}
	if prevAt, ok := s.lastSent[coolKey]; ok && now.Sub(prevAt) < cooldown {
		s.coolMu.Unlock()
		return nil
	}
	s.lastSent[coolKey] = now
	if len(s.lastSent) > 200 {
		for k, ts := range s.lastSent {
			if now.Sub(ts) >= cooldown {
				delete(s.lastSent, k)
			}
		}
	}
	s.coolMu.Unlock()

	if err := s.sender()(ctx, cfg, subject, body, attachments, SendOptions{
		Event:       event,
		TriggeredAt: now,
	}); err != nil {
		s.coolMu.Lock()
		delete(s.lastSent, coolKey)
		s.coolMu.Unlock()
		s.audit(ctx, "system", "", "alert_failed", fmt.Sprintf("事件 %s 告警邮件发送失败：%s", event, err.Error()))
		return err
	}
	s.audit(ctx, "system", "", "alert_sent", fmt.Sprintf("事件 %s 告警邮件已发送：%s", event, subject))
	return nil
}

func (s *Service) audit(ctx context.Context, actor, clientIP, action, detail string) {
	if s.Audit == nil {
		return
	}
	if strings.TrimSpace(actor) == "" {
		actor = "system"
	}
	_ = s.Audit.Log(ctx, actor, clientIP, "notify", action, detail)
}
