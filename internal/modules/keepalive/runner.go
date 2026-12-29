package keepalive

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

const (
	// DefaultDwellMinSec / DefaultDwellMaxSec 定义登录后随机停留的允许范围与默认值（秒）。
	DefaultDwellMinSec = 60
	DefaultDwellMaxSec = 600
	maxCaptchasPerRun  = 3
	maxCaptchaBudget   = 180 * time.Second
)

// BrowserDriver 抽象单次浏览器交互能力（生产使用 ChromiumSession，单测可注入替身）。
type BrowserDriver interface {
	Navigate(ctx context.Context, targetURL string, waitLoad time.Duration) error
	EvalString(ctx context.Context, expr string) (string, error)
	CaptureScreenshot(ctx context.Context) ([]byte, error)
	Close()
}

// CaptchaSolver 抽象 2Captcha 求解接口（生产使用 TwoCaptchaClient，单测可注入替身）。
type CaptchaSolver interface {
	SolveImage(ctx context.Context, imageBase64 string) (string, error)
	SolveRecaptchaV2(ctx context.Context, siteKey, pageURL string) (string, error)
	SolveTurnstile(ctx context.Context, siteKey, pageURL string) (string, error)
}

// RunInput 描述一次保活执行所需全部上下文。
type RunInput struct {
	TaskName       string
	Template       Template
	Credentials    map[string]string
	CheckURL       string
	StepsOverride  []Step
	DefaultTimeout time.Duration
	DwellMinSec    int
	DwellMaxSec    int
	RandIntFn      func(int) int
	SleepFn        func(ctx context.Context, d time.Duration) error
	Solver         CaptchaSolver
	Driver         BrowserDriver
}

// NormalizeDwellRange 将老记录的 0 值回退到默认 60–600 秒并保证合法区间。
func NormalizeDwellRange(minSec, maxSec int) (int, int) {
	if minSec <= 0 && maxSec <= 0 {
		return DefaultDwellMinSec, DefaultDwellMaxSec
	}
	if minSec <= 0 {
		minSec = DefaultDwellMinSec
	}
	if maxSec <= 0 {
		maxSec = DefaultDwellMaxSec
	}
	if minSec < DefaultDwellMinSec {
		minSec = DefaultDwellMinSec
	}
	if minSec > DefaultDwellMaxSec {
		minSec = DefaultDwellMaxSec
	}
	if maxSec < DefaultDwellMinSec {
		maxSec = DefaultDwellMinSec
	}
	if maxSec > DefaultDwellMaxSec {
		maxSec = DefaultDwellMaxSec
	}
	if minSec > maxSec {
		maxSec = minSec
	}
	return minSec, maxSec
}

// ValidateDwellRange 校验 API 传入的登录后随机停留区间（两者全 0 时回退默认 60–600 秒）。
func ValidateDwellRange(minSec, maxSec int) (int, int, error) {
	if minSec == 0 && maxSec == 0 {
		return DefaultDwellMinSec, DefaultDwellMaxSec, nil
	}
	if minSec == 0 {
		minSec = DefaultDwellMinSec
	}
	if maxSec == 0 {
		maxSec = DefaultDwellMaxSec
	}
	if minSec < DefaultDwellMinSec || minSec > DefaultDwellMaxSec {
		return 0, 0, fmt.Errorf("登录后最短停留时间须在 %d–%d 秒之间", DefaultDwellMinSec, DefaultDwellMaxSec)
	}
	if maxSec < DefaultDwellMinSec || maxSec > DefaultDwellMaxSec {
		return 0, 0, fmt.Errorf("登录后最长停留时间须在 %d–%d 秒之间", DefaultDwellMinSec, DefaultDwellMaxSec)
	}
	if minSec > maxSec {
		return 0, 0, errors.New("登录后最短停留时间不能大于最长停留时间")
	}
	return minSec, maxSec, nil
}

func defaultSleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func randomIntN(n int, custom func(int) int) int {
	if n <= 1 {
		return 0
	}
	if custom != nil {
		v := custom(n)
		if v < 0 {
			return 0
		}
		if v >= n {
			return n - 1
		}
		return v
	}
	bi, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0
	}
	return int(bi.Int64())
}

func performRandomDwell(ctx context.Context, in RunInput, logf func(string, ...any)) error {
	minSec, maxSec := NormalizeDwellRange(in.DwellMinSec, in.DwellMaxSec)
	span := maxSec - minSec + 1
	dwellSec := minSec + randomIntN(span, in.RandIntFn)
	sleepFn := in.SleepFn
	if sleepFn == nil {
		sleepFn = defaultSleepCtx
	}

	logf("登录后随机停留 %d 秒（配置区间 %d–%d 秒）", dwellSec, minSec, maxSec)

	// 拆分为 2–4 段并穿插轻度滚动，模拟真人停留且支持 ctx 立即取消
	segments := 1
	if dwellSec >= 180 {
		segments = 4
	} else if dwellSec >= 90 {
		segments = 3
	} else if dwellSec >= 20 {
		segments = 2
	}
	baseSec := dwellSec / segments
	remSec := dwellSec % segments
	for i := 0; i < segments; i++ {
		seg := baseSec
		if i == segments-1 {
			seg += remSec
		}
		if seg > 0 {
			if err := sleepFn(ctx, time.Duration(seg)*time.Second); err != nil {
				return err
			}
		}
		if i < segments-1 && in.Driver != nil {
			expr := `window.scrollBy({top: Math.floor(window.innerHeight*0.35), behavior:'smooth'}); 'OK'`
			if i%2 == 1 {
				expr = `window.scrollTo({top: 0, behavior:'smooth'}); 'OK'`
			}
			_, _ = in.Driver.EvalString(ctx, expr)
		}
	}
	return nil
}

// RunOutcome 描述单次执行结果与脱敏步骤日志。
type RunOutcome struct {
	OK            bool
	ReusedSession bool
	Summary       string
	Logs          []string
	FinalURL      string
	PageTitle     string
	ScreenshotPNG []byte
	Err           error
}

// ExecuteKeepaliveRun 执行完整保活流程：优先复用有效登录态 → 仅在过期时登录 → 结束时统一采集落地页 URL、标题与最近 1 张凭证截图。
func ExecuteKeepaliveRun(ctx context.Context, in RunInput) RunOutcome {
	var logs []string
	var extraSecrets []string
	if tc, ok := in.Solver.(*TwoCaptchaClient); ok && strings.TrimSpace(tc.APIKey) != "" {
		extraSecrets = append(extraSecrets, tc.APIKey)
	}
	logf := func(format string, args ...any) {
		line := fmt.Sprintf("[%s] %s", time.Now().Format("15:04:05"), fmt.Sprintf(format, args...))
		logs = append(logs, redactSecrets(line, in.Credentials, extraSecrets...))
	}

	var captchaCount int
	captchaDeadline := time.Now().Add(maxCaptchaBudget)

	out := RunOutcome{}
	captureEvidence := func(label string) {
		ectx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if in.Driver == nil {
			return
		}
		if curURL, uerr := in.Driver.EvalString(ectx, "location.href"); uerr == nil {
			out.FinalURL = strings.TrimSpace(curURL)
		}
		if title, terr := in.Driver.EvalString(ectx, "document.title"); terr == nil {
			out.PageTitle = strings.TrimSpace(title)
		}
		if out.FinalURL != "" || out.PageTitle != "" {
			logf("落地页：%s | 标题：%s", out.FinalURL, out.PageTitle)
		}
		if png, serr := in.Driver.CaptureScreenshot(ectx); serr == nil && len(png) > 0 {
			out.ScreenshotPNG = png
			logf("已截取%s截图（%d 字节）", label, len(png))
		} else if serr != nil {
			logf("%s截图采集失败（忽略）：%v", label, serr)
		}
	}
	fail := func(err error, msg string) RunOutcome {
		logf("FAIL: %s (%v)", msg, err)
		captureEvidence("失败页面")
		out.OK = false
		out.Summary = msg
		out.Err = err
		out.Logs = logs
		return out
	}

	if in.Driver == nil {
		out.Err = errors.New("未初始化浏览器驱动")
		out.Summary = "未初始化浏览器驱动"
		out.Logs = logs
		return out
	}

	checkURL := strings.TrimSpace(in.CheckURL)
	if checkURL == "" {
		checkURL = renderVars(in.Template.CheckURL, in.Credentials)
	}
	loginSteps := in.Template.LoginSteps
	if len(in.StepsOverride) > 0 {
		loginSteps = in.StepsOverride
	}

	// 1. 优先复用有效登录态（免输密码、省 2Captcha 额度）
	if checkURL != "" && strings.TrimSpace(in.Template.LoggedInAssert.Action) != "" && len(in.StepsOverride) == 0 {
		if verr := ValidateConcreteHTTPURL(checkURL); verr != nil {
			return fail(verr, fmt.Sprintf("登录态检测页 URL 被安全策略拦截：%v", verr))
		}
		logf("优先检测登录态：%s", checkURL)
		if err := in.Driver.Navigate(ctx, checkURL, 15*time.Second); err == nil {
			if aerr := evalAssert(ctx, in.Driver, in.Template.LoggedInAssert); aerr == nil {
				out.ReusedSession = true
				logf("检测到隔离区 Cookie 仍有效，直接复用登录态（跳过输密码与验证码）")
				for i, st := range in.Template.BrowseSteps {
					if err := execStep(ctx, in, st, logf, &captchaCount, captchaDeadline); err != nil {
						if st.Optional {
							logf("轻度浏览可选步骤 %d 跳过：%v", i+1, err)
							continue
						}
						return fail(err, fmt.Sprintf("已登录态浏览第 %d 步失败", i+1))
					}
				}
				if err := performRandomDwell(ctx, in, logf); err != nil {
					return fail(err, "登录后随机停留被取消")
				}
				out.OK = true
				out.Summary = "已复用有效登录态完成轻度浏览保活"
				captureEvidence("凭证")
				out.Logs = logs
				return out
			}
			logf("当前登录态已过期或未登录，准备执行自动登录步骤")
		} else {
			logf("访问登录态检测页异常（将尝试直接走登录流程）：%v", err)
		}
	}

	// 2. 执行登录 / 自定义步骤
	if len(loginSteps) == 0 {
		return fail(errors.New("没有可执行的保活步骤"), "未配置保活步骤")
	}
	for i, st := range loginSteps {
		if err := execStep(ctx, in, st, logf, &captchaCount, captchaDeadline); err != nil {
			if st.Optional {
				logf("可选步骤 %d (%s) 跳过：%v", i+1, st.Action, err)
				continue
			}
			return fail(err, fmt.Sprintf("执行第 %d 步（%s）失败：%v", i+1, st.Action, err))
		}
	}

	if err := performRandomDwell(ctx, in, logf); err != nil {
		return fail(err, "登录后随机停留被取消")
	}

	out.OK = true
	out.Summary = "保活步骤执行完成，站点状态正常"
	captureEvidence("凭证")
	out.Logs = logs
	return out
}

func execStep(ctx context.Context, in RunInput, s Step, logf func(string, ...any), captchaCount *int, captchaDeadline time.Time) error {
	act := strings.ToLower(strings.TrimSpace(s.Action))
	note := strings.TrimSpace(s.Note)
	switch act {
	case "goto":
		target := renderVars(s.URL, in.Credentials)
		if err := ValidateConcreteHTTPURL(target); err != nil {
			return fmt.Errorf("目标 URL 安全校验失败：%w", err)
		}
		logf("步骤 goto: %s %s", target, note)
		return in.Driver.Navigate(ctx, target, 18*time.Second)

	case "wait":
		timeout := time.Duration(s.TimeoutSec) * time.Second
		if timeout <= 0 {
			timeout = 15 * time.Second
		}
		if timeout > 90*time.Second {
			timeout = 90 * time.Second
		}
		logf("步骤 wait (%s): selector=%q url=%q text=%q", timeout, s.Selector, s.URLContains, s.TextContains)
		deadline := time.Now().Add(timeout)
		for {
			if err := evalAssert(ctx, in.Driver, s); err == nil {
				return nil
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("等待超时（%s）", timeout)
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(450 * time.Millisecond):
			}
		}

	case "fill":
		val := renderVars(s.Value, in.Credentials)
		displayVal := val
		if strings.Contains(s.Value, "{{password}}") || strings.Contains(strings.ToLower(s.Selector), "pass") {
			displayVal = "******"
		}
		logf("步骤 fill: selector=%q value=%q %s", s.Selector, displayVal, note)
		selJSON, _ := json.Marshal(s.Selector)
		valJSON, _ := json.Marshal(val)
		expr := fmt.Sprintf(`(()=>{
			const el=document.querySelector(%s);
			if(!el) return 'NOT_FOUND';
			el.focus();
			const setter=Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype,'value')?.set;
			if(setter && el.tagName==='INPUT'){ setter.call(el,%s); } else { el.value=%s; }
			el.dispatchEvent(new Event('input',{bubbles:true}));
			el.dispatchEvent(new Event('change',{bubbles:true}));
			return 'OK';
		})()`, string(selJSON), string(valJSON), string(valJSON))
		res, err := in.Driver.EvalString(ctx, expr)
		if err != nil {
			return err
		}
		if res != "OK" {
			return fmt.Errorf("未找到输入框：%s", s.Selector)
		}
		return nil

	case "click":
		logf("步骤 click: selector=%q %s", s.Selector, note)
		selJSON, _ := json.Marshal(s.Selector)
		expr := fmt.Sprintf(`(()=>{
			const el=document.querySelector(%s);
			if(!el) return 'NOT_FOUND';
			el.scrollIntoView({block:'center'});
			el.click();
			return 'OK';
		})()`, string(selJSON))
		res, err := in.Driver.EvalString(ctx, expr)
		if err != nil {
			return err
		}
		if res != "OK" {
			return fmt.Errorf("未找到可点击元素：%s", s.Selector)
		}
		time.Sleep(500 * time.Millisecond)
		return nil

	case "assert":
		logf("步骤 assert: selector=%q url=%q not_url=%q text=%q not_text=%q", s.Selector, s.URLContains, s.NotURLContains, s.TextContains, s.NotText)
		return evalAssert(ctx, in.Driver, s)

	case "scroll":
		logf("步骤 scroll: %s", note)
		_, _ = in.Driver.EvalString(ctx, `window.scrollBy({top: Math.floor(window.innerHeight*0.6), behavior:'smooth'}); 'OK'`)
		time.Sleep(800 * time.Millisecond)
		_, _ = in.Driver.EvalString(ctx, `window.scrollTo({top: 0, behavior:'smooth'}); 'OK'`)
		return nil

	case "sleep":
		sec := s.Seconds
		if sec <= 0 {
			sec = 1
		}
		if sec > MaxStepSleepSec {
			sec = MaxStepSleepSec
		}
		logf("步骤 sleep: %ds %s", sec, note)
		timer := time.NewTimer(time.Duration(sec) * time.Second)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return nil
		}

	case "solve_captcha":
		if captchaCount != nil {
			*captchaCount++
			if *captchaCount > maxCaptchasPerRun {
				return fmt.Errorf("单次保活验证码调用次数超过安全上限（%d 次），已中止以防余额异常消耗", maxCaptchasPerRun)
			}
		}
		if !captchaDeadline.IsZero() && time.Now().After(captchaDeadline) {
			return errors.New("单次保活验证码累计耗时超过安全上限（180s），已中止")
		}
		return execSolveCaptcha(ctx, in, s, logf, captchaDeadline)

	default:
		return fmt.Errorf("不支持的步骤动作：%s", s.Action)
	}
}

func execSolveCaptcha(ctx context.Context, in RunInput, s Step, logf func(string, ...any), captchaDeadline time.Time) error {
	ct := strings.ToLower(strings.TrimSpace(s.CaptchaType))
	if in.Solver == nil {
		if s.Optional {
			logf("未配置 2Captcha，跳过可选验证码步骤（%s）", ct)
			return nil
		}
		return errors.New("未配置 2Captcha API Key，无法求解验证码")
	}

	timeout := time.Duration(s.TimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = in.DefaultTimeout
	}
	if timeout <= 0 {
		timeout = defaultCaptchaTimeout
	}
	if !captchaDeadline.IsZero() {
		if rem := time.Until(captchaDeadline); rem < timeout {
			if rem <= 0 {
				return errors.New("验证码累计时间预算已耗尽")
			}
			timeout = rem
		}
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	pageURL, _ := in.Driver.EvalString(ctx, "location.href")

	switch ct {
	case "image":
		selJSON, _ := json.Marshal(s.Selector)
		extractExpr := fmt.Sprintf(`(()=>{
			const el=document.querySelector(%s);
			if(!el) return '';
			if(el.tagName==='IMG' && el.src && el.src.startsWith('data:image')) return el.src;
			try{
				const cv=document.createElement('canvas');
				cv.width=el.naturalWidth||el.width||180;
				cv.height=el.naturalHeight||el.height||60;
				cv.getContext('2d').drawImage(el,0,0,cv.width,cv.height);
				return cv.toDataURL('image/png');
			}catch(e){ return ''; }
		})()`, string(selJSON))
		imgData, err := in.Driver.EvalString(ctx, extractExpr)
		if err != nil {
			return err
		}
		if strings.TrimSpace(imgData) == "" {
			return fmt.Errorf("未找到图片验证码或无法提取图像：%s", s.Selector)
		}
		logf("提交图片验证码至 2Captcha 求解")
		code, err := in.Solver.SolveImage(cctx, imgData)
		if err != nil {
			return err
		}
		tgtJSON, _ := json.Marshal(s.TargetInput)
		codeJSON, _ := json.Marshal(code)
		fillExpr := fmt.Sprintf(`(()=>{
			const el=document.querySelector(%s);
			if(!el) return 'NOT_FOUND';
			el.value=%s;
			el.dispatchEvent(new Event('input',{bubbles:true}));
			el.dispatchEvent(new Event('change',{bubbles:true}));
			return 'OK';
		})()`, string(tgtJSON), string(codeJSON))
		res, err := in.Driver.EvalString(ctx, fillExpr)
		if err != nil || res != "OK" {
			return fmt.Errorf("填入图片验证码结果失败：%s", s.TargetInput)
		}
		logf("图片验证码求解并填入成功")
		return nil

	case "recaptcha":
		siteKey := strings.TrimSpace(s.SiteKey)
		if siteKey == "" {
			siteKey, _ = in.Driver.EvalString(ctx, `(()=>{
				const el=document.querySelector('[data-sitekey].g-recaptcha, .g-recaptcha[data-sitekey], [data-sitekey]');
				if(el && el.getAttribute('data-sitekey')) return el.getAttribute('data-sitekey');
				const fr=document.querySelector('iframe[src*="recaptcha"]');
				if(fr){
					const m=fr.src.match(/[?&]k=([^&]+)/);
					if(m) return decodeURIComponent(m[1]);
				}
				return '';
			})()`)
		}
		if strings.TrimSpace(siteKey) == "" {
			return errors.New("当前页面未检测到 reCAPTCHA sitekey")
		}
		logf("检测到 reCAPTCHA（sitekey=%.12s...），提交 2Captcha 求解", siteKey)
		token, err := in.Solver.SolveRecaptchaV2(cctx, siteKey, pageURL)
		if err != nil {
			return err
		}
		tokJSON, _ := json.Marshal(token)
		injectExpr := fmt.Sprintf(`(()=>{
			const tok=%s;
			document.querySelectorAll('textarea[name="g-recaptcha-response"], #g-recaptcha-response').forEach(el=>{
				el.value=tok;
				el.textContent=tok;
				el.dispatchEvent(new Event('input',{bubbles:true}));
				el.dispatchEvent(new Event('change',{bubbles:true}));
			});
			const cbEl=document.querySelector('[data-callback]');
			const cbName=cbEl && cbEl.getAttribute('data-callback');
			if(cbName && typeof window[cbName]==='function'){ try{ window[cbName](tok); }catch(e){} }
			return 'OK';
		})()`, string(tokJSON))
		_, err = in.Driver.EvalString(ctx, injectExpr)
		if err != nil {
			return err
		}
		logf("reCAPTCHA token 已注入页面")
		return nil

	case "turnstile":
		siteKey := strings.TrimSpace(s.SiteKey)
		if siteKey == "" {
			siteKey, _ = in.Driver.EvalString(ctx, `(()=>{
				const el=document.querySelector('.cf-turnstile[data-sitekey], [data-sitekey]');
				if(el && el.getAttribute('data-sitekey')) return el.getAttribute('data-sitekey');
				return '';
			})()`)
		}
		if strings.TrimSpace(siteKey) == "" {
			return errors.New("当前页面未检测到 Cloudflare Turnstile sitekey")
		}
		logf("检测到 Turnstile（sitekey=%.12s...），提交 2Captcha 求解", siteKey)
		token, err := in.Solver.SolveTurnstile(cctx, siteKey, pageURL)
		if err != nil {
			return err
		}
		tokJSON, _ := json.Marshal(token)
		injectExpr := fmt.Sprintf(`(()=>{
			const tok=%s;
			document.querySelectorAll('input[name="cf-turnstile-response"], textarea[name="cf-turnstile-response"]').forEach(el=>{
				el.value=tok;
				el.dispatchEvent(new Event('input',{bubbles:true}));
				el.dispatchEvent(new Event('change',{bubbles:true}));
			});
			const cbEl=document.querySelector('.cf-turnstile[data-callback]');
			const cbName=cbEl && cbEl.getAttribute('data-callback');
			if(cbName && typeof window[cbName]==='function'){ try{ window[cbName](tok); }catch(e){} }
			return 'OK';
		})()`, string(tokJSON))
		_, err = in.Driver.EvalString(ctx, injectExpr)
		if err != nil {
			return err
		}
		logf("Turnstile token 已注入页面")
		return nil

	default:
		return fmt.Errorf("不支持的验证码类型：%s", s.CaptchaType)
	}
}

func evalAssert(ctx context.Context, drv BrowserDriver, s Step) error {
	if sel := strings.TrimSpace(s.Selector); sel != "" {
		selJSON, _ := json.Marshal(sel)
		res, err := drv.EvalString(ctx, fmt.Sprintf(`document.querySelector(%s) ? 'OK' : 'MISS'`, string(selJSON)))
		if err != nil {
			return err
		}
		if res != "OK" {
			return fmt.Errorf("未命中选择器 %q", sel)
		}
	}
	if u := strings.TrimSpace(s.URLContains); u != "" {
		cur, err := drv.EvalString(ctx, "location.href")
		if err != nil {
			return err
		}
		if !strings.Contains(strings.ToLower(cur), strings.ToLower(u)) {
			return fmt.Errorf("当前 URL %q 未包含 %q", cur, u)
		}
	}
	if nu := strings.TrimSpace(s.NotURLContains); nu != "" {
		cur, err := drv.EvalString(ctx, "location.href")
		if err != nil {
			return err
		}
		if strings.Contains(strings.ToLower(cur), strings.ToLower(nu)) {
			return fmt.Errorf("当前 URL %q 仍包含禁止片段 %q", cur, nu)
		}
	}
	if tc := strings.TrimSpace(s.TextContains); tc != "" {
		txt, err := drv.EvalString(ctx, "document.body ? document.body.innerText : ''")
		if err != nil {
			return err
		}
		if !strings.Contains(strings.ToLower(txt), strings.ToLower(tc)) {
			return fmt.Errorf("页面文本未包含 %q", tc)
		}
	}
	if nt := strings.TrimSpace(s.NotText); nt != "" {
		txt, err := drv.EvalString(ctx, "document.body ? document.body.innerText : ''")
		if err != nil {
			return err
		}
		if strings.Contains(strings.ToLower(txt), strings.ToLower(nt)) {
			return fmt.Errorf("页面仍包含禁止文本 %q", nt)
		}
	}
	return nil
}

func renderVars(raw string, creds map[string]string) string {
	if len(creds) == 0 || !strings.Contains(raw, "{{") {
		return raw
	}
	pairs := make([]string, 0, len(creds)*2+4)
	for k, v := range creds {
		pairs = append(pairs, "{{"+k+"}}", v)
	}
	if u, ok := creds["username"]; ok && creds["email"] == "" {
		pairs = append(pairs, "{{email}}", u)
	}
	if e, ok := creds["email"]; ok && creds["username"] == "" {
		pairs = append(pairs, "{{username}}", e)
	}
	return strings.NewReplacer(pairs...).Replace(raw)
}

func redactSecrets(text string, creds map[string]string, extra ...string) string {
	out := text
	for k, v := range creds {
		lk := strings.ToLower(k)
		if (strings.Contains(lk, "pass") || strings.Contains(lk, "secret") || strings.Contains(lk, "token") || strings.Contains(lk, "key")) && len(v) >= 2 {
			out = strings.ReplaceAll(out, v, "******")
		}
	}
	for _, s := range extra {
		if len(strings.TrimSpace(s)) >= 4 {
			out = strings.ReplaceAll(out, s, "******")
		}
	}
	return out
}
