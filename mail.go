package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"html"
	"log/slog"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"strconv"
	"strings"
	"time"
)

type mailResult struct {
	Status, Message string
	Retry           bool
}

func mailFailure(stage string, err error, submitted bool) mailResult {
	var reply *textproto.Error
	if errors.As(err, &reply) {
		return mailResult{Status: "failed", Message: fmt.Sprintf("%s失败（SMTP %d）", stage, reply.Code), Retry: reply.Code >= 400 && reply.Code < 500 && stage != "身份验证"}
	}
	if submitted {
		return mailResult{Status: "uncertain", Message: "邮件提交结果待确认，请先检查收件情况再决定是否补发"}
	}
	var certErr *tls.CertificateVerificationError
	if errors.As(err, &certErr) {
		return mailResult{Status: "failed", Message: "SMTP 证书验证失败，请检查主机名和证书"}
	}
	return mailResult{Status: "failed", Message: stage + "失败，请检查 SMTP 配置或网络", Retry: stage != "身份验证"}
}

type loginAuth struct {
	username, password string
	step               int
}

func (a *loginAuth) Start(server *smtp.ServerInfo) (string, []byte, error) {
	if !server.TLS {
		return "", nil, errors.New("TLS required")
	}
	return "LOGIN", nil, nil
}
func (a *loginAuth) Next(_ []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	a.step++
	switch a.step {
	case 1:
		return []byte(a.username), nil
	case 2:
		return []byte(a.password), nil
	}
	return nil, errors.New("unexpected authentication challenge")
}

// Connect to a resolved public address, but verify TLS against the configured
// hostname. This prevents SMTP settings from probing local services/metadata.
func smtpConnection(ctx context.Context, c SMTPConfig) (net.Conn, error) {
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", c.Host)
	if err != nil {
		return nil, err
	}
	var last error
	for _, ip := range ips {
		if !isPublicOutboundAddress(ip) {
			continue
		}
		dialer := net.Dialer{Timeout: 5 * time.Second}
		conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(c.Port)))
		if err == nil {
			return conn, nil
		}
		last = err
	}
	if last == nil {
		last = errors.New("no public SMTP address")
	}
	return nil, last
}

func sendMail(ctx context.Context, c SMTPConfig, job MailJob, publicURL string) mailResult {
	return sendMailWithDial(ctx, c, job, publicURL, smtpConnection, nil)
}

// Dial and roots are injectable for the local SMTP integration test. Production
// always uses public-address validation and the system trust store.
func sendMailWithDial(ctx context.Context, c SMTPConfig, job MailJob, publicURL string, dial func(context.Context, SMTPConfig) (net.Conn, error), tlsConfig *tls.Config) mailResult {
	if err := validateSMTP(c); err != nil {
		return mailResult{Status: "failed", Message: err.Error()}
	}
	recipient, err := mail.ParseAddress(job.Recipient)
	if err != nil || recipient.Address != job.Recipient || strings.ContainsAny(job.Recipient, "\r\n") {
		return mailResult{Status: "failed", Message: "收件地址无效"}
	}
	message, err := mailMessage(c, job, publicURL)
	if err != nil {
		return mailResult{Status: "failed", Message: "邮件内容生成失败"}
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	conn, err := dial(ctx, c)
	if err != nil {
		return mailFailure("连接", err, false)
	}
	defer conn.Close()
	rawConn := conn
	stop := context.AfterFunc(ctx, func() { _ = rawConn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	if tlsConfig == nil {
		tlsConfig = &tls.Config{ServerName: c.Host, MinVersion: tls.VersionTLS12}
	}
	if c.Encryption == "tls" {
		secure := tls.Client(conn, tlsConfig)
		if err = secure.HandshakeContext(ctx); err != nil {
			return mailFailure("TLS 握手", err, false)
		}
		conn = secure
	}
	client, err := smtp.NewClient(conn, c.Host)
	if err != nil {
		return mailFailure("连接", err, false)
	}
	defer client.Close()
	if c.Encryption == "starttls" {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return mailResult{Status: "failed", Message: "SMTP 服务不支持 STARTTLS，未发送凭据"}
		}
		if err = client.StartTLS(tlsConfig); err != nil {
			return mailFailure("TLS 握手", err, false)
		}
	}
	if c.Username != "" {
		ok, mechanisms := client.Extension("AUTH")
		if !ok {
			return mailResult{Status: "failed", Message: "SMTP 服务不支持身份验证"}
		}
		var auth smtp.Auth
		if c.AuthMethod != "login" && strings.Contains(" "+mechanisms+" ", " PLAIN ") {
			auth = smtp.PlainAuth("", c.Username, c.Password, c.Host)
		} else if c.AuthMethod != "plain" && strings.Contains(" "+mechanisms+" ", " LOGIN ") {
			auth = &loginAuth{username: c.Username, password: c.Password}
		} else {
			return mailResult{Status: "failed", Message: "SMTP 服务不支持 PLAIN 或 LOGIN 认证"}
		}
		if err = client.Auth(auth); err != nil {
			return mailFailure("身份验证", err, false)
		}
	}
	if err = client.Mail(c.From); err != nil {
		return mailFailure("发件地址", err, false)
	}
	if err = client.Rcpt(job.Recipient); err != nil {
		return mailFailure("收件地址", err, false)
	}
	writer, err := client.Data()
	if err != nil {
		return mailFailure("提交邮件", err, false)
	}
	if _, err = writer.Write(message); err != nil {
		return mailFailure("上传邮件", err, false)
	}
	// Once the DATA terminator is written, an I/O failure can mean the server
	// accepted the message. Never automatically resend that uncertain delivery.
	if err = writer.Close(); err != nil {
		return mailFailure("提交邮件", err, true)
	}
	// 250 after DATA is authoritative; a later QUIT failure cannot undo it.
	_ = client.Quit()
	return mailResult{Status: "accepted"}
}

func mailMessage(c SMTPConfig, j MailJob, publicURL string) ([]byte, error) {
	_, domain, ok := strings.Cut(c.From, "@")
	if !ok {
		return nil, errors.New("invalid sender")
	}
	from := (&mail.Address{Name: c.FromName, Address: c.From}).String()
	subject := "ZPIKA｜您的留言有新回复"
	if strings.HasPrefix(j.ReplyID, "test_") {
		subject = "ZPIKA｜邮件通知测试"
	}
	var body bytes.Buffer
	multi := multipart.NewWriter(&body)
	text := "您的问题：\n" + j.Question + "\n\n管理员回复：\n" + j.Answer + "\n\n查看完整对话、继续追问：\n" + publicURL + "\n\n本邮件用于回复提醒，请前往留言页面继续沟通。\n"
	formatted := `<!doctype html><html lang="zh-CN"><body style="font-family:system-ui,sans-serif;line-height:1.7"><h2>` + html.EscapeString(subject) + `</h2><h3>您的问题</h3><div style="white-space:pre-wrap">` + html.EscapeString(j.Question) + `</div><h3>管理员回复</h3><div style="white-space:pre-wrap">` + html.EscapeString(j.Answer) + `</div><p><a href="` + html.EscapeString(publicURL) + `">查看完整对话、继续追问</a></p><p>本邮件用于回复提醒，请前往留言页面继续沟通。</p></body></html>`
	for _, part := range []struct{ kind, content string }{{"text/plain", text}, {"text/html", formatted}} {
		h := textproto.MIMEHeader{}
		h.Set("Content-Type", part.kind+"; charset=UTF-8")
		h.Set("Content-Transfer-Encoding", "quoted-printable")
		w, err := multi.CreatePart(h)
		if err != nil {
			return nil, err
		}
		qp := quotedprintable.NewWriter(w)
		if _, err = qp.Write([]byte(part.content)); err != nil {
			return nil, err
		}
		if err = qp.Close(); err != nil {
			return nil, err
		}
	}
	if err := multi.Close(); err != nil {
		return nil, err
	}
	var result bytes.Buffer
	fmt.Fprintf(&result, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%s@%s>\r\nMIME-Version: 1.0\r\nAuto-Submitted: auto-generated\r\nContent-Type: multipart/alternative; boundary=%q\r\n\r\n", from, (&mail.Address{Address: j.Recipient}).String(), mime.QEncoding.Encode("UTF-8", subject), time.Now().Format(time.RFC1123Z), j.ReplyID, domain, multi.Boundary())
	result.Write(body.Bytes())
	return result.Bytes(), nil
}

func (a *App) startMailer(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	go func() {
		defer ticker.Stop()
		for {
			job, c, ok, err := a.store.claimMail(time.Now().UTC())
			if err != nil {
				slog.Error("claim mail failed")
			} else if ok {
				result := sendMail(ctx, c, job, strings.TrimSuffix(a.adminURL, "/admin")+"/")
				if err := a.store.finishMail(job, result, time.Now().UTC()); err != nil {
					slog.Error("mail result persistence failed", "reply_id", job.ReplyID)
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}

func (a *App) mailSettings(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, a.store.MailSettings())
}
func (a *App) updateMailSettings(w http.ResponseWriter, r *http.Request) {
	var input struct {
		SMTPConfig
		AdminToken string `json:"admin_token"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	if !a.auth.allowLogin(r) {
		writeJSON(w, 429, map[string]any{"error": "验证尝试过多，请稍后再试"})
		return
	}
	if !a.auth.validAdminToken(input.AdminToken) {
		writeJSON(w, 401, map[string]any{"error": "管理员口令无效"})
		return
	}
	a.auth.clearAttempts(r)
	if err := a.store.SetSMTP(input.SMTPConfig); err != nil {
		writeJSON(w, 400, map[string]any{"error": err.Error()})
		return
	}
	// Rotate this administrator session after sensitive configuration changes.
	a.auth.clearSession(w, r)
	if _, err := a.auth.issueSession(w); err != nil {
		writeJSON(w, 500, map[string]any{"error": "请重新登录"})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}
func (a *App) testMail(w http.ResponseWriter, r *http.Request) {
	if !a.limiter.allow("mail-test:"+a.auth.clientIP(r), 5, time.Now()) {
		writeJSON(w, 429, map[string]any{"error": "测试过于频繁，请稍后再试"})
		return
	}
	var input struct {
		Recipient string `json:"recipient"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	recipient, err := normalizeEmail(input.Recipient)
	if err != nil {
		writeJSON(w, 400, map[string]any{"error": err.Error()})
		return
	}
	c := a.store.SMTP()
	if c.Host == "" {
		writeJSON(w, 400, map[string]any{"error": "请先保存 SMTP 配置"})
		return
	}
	id, err := randomID("test_")
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": "无法创建测试邮件"})
		return
	}
	result := sendMail(r.Context(), c, MailJob{ReplyID: id, Recipient: recipient, Question: "邮件通知连通性测试", Answer: "SMTP 配置可用。管理员回复后，客户将收到本轮问题及回复内容。"}, strings.TrimSuffix(a.adminURL, "/admin")+"/")
	if result.Status != "accepted" {
		writeJSON(w, 502, map[string]any{"error": result.Message})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "message": "测试邮件已被邮件服务器接受，请检查收件箱或垃圾邮件"})
}
func (a *App) retryMail(w http.ResponseWriter, r *http.Request) {
	if !a.limiter.allow("mail-retry:"+a.auth.clientIP(r), 20, time.Now()) {
		writeJSON(w, 429, map[string]any{"error": "补发过于频繁，请稍后再试"})
		return
	}
	if err := a.store.RetryMail(r.PathValue("id"), r.PathValue("reply")); err != nil {
		writeJSON(w, 400, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}
