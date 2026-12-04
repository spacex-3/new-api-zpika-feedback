package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"net/textproto"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReplyMailPersistenceRoundsAndRecovery(t *testing.T) {
	key := bytes.Repeat([]byte{9}, 32)
	dir := t.TempDir()
	s, err := NewStore(dir, key)
	require.NoError(t, err)
	cfg := SMTPConfig{Enabled: true, Host: "smtp.example.com", Port: 465, Encryption: "tls", Username: "sender@example.com", Password: "private-password", From: "sender@example.com", FromName: "客服", AuthMethod: "login"}
	f, err := s.Create("client@example.com", "最初的问题")
	require.NoError(t, err)
	f, err = s.AddReply(f.ID, "admin", "", "启用前的历史回复")
	require.NoError(t, err)
	require.NoError(t, s.SetSMTP(cfg))
	assert.Empty(t, s.MailJobs(), "no historical backfill")
	_, err = s.AddReply(f.ID, "client", f.Email, "本轮追问一")
	require.NoError(t, err)
	_, err = s.AddReply(f.ID, "client", f.Email, "本轮追问二")
	require.NoError(t, err)
	f, err = s.AddReply(f.ID, "admin", "", "本轮答复 <script>")
	require.NoError(t, err)
	job, c, ok, err := s.claimMail(time.Now())
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, "本轮追问一\n\n本轮追问二", job.Question)
	assert.Equal(t, "本轮答复 <script>", job.Answer)
	assert.Equal(t, cfg, c)
	require.NoError(t, s.finishMail(job, mailResult{Status: "failed", Message: "temporary", Retry: true}, time.Now()))
	_, _, ok, err = s.claimMail(time.Now())
	require.NoError(t, err)
	assert.False(t, ok, "retry respects delay")
	job, _, ok, err = s.claimMail(time.Now().Add(2 * time.Minute))
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, 2, job.Attempts)
	reopened, err := NewStore(dir, key)
	require.NoError(t, err)
	assert.Equal(t, "uncertain", reopened.MailJobs()[job.ReplyID].Status)
	_, _, ok, err = reopened.claimMail(time.Now().Add(time.Hour))
	require.NoError(t, err)
	assert.False(t, ok, "uncertain is never replayed")
	require.NoError(t, reopened.RetryMail(f.ID, job.ReplyID))
	job, _, ok, err = reopened.claimMail(time.Now())
	require.NoError(t, err)
	require.True(t, ok)
	require.NoError(t, reopened.finishMail(job, mailResult{Status: "accepted"}, time.Now()))
	assert.Error(t, reopened.RetryMail(f.ID, job.ReplyID), "accepted messages cannot be resent")
	_, _, ok, err = reopened.claimMail(time.Now().Add(time.Hour))
	require.NoError(t, err)
	assert.False(t, ok)
	// Persisted jobs are encrypted, and passwords are never returned in settings.
	raw, err := os.ReadFile(filepath.Join(dir, "mail-state.enc"))
	require.NoError(t, err)
	for _, secret := range []string{cfg.Password, cfg.Host, "本轮追问一", "本轮答复"} {
		assert.NotContains(t, string(raw), secret)
	}
	settings, err := json.Marshal(reopened.MailSettings())
	require.NoError(t, err)
	assert.NotContains(t, string(settings), cfg.Password)
	cfg.Password = ""
	require.NoError(t, reopened.SetSMTP(cfg))
	assert.Equal(t, "private-password", reopened.SMTP().Password)
	// A mail intent without a saved reply is never sent after a failed feedback save.
	reopened.mu.Lock()
	orphan := Reply{ID: "orphan", Author: "admin", Content: "not saved", CreatedAt: time.Now()}
	require.NoError(t, reopened.prepareMailLocked(f, orphan))
	reopened.mu.Unlock()
	_, _, ok, err = reopened.claimMail(time.Now().Add(time.Hour))
	require.NoError(t, err)
	assert.False(t, ok)
	// Existing feedback format and legacy data remain unchanged.
	data, err := os.ReadFile(filepath.Join(dir, "feedback-state.enc"))
	require.NoError(t, err)
	plain, err := decryptState(key, data)
	require.NoError(t, err)
	assert.NotContains(t, string(plain), "smtp")
	assert.NotContains(t, string(plain), "mail_jobs")
}

func TestReplyMailInitialRoundAndRetryLimit(t *testing.T) {
	s, err := NewStore(t.TempDir(), bytes.Repeat([]byte{1}, 32))
	require.NoError(t, err)
	require.NoError(t, s.SetSMTP(SMTPConfig{Enabled: true, Host: "smtp.example.com", Port: 587, Encryption: "starttls", From: "support@example.com"}))
	f, err := s.Create("client@example.com", "初始留言")
	require.NoError(t, err)
	_, err = s.AddReply(f.ID, "client", f.Email, "补充说明")
	require.NoError(t, err)
	_, err = s.AddReply(f.ID, "admin", "", "答复")
	require.NoError(t, err)
	for attempt := 1; attempt <= 3; attempt++ {
		now := time.Now().Add(time.Duration(attempt) * time.Hour)
		j, _, ok, err := s.claimMail(now)
		require.NoError(t, err)
		require.True(t, ok)
		assert.Equal(t, "初始留言\n\n补充说明", j.Question)
		require.NoError(t, s.finishMail(j, mailResult{Status: "failed", Retry: true}, now))
	}
	_, _, ok, err := s.claimMail(time.Now().Add(24 * time.Hour))
	require.NoError(t, err)
	assert.False(t, ok)
	for _, j := range s.MailJobs() {
		assert.Equal(t, "failed", j.Status)
		assert.Equal(t, 3, j.Attempts)
	}
	// Durable enqueue failure cannot create a webpage reply without an email job.
	before := len(s.List()[0].Replies)
	s.mailPath = filepath.Join(t.TempDir(), "missing", "mail.enc")
	_, err = s.AddReply(f.ID, "admin", "", "cannot queue")
	require.Error(t, err)
	assert.Len(t, s.List()[0].Replies, before)
}

func TestSMTPDeliveryTLSAndUncertainData(t *testing.T) {
	certificateServer := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer certificateServer.Close()
	cert := certificateServer.TLS.Certificates[0]
	roots := x509.NewCertPool()
	roots.AddCert(certificateServer.Certificate())
	for _, mode := range []string{"accepted-quit-disconnect", "data-disconnect", "data-temporary", "auth-fail", "starttls", "untrusted-certificate", "no-starttls"} {
		t.Run(mode, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			defer listener.Close()
			done := make(chan string, 1)
			go func() {
				conn, err := listener.Accept()
				if err != nil {
					done <- ""
					return
				}
				defer conn.Close()
				if mode != "starttls" && mode != "no-starttls" {
					conn = tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
				}
				reader := bufio.NewReader(conn)
				send := func(line string) { _, _ = io.WriteString(conn, line+"\r\n") }
				send("220 smtp.example.test")
				var data strings.Builder
				authStep := 0
				for {
					line, err := reader.ReadString('\n')
					if err != nil {
						done <- data.String()
						return
					}
					line = strings.TrimSpace(line)
					if authStep > 0 {
						if authStep == 1 {
							send("334 UGFzc3dvcmQ6")
							authStep = 2
							continue
						}
						if mode == "auth-fail" {
							send("535 raw private-password upstream details")
						} else {
							send("235 accepted")
						}
						authStep = 0
						continue
					}
					switch {
					case strings.HasPrefix(line, "EHLO"):
						if mode == "starttls" {
							send("250-smtp.example.test")
							send("250-STARTTLS")
							send("250 AUTH LOGIN")
						} else {
							send("250-smtp.example.test")
							send("250 AUTH LOGIN")
						}
					case line == "STARTTLS":
						send("220 Ready")
						secure := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
						if secure.Handshake() != nil {
							done <- ""
							return
						}
						conn = secure
						reader = bufio.NewReader(conn)
					case line == "AUTH LOGIN":
						send("334 VXNlcm5hbWU6")
						authStep = 1
					case strings.HasPrefix(line, "MAIL FROM:") || strings.HasPrefix(line, "RCPT TO:"):
						send("250 OK")
					case line == "DATA":
						send("354 Send message")
						for {
							l, e := reader.ReadString('\n')
							if e != nil {
								done <- data.String()
								return
							}
							if l == ".\r\n" {
								break
							}
							data.WriteString(l)
						}
						if mode == "data-disconnect" {
							done <- data.String()
							return
						}
						if mode == "data-temporary" {
							send("451 try later")
						} else {
							send("250 queued")
						}
					case line == "QUIT":
						done <- data.String()
						return
					default:
						send("500 unexpected")
					}
				}
			}()
			cfg := SMTPConfig{Host: "smtp.example.test", Port: 465, Encryption: "tls", Username: "user", Password: "private-password", From: "support@example.com", FromName: "客服", AuthMethod: "login"}
			if mode == "starttls" || mode == "no-starttls" {
				cfg.Encryption = "starttls"
			}
			tlsCfg := &tls.Config{ServerName: "example.com", RootCAs: roots, MinVersion: tls.VersionTLS12}
			if mode == "untrusted-certificate" {
				tlsCfg.RootCAs = x509.NewCertPool()
			}
			dial := func(ctx context.Context, _ SMTPConfig) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", listener.Addr().String())
			}
			result := sendMailWithDial(context.Background(), cfg, MailJob{ReplyID: "reply_123", Recipient: "customer@example.com", Question: "本轮问题 <script>", Answer: "中文回复\n第二行"}, "https://feedback.example.com/", dial, tlsCfg)
			var captured string
			select {
			case captured = <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("SMTP fixture did not finish")
			}
			switch mode {
			case "accepted-quit-disconnect", "starttls":
				assert.Equal(t, "accepted", result.Status)
				message, err := mail.ReadMessage(strings.NewReader(captured))
				require.NoError(t, err)
				_, params, err := mime.ParseMediaType(message.Header.Get("Content-Type"))
				require.NoError(t, err)
				multi := multipart.NewReader(message.Body, params["boundary"])
				text, err := multi.NextPart()
				require.NoError(t, err)
				plain, err := io.ReadAll(text)
				require.NoError(t, err)
				assert.Contains(t, string(plain), "本轮问题 <script>")
				assert.Contains(t, strings.ReplaceAll(string(plain), "\r\n", "\n"), "中文回复\n第二行")
				htmlPart, err := multi.NextPart()
				require.NoError(t, err)
				htmlBody, err := io.ReadAll(htmlPart)
				require.NoError(t, err)
				assert.Contains(t, string(htmlBody), "&lt;script&gt;")
				assert.NotContains(t, string(htmlBody), "<script>")
				assert.Equal(t, "<reply_123@example.com>", message.Header.Get("Message-ID"))
			case "data-disconnect":
				assert.Equal(t, "uncertain", result.Status)
				assert.False(t, result.Retry)
			case "data-temporary":
				assert.Equal(t, "failed", result.Status)
				assert.True(t, result.Retry)
			case "auth-fail":
				assert.Equal(t, "failed", result.Status)
				assert.False(t, result.Retry)
				assert.NotContains(t, result.Message, "private-password")
			default:
				assert.Equal(t, "failed", result.Status)
				assert.Empty(t, captured)
			}
		})
	}
	// Recipient/header injection is rejected before any connection is made.
	assert.Error(t, validateSMTP(SMTPConfig{Host: "smtp.example.com\r\nX:", Port: 465, Encryption: "tls", From: "x@example.com"}))
	r := mailFailure("提交邮件", &textproto.Error{Code: 550, Msg: "secret"}, true)
	assert.Equal(t, "failed", r.Status)
	assert.False(t, r.Retry)
	assert.NotContains(t, r.Message, "secret")
	assert.Equal(t, "uncertain", mailFailure("提交邮件", io.EOF, true).Status)
	assert.False(t, mailFailure("身份验证", errors.New("secret"), false).Retry)
}

func TestMailAdminSecurityAndRedaction(t *testing.T) {
	s, err := NewStore(t.TempDir(), bytes.Repeat([]byte{1}, 32))
	require.NoError(t, err)
	hash := sha256.Sum256([]byte("admin-token"))
	auth, err := NewAuth(hex.EncodeToString(hash[:]), bytes.Repeat([]byte{2}, 32), "https://feedback.example.com", false, false)
	require.NoError(t, err)
	app := &App{store: s, auth: auth, limiter: &submissionLimiter{windows: map[string]submissionWindow{}}, allowedHost: "feedback.example.com"}
	handler := app.routes()
	recorder := httptest.NewRecorder()
	claims, err := auth.issueSession(recorder)
	require.NoError(t, err)
	cookie := recorder.Result().Cookies()[0]
	payload := `{"enabled":true,"host":"smtp.example.com","port":465,"encryption":"tls","username":"user","password":"smtp-secret","from":"support@example.com","admin_token":"admin-token"}`
	for _, tc := range []struct {
		name, path, method, body, origin, csrf string
		cookie                                 bool
		want                                   int
	}{
		{"anonymous settings", "/api/admin/mail", "GET", "", "", "", false, 401},
		{"missing csrf", "/api/admin/mail", "PUT", payload, "https://feedback.example.com", "", true, 403},
		{"wrong origin", "/api/admin/mail", "PUT", payload, "https://evil.example", claims.CSRF, true, 403},
		{"wrong reauth", "/api/admin/mail", "PUT", strings.Replace(payload, "admin-token\"}", "wrong\"}", 1), "https://feedback.example.com", claims.CSRF, true, 401},
		{"anonymous test", "/api/admin/mail/test", "POST", `{}`, "", "", false, 401},
		{"anonymous retry", "/api/admin/feedbacks/f/replies/r/mail/retry", "POST", `{}`, "", "", false, 401},
		{"valid settings", "/api/admin/mail", "PUT", payload, "https://feedback.example.com", claims.CSRF, true, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, "https://feedback.example.com"+tc.path, strings.NewReader(tc.body))
			req.Header.Set("Origin", tc.origin)
			req.Header.Set("X-CSRF-Token", tc.csrf)
			if tc.cookie {
				req.AddCookie(cookie)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			assert.Equal(t, tc.want, rec.Code, rec.Body.String())
			assert.NotContains(t, rec.Body.String(), "smtp-secret")
		})
	}
	req := httptest.NewRequest("GET", "https://feedback.example.com/api/admin/mail", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	assert.Equal(t, 401, rec.Code, "reauth rotates old session")
	public, err := json.Marshal(publicFeedbacks(s.List()))
	require.NoError(t, err)
	assert.NotContains(t, string(public), "smtp-secret")
	assert.NotContains(t, string(public), "mail_jobs")
}
