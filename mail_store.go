package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Mail configuration and delivery metadata are separate from feedback-state.enc.
// Old images can continue reading and writing feedback without losing mail data.
type SMTPConfig struct {
	Enabled    bool   `json:"enabled"`
	Host       string `json:"host"`
	Port       int    `json:"port"`
	Encryption string `json:"encryption"`
	AuthMethod string `json:"auth_method"`
	Username   string `json:"username"`
	From       string `json:"from"`
	FromName   string `json:"from_name"`
	Password   string `json:"password,omitempty"`
}

type MailJob struct {
	ReplyID     string    `json:"reply_id"`
	FeedbackID  string    `json:"feedback_id"`
	Recipient   string    `json:"recipient"`
	Question    string    `json:"question"`
	Answer      string    `json:"answer"`
	Status      string    `json:"status"`
	Attempts    int       `json:"attempts"`
	NextAttempt time.Time `json:"next_attempt,omitempty"`
	UpdatedAt   time.Time `json:"updated_at"`
	Error       string    `json:"error,omitempty"`
}

type mailState struct {
	Version int                `json:"version"`
	Config  SMTPConfig         `json:"config"`
	Jobs    map[string]MailJob `json:"jobs"`
}

func (s *Store) loadMail() error {
	s.mail = mailState{Version: 1, Jobs: map[string]MailJob{}}
	raw, err := os.ReadFile(s.mailPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errors.New("read encrypted mail state failed")
	}
	plain, err := decryptState(s.key, raw)
	if err != nil {
		return errors.New("decrypt mail state failed")
	}
	if json.Unmarshal(plain, &s.mail) != nil || s.mail.Version != 1 {
		return errors.New("invalid mail state")
	}
	if s.mail.Jobs == nil {
		s.mail.Jobs = map[string]MailJob{}
	}
	changed := false
	for id, job := range s.mail.Jobs {
		if job.Status == "sending" {
			job.Status = "uncertain"
			job.Error = "服务在发送期间中断，请确认收件情况后补发"
			s.mail.Jobs[id] = job
			changed = true
		}
	}
	if changed {
		return s.saveMailLocked()
	}
	return nil
}

func (s *Store) saveMailLocked() error {
	plain, err := json.Marshal(s.mail)
	if err != nil {
		return err
	}
	raw, err := encryptState(s.key, plain)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(s.mailPath), ".mail-state-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(raw)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), s.mailPath)
}

func validateSMTP(c SMTPConfig) error {
	if c.Host == "" || strings.ContainsAny(c.Host, "/\\\r\n\t @") || len(c.Host) > 253 || (strings.Contains(c.Host, ":") && net.ParseIP(c.Host) == nil) {
		return errors.New("请输入有效的 SMTP 主机名")
	}
	if c.Port < 1 || c.Port > 65535 {
		return errors.New("SMTP 端口必须在 1 到 65535 之间")
	}
	if c.Encryption != "tls" && c.Encryption != "starttls" {
		return errors.New("请选择 SSL/TLS 或 STARTTLS")
	}
	if c.AuthMethod != "" && c.AuthMethod != "auto" && c.AuthMethod != "login" && c.AuthMethod != "plain" {
		return errors.New("SMTP 认证方式无效")
	}
	a, err := mail.ParseAddress(c.From)
	if err != nil || a.Address != c.From || strings.ContainsAny(c.From, "\r\n") {
		return errors.New("请输入有效的发件地址")
	}
	if len(c.Username) > 320 || len(c.Password) > 4096 || len(c.FromName) > 100 || strings.ContainsAny(c.Username+c.FromName, "\r\n") {
		return errors.New("SMTP 字段无效或过长")
	}
	if (c.Username == "") != (c.Password == "") {
		return errors.New("SMTP 用户名和密码需要同时配置")
	}
	return nil
}

func (s *Store) SetSMTP(c SMTPConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c.Password == "" {
		c.Password = s.mail.Config.Password
	}
	c.Host = strings.TrimSpace(c.Host)
	c.Username = strings.TrimSpace(c.Username)
	c.From = strings.TrimSpace(c.From)
	c.FromName = strings.TrimSpace(c.FromName)
	if err := validateSMTP(c); err != nil {
		return err
	}
	old := s.mail.Config
	s.mail.Config = c
	if err := s.saveMailLocked(); err != nil {
		s.mail.Config = old
		return errors.New("邮件设置保存失败")
	}
	return nil
}

func (s *Store) SMTP() SMTPConfig { s.mu.RLock(); defer s.mu.RUnlock(); return s.mail.Config }
func (s *Store) MailSettings() map[string]any {
	c := s.SMTP()
	configured := c.Password != ""
	c.Password = ""
	return map[string]any{"config": c, "password_configured": configured}
}

// The job is prepared durably before the reply is committed. Workers only claim
// jobs whose reply exists, so either crash point is safe without changing the
// legacy feedback format. The Store mutex covers both saves and worker claims.
func (s *Store) prepareMailLocked(f Feedback, reply Reply) error {
	if !s.mail.Config.Enabled {
		return nil
	}
	questions := []string{f.Content}
	var lastQuestions []string
	for _, r := range f.Replies {
		if r.Author == "admin" {
			if len(questions) > 0 {
				lastQuestions = slices.Clone(questions)
			}
			questions = nil
		} else {
			questions = append(questions, r.Content)
		}
	}
	if len(questions) == 0 {
		questions = lastQuestions
	}
	job := MailJob{ReplyID: reply.ID, FeedbackID: f.ID, Recipient: f.Email, Question: strings.Join(questions, "\n\n"), Answer: reply.Content, Status: "pending", UpdatedAt: reply.CreatedAt}
	s.mail.Jobs[reply.ID] = job
	if err := s.saveMailLocked(); err != nil {
		delete(s.mail.Jobs, reply.ID)
		return errors.New("邮件队列保存失败，回复未提交")
	}
	return nil
}

func (s *Store) MailJobs() map[string]MailJob {
	s.mu.RLock()
	defer s.mu.RUnlock()
	jobs := map[string]MailJob{}
	for id, j := range s.mail.Jobs {
		j.Question = ""
		j.Answer = ""
		j.Recipient = ""
		jobs[id] = j
	}
	return jobs
}

func (s *Store) claimMail(now time.Time) (MailJob, SMTPConfig, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.mail.Config.Enabled {
		return MailJob{}, SMTPConfig{}, false, nil
	}
	ids := make([]string, 0, len(s.mail.Jobs))
	for id := range s.mail.Jobs {
		ids = append(ids, id)
	}
	slices.SortFunc(ids, func(a, b string) int { return s.mail.Jobs[a].UpdatedAt.Compare(s.mail.Jobs[b].UpdatedAt) })
	for _, id := range ids {
		j := s.mail.Jobs[id]
		if j.Status != "pending" || j.NextAttempt.After(now) {
			continue
		}
		exists := false
		for _, f := range s.state.Feedbacks {
			if f.ID != j.FeedbackID {
				continue
			}
			exists = slices.ContainsFunc(f.Replies, func(r Reply) bool { return r.ID == id && r.Author == "admin" })
		}
		if !exists {
			continue
		}
		old := j
		j.Status = "sending"
		j.Attempts++
		j.UpdatedAt = now
		j.Error = ""
		s.mail.Jobs[id] = j
		if err := s.saveMailLocked(); err != nil {
			s.mail.Jobs[id] = old
			return MailJob{}, SMTPConfig{}, false, err
		}
		return j, s.mail.Config, true, nil
	}
	return MailJob{}, SMTPConfig{}, false, nil
}

func (s *Store) finishMail(job MailJob, result mailResult, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	old, ok := s.mail.Jobs[job.ReplyID]
	if !ok {
		return os.ErrNotExist
	}
	job.Status = result.Status
	job.Error = result.Message
	job.UpdatedAt = now
	if result.Retry && job.Attempts < 3 {
		job.Status = "pending"
		job.NextAttempt = now.Add(time.Duration(job.Attempts) * time.Minute)
	}
	s.mail.Jobs[job.ReplyID] = job
	if err := s.saveMailLocked(); err != nil {
		s.mail.Jobs[job.ReplyID] = old
		return err
	}
	return nil
}

func (s *Store) RetryMail(feedbackID, replyID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.mail.Jobs[replyID]
	if !ok || j.FeedbackID != feedbackID {
		return os.ErrNotExist
	}
	if j.Status != "failed" && j.Status != "uncertain" {
		return errors.New("只有失败或结果待确认的邮件可补发")
	}
	if !s.mail.Config.Enabled {
		return errors.New("请先启用邮件通知")
	}
	old := j
	j.Status = "pending"
	j.Error = ""
	j.Attempts = 0
	j.NextAttempt = time.Time{}
	j.UpdatedAt = time.Now().UTC()
	s.mail.Jobs[replyID] = j
	if err := s.saveMailLocked(); err != nil {
		s.mail.Jobs[replyID] = old
		return fmt.Errorf("补发队列保存失败")
	}
	return nil
}
