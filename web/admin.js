const loginView = document.querySelector('#login-view')
const adminView = document.querySelector('#admin-view')
const toastElement = document.querySelector('#toast')
const feedbackList = document.querySelector('#feedback-list')
const feedbackSummary = document.querySelector('#feedback-summary')
const statusFilter = document.querySelector('#status-filter')
const adminRefresh = document.querySelector('#admin-refresh')
const adminRefreshInterval = document.querySelector('#admin-refresh-interval')
const adminAutoRefresh = document.querySelector('#admin-auto-refresh')
const adminRefreshStatus = document.querySelector('#admin-refresh-status')
let csrfToken = ''
let feedbacks = []
let mailJobs = {}
const adminReplyDrafts = new Map()
let toastTimer
let adminRefreshTimer
let adminRefreshStopTimer
let adminRefreshInFlight = false
let adminAutoRefreshEndsAt = 0

const autoRefreshDuration = 10 * 60 * 1000

function showToast(message) {
  toastElement.textContent = message
  toastElement.classList.add('visible')
  clearTimeout(toastTimer)
  toastTimer = setTimeout(() => toastElement.classList.remove('visible'), 2800)
}

function escapeHTML(value) {
  return String(value ?? '').replace(/[&<>"']/g, (character) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  })[character])
}

async function api(path, options = {}) {
  const headers = { ...(options.headers || {}) }
  if (options.body) headers['Content-Type'] = 'application/json'
  if (csrfToken && options.method && options.method !== 'GET') headers['X-CSRF-Token'] = csrfToken
  const response = await fetch(path, { credentials: 'same-origin', ...options, headers })
  const data = await response.json().catch(() => ({}))
  if (!response.ok) throw new Error(data.error || `请求失败（${response.status}）`)
  return data
}

function showLogin() {
  stopAdminAutoRefresh()
  csrfToken = ''
  adminView.hidden = true
  loginView.hidden = false
}

function showAdmin() {
  loginView.hidden = true
  adminView.hidden = false
}

function formatTime(value) {
  return new Intl.DateTimeFormat('zh-CN', { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(value))
}

const statusNames = { new: '待处理', processing: '处理中', resolved: '已解决' }

function renderMailStatus(reply) {
  const job = mailJobs[reply.id]
  if (!job) return ''
  const labels = { pending: '邮件待发送', sending: '邮件发送中', accepted: '邮件服务器已接受', failed: '邮件发送失败', uncertain: '邮件结果待确认' }
  const retry = ['failed', 'uncertain'].includes(job.status)
  return `<div class="mail-delivery"><span>${labels[job.status] || '邮件状态未知'}${job.attempts ? ` · 已尝试 ${job.attempts} 次` : ''}${job.error ? `：${escapeHTML(job.error)}` : ''}</span>${retry ? `<button class="secondary-button" type="button" data-mail-retry="${escapeHTML(reply.id)}" data-feedback-id="${escapeHTML(job.feedback_id)}" data-uncertain="${job.status === 'uncertain'}">补发邮件</button>` : ''}</div>`
}

function renderReplies(replies = []) {
  if (!replies.length) return '<p class="no-replies">暂无对话回复</p>'
  return `<div class="reply-list admin-reply-list">${replies.map((reply) => `
    <div class="reply reply-${escapeHTML(reply.author)}">
      <div class="reply-meta"><strong>${reply.author === 'admin' ? '管理员回复' : '客户回复'}</strong><time>${formatTime(reply.created_at)}</time></div>
      <p>${escapeHTML(reply.content)}</p>
      ${reply.author === 'admin' ? renderMailStatus(reply) : ''}
    </div>`).join('')}</div>`
}

function replaceFeedback(feedback) {
  const index = feedbacks.findIndex((item) => item.id === feedback.id)
  if (index >= 0) feedbacks[index] = feedback
}

function renderFeedbacks() {
  const filter = statusFilter.value
  const visible = filter === 'all' ? feedbacks : feedbacks.filter((item) => item.status === filter)
  const pending = feedbacks.filter((item) => item.status !== 'resolved').length
  feedbackSummary.textContent = `共 ${feedbacks.length} 条，${pending} 条待完成`
  if (!visible.length) {
    feedbackList.innerHTML = '<div class="empty-state">当前没有符合条件的反馈</div>'
    return
  }
  feedbackList.innerHTML = visible.map((item) => `
    <article class="feedback-item">
      <div class="feedback-meta">
        <div><span class="status status-${escapeHTML(item.status)}">${statusNames[item.status] || item.status}</span><strong>${escapeHTML(item.email)}</strong></div>
        <time>${formatTime(item.created_at)}</time>
      </div>
      <p class="feedback-content">${escapeHTML(item.content)}</p>
      ${renderReplies(item.replies)}
      <form class="reply-form admin-reply-form" data-admin-reply="${escapeHTML(item.id)}">
        <label for="admin-reply-${escapeHTML(item.id)}">回复客户</label>
        <textarea id="admin-reply-${escapeHTML(item.id)}" maxlength="4000" required placeholder="输入回复内容，启用邮件提醒后会同时通知客户"></textarea>
        <div class="reply-form-footer"><span>最多 4000 个字</span><button type="submit">发送回复</button></div>
      </form>
      <div class="feedback-actions">
        <span class="notification-state ${item.notification_delivered ? 'delivered' : 'failed'}">
          ${item.notification_delivered ? 'Bark 已送达' : `Bark 未送达${item.notification_error ? `：${escapeHTML(item.notification_error)}` : ''}`}
        </span>
        <select data-feedback-status="${escapeHTML(item.id)}" aria-label="更新反馈状态">
          ${Object.entries(statusNames).map(([value, label]) => `<option value="${value}"${item.status === value ? ' selected' : ''}>${label}</option>`).join('')}
        </select>
      </div>
    </article>`).join('')
  feedbackList.querySelectorAll('[data-admin-reply]').forEach((replyForm) => {
    replyForm.querySelector('textarea').value = adminReplyDrafts.get(replyForm.dataset.adminReply) || ''
  })
}

function updateAdminRefreshStatus() {
  if (!adminRefreshTimer) {
    adminRefreshStatus.textContent = '自动刷新已关闭'
    return
  }
  const minutes = Math.max(1, Math.ceil((adminAutoRefreshEndsAt - Date.now()) / 60000))
  adminRefreshStatus.textContent = `每 ${adminRefreshInterval.value} 秒自动刷新，约 ${minutes} 分钟后停止`
}

function stopAdminAutoRefresh(message = '自动刷新已关闭') {
  clearInterval(adminRefreshTimer)
  clearTimeout(adminRefreshStopTimer)
  adminRefreshTimer = undefined
  adminRefreshStopTimer = undefined
  adminAutoRefreshEndsAt = 0
  adminAutoRefresh.setAttribute('aria-pressed', 'false')
  adminAutoRefresh.textContent = '开启自动刷新'
  adminRefreshStatus.textContent = message
}

async function loadFeedbacks({ silent = false } = {}) {
  try {
    const data = await api('/api/admin/feedbacks')
    feedbacks = data.feedbacks || []
    mailJobs = data.mail_jobs || {}
    renderFeedbacks()
    return true
  } catch (error) {
    if (!silent) throw error
    adminRefreshStatus.textContent = '刷新失败，请稍后重试'
    return false
  }
}

async function refreshAdminAutomatically() {
  if (adminRefreshInFlight) return
  adminRefreshInFlight = true
  try {
    const loaded = await loadFeedbacks({ silent: true })
    if (loaded) updateAdminRefreshStatus()
  } finally {
    adminRefreshInFlight = false
  }
}

function startAdminAutoRefresh() {
  const currentDeadline = adminRefreshTimer ? adminAutoRefreshEndsAt : 0
  clearInterval(adminRefreshTimer)
  clearTimeout(adminRefreshStopTimer)
  const seconds = Number(adminRefreshInterval.value)
  adminAutoRefreshEndsAt = currentDeadline > Date.now() ? currentDeadline : Date.now() + autoRefreshDuration
  const remainingDuration = adminAutoRefreshEndsAt - Date.now()
  adminRefreshTimer = setInterval(refreshAdminAutomatically, seconds * 1000)
  adminRefreshStopTimer = setTimeout(() => {
    stopAdminAutoRefresh('已连续刷新 10 分钟，自动刷新已停止')
    showToast('自动刷新已停止，可按需重新开启')
  }, remainingDuration)
  adminAutoRefresh.setAttribute('aria-pressed', 'true')
  adminAutoRefresh.textContent = '停止自动刷新'
  updateAdminRefreshStatus()
}

async function loadSettings() {
  const data = await api('/api/admin/settings')
  document.querySelector('#bark-url').placeholder = data.bark_configured ? '已配置，输入新地址可替换' : 'https://api.day.app/你的密钥'
}

async function initialize() {
  try {
    const session = await api('/api/admin/session')
    csrfToken = session.csrf_token
    showAdmin()
    await Promise.all([loadFeedbacks(), loadSettings(), loadMailSettings()])
  } catch {
    showLogin()
  }
}

document.querySelector('#login-form').addEventListener('submit', async (event) => {
  event.preventDefault()
  const button = document.querySelector('#login-button')
  const errorElement = document.querySelector('#login-error')
  button.disabled = true
  errorElement.textContent = ''
  try {
    const data = await api('/api/admin/login', {
      method: 'POST', body: JSON.stringify({ token: document.querySelector('#admin-token').value }),
    })
    csrfToken = data.csrf_token
    document.querySelector('#admin-token').value = ''
    showAdmin()
    await Promise.all([loadFeedbacks(), loadSettings(), loadMailSettings()])
  } catch (error) {
    errorElement.textContent = error.message
  } finally {
    button.disabled = false
  }
})

document.querySelector('#logout-button').addEventListener('click', async () => {
  try { await api('/api/admin/logout', { method: 'POST' }) } finally { showLogin() }
})

document.querySelectorAll('[data-tab]').forEach((button) => {
  button.addEventListener('click', () => {
    document.querySelectorAll('[data-tab]').forEach((item) => item.classList.toggle('active', item === button))
    document.querySelector('#feedbacks-tab').hidden = button.dataset.tab !== 'feedbacks'
    document.querySelector('#settings-tab').hidden = button.dataset.tab !== 'settings'
  })
})

feedbackList.addEventListener('change', async (event) => {
  const select = event.target.closest('[data-feedback-status]')
  if (!select) return
  select.disabled = true
  try {
    const data = await api(`/api/admin/feedbacks/${encodeURIComponent(select.dataset.feedbackStatus)}`, {
      method: 'PUT', body: JSON.stringify({ status: select.value }),
    })
    replaceFeedback(data.feedback)
    renderFeedbacks()
    showToast('状态已更新')
  } catch (error) {
    showToast(error.message)
    await loadFeedbacks()
  } finally {
    select.disabled = false
  }
})

feedbackList.addEventListener('submit', async (event) => {
  const replyForm = event.target.closest('[data-admin-reply]')
  if (!replyForm) return
  event.preventDefault()
  const textarea = replyForm.querySelector('textarea')
  const button = replyForm.querySelector('button')
  const content = textarea.value.trim()
  if (!content) {
    showToast('请输入回复内容')
    textarea.focus()
    return
  }
  button.disabled = true
  button.textContent = '发送中...'
  try {
    const data = await api(`/api/admin/feedbacks/${encodeURIComponent(replyForm.dataset.adminReply)}/replies`, {
      method: 'POST', body: JSON.stringify({ content }),
    })
    adminReplyDrafts.delete(replyForm.dataset.adminReply)
    replaceFeedback(data.feedback)
    mailJobs = data.mail_jobs || mailJobs
    renderFeedbacks()
    showToast('回复已保存；邮件发送状态见回复下方')
  } catch (error) {
    showToast(error.message)
    button.disabled = false
    button.textContent = '发送回复'
  }
})

feedbackList.addEventListener('input', (event) => {
  const replyForm = event.target.closest('[data-admin-reply]')
  if (replyForm && event.target.matches('textarea')) {
    adminReplyDrafts.set(replyForm.dataset.adminReply, event.target.value)
  }
})

adminRefresh.addEventListener('click', async () => {
  adminRefresh.disabled = true
  try {
    await loadFeedbacks()
    showToast('反馈列表已刷新')
  } catch (error) {
    showToast(error.message)
  } finally {
    adminRefresh.disabled = false
  }
})

adminAutoRefresh.addEventListener('click', () => {
  if (adminRefreshTimer) {
    stopAdminAutoRefresh()
  } else {
    startAdminAutoRefresh()
  }
})

adminRefreshInterval.addEventListener('change', () => {
  if (adminRefreshTimer) startAdminAutoRefresh()
})

statusFilter.addEventListener('change', renderFeedbacks)

document.querySelector('#settings-form').addEventListener('submit', async (event) => {
  event.preventDefault()
  const barkURL = document.querySelector('#bark-url')
  try {
    await api('/api/admin/settings', { method: 'PUT', body: JSON.stringify({ bark_url: barkURL.value.trim() }) })
    barkURL.value = ''
    await loadSettings()
    showToast('Bark 配置已保存')
  } catch (error) {
    showToast(error.message)
  }
})

document.querySelector('#test-notification').addEventListener('click', async (event) => {
  event.currentTarget.disabled = true
  try {
    await api('/api/admin/notifications/test', { method: 'POST' })
    showToast('测试通知已发送')
  } catch (error) {
    showToast(error.message)
  } finally {
    event.currentTarget.disabled = false
  }
})

async function loadMailSettings() {
  const data = await api('/api/admin/mail')
  const c = data.config
  document.querySelector('#mail-enabled').checked = c.enabled
  for (const [id, key] of Object.entries({ host: 'host', port: 'port', encryption: 'encryption', auth: 'auth_method', username: 'username', from: 'from', name: 'from_name' })) {
    document.querySelector(`#mail-${id}`).value = c[key] || ({ port: 465, encryption: 'tls', auth_method: 'auto', from_name: 'ZPIKA 客服' }[key] || '')
  }
  document.querySelector('#mail-password').placeholder = data.password_configured ? '已配置，留空保留' : '请输入密码或授权码'
}

document.querySelector('#mail-settings-form').addEventListener('submit', async (event) => {
  event.preventDefault()
  const button = event.target.querySelector('button')
  button.disabled = true
  try {
    const payload = { enabled: document.querySelector('#mail-enabled').checked }
    for (const [id, key] of Object.entries({ host: 'host', port: 'port', encryption: 'encryption', auth: 'auth_method', username: 'username', from: 'from', name: 'from_name', password: 'password', 'admin-token': 'admin_token' })) {
      const value = document.querySelector(`#mail-${id}`).value
      payload[key] = id === 'port' ? Number(value) : value
    }
    await api('/api/admin/mail', { method: 'PUT', body: JSON.stringify(payload) })
    document.querySelector('#mail-password').value = ''
    document.querySelector('#mail-admin-token').value = ''
    const session = await api('/api/admin/session')
    csrfToken = session.csrf_token
    await loadMailSettings()
    showToast('邮件设置已保存')
  } catch (error) { showToast(error.message) } finally { button.disabled = false }
})

document.querySelector('#mail-test-form').addEventListener('submit', async (event) => {
  event.preventDefault()
  const button = event.target.querySelector('button')
  button.disabled = true
  try {
    const data = await api('/api/admin/mail/test', { method: 'POST', body: JSON.stringify({ recipient: document.querySelector('#mail-test-recipient').value.trim() }) })
    showToast(data.message)
  } catch (error) { showToast(error.message) } finally { button.disabled = false }
})

feedbackList.addEventListener('click', async (event) => {
  const button = event.target.closest('[data-mail-retry]')
  if (!button) return
  if (button.dataset.uncertain === 'true' && !window.confirm('上次邮件可能已经发送成功。请先确认收件情况，仍要补发吗？')) return
  button.disabled = true
  try {
    await api(`/api/admin/feedbacks/${encodeURIComponent(button.dataset.feedbackId)}/replies/${encodeURIComponent(button.dataset.mailRetry)}/mail/retry`, { method: 'POST' })
    await loadFeedbacks()
    showToast('邮件已加入补发队列')
  } catch (error) { showToast(error.message); button.disabled = false }
})

initialize()
