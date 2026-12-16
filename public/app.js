import { getAll, getOptional, getPage, surface } from './api.js'
import { createScanner, SEVERITIES, workloadDomains, looksStatic, contractNotice } from './checks.js'
import * as store from './store.js'
import { buildReport } from './report.js'
import { switchStatus, openSwitchDialog } from './switch.js'
import { el, severityTag, statusTag, scoreTag, delta, formatDate, sparkline, stateIcon, contractNote } from './ui.js'
import { renderOverview, renderRisks, renderDomains, accountView, domainRows, controlTiles, domainCards } from './views.js'
import { severityBar } from './charts.js'
import { loadAccounting, loadCoverage } from './consumption.js'
import { renderConsumption } from './consumption-view.js'
import { scanAccount } from './account-checks.js'
import { loadActivity, loadTraffic } from './activity.js'
import { renderActivity, renderTraffic } from './activity-view.js'

const SCAN_CONCURRENCY = 2
// Opened inside another page, such as a portal that already shows the Azion brand and the community footer:
// keep the header for the account menu (sign-in, switch account), drop the brand and the footer.
let embedded = false
try {
  embedded = window.self !== window.top
} catch {
  embedded = true
}
if (embedded) document.documentElement.classList.add('azc-embedded')

const content = document.getElementById('content')
const actions = document.getElementById('actions')
const drawer = document.getElementById('drawer')
const drawerTitle = document.getElementById('drawer-title')
const drawerBody = document.getElementById('drawer-body')
const drawerFooter = document.getElementById('drawer-footer')
const pageTitle = document.getElementById('page-title')
const pageDescription = document.getElementById('page-description')
const LIST_HEADING = { title: pageTitle.textContent, description: pageDescription.textContent }
const MAX_LOG_LINES = 40
const PAGE_SIZE = 25
const SEARCH_DEBOUNCE_MS = 300
const EMPTY_LIST = { page: 1, rows: [], count: null, hasNext: false, loading: false, error: null, query: '', applied: '' }
// "Security Checks" (the app name, home) is the original page: metrics, workload list, drawer and report. Insights and
// Consumption are added in the header nav. Old hashes from the first tabbed version still land in the right place.
const INSIGHT_TABS = [
  { id: 'overview', label: 'Overview' },
  { id: 'risks', label: 'Risks' },
  { id: 'domains', label: 'Domains' },
  { id: 'activity', label: 'Activity' },
  { id: 'traffic', label: 'Traffic' },
]
const LEGACY = { overview: 'insights', risks: 'insights/risks', domains: 'insights/domains', workloads: '' }
const HEADINGS = {
  insights: { title: 'Insights', description: 'What to fix first across the scanned workloads: hardening score, open risks by severity and control, and the certificate, headers and DNS of every domain.' },
  consumption: { title: 'Consumption', description: 'Usage of this account by product and month, and how much of each workload traffic ran through the Firewall and the WAF.' },
}

/** { page: checks | insights | consumption | report, sub } from the URL hash, so back, forward and links keep the view. */
function route() {
  let id = location.hash.replace(/^#/, '')
  if (LEGACY[id] != null) id = LEGACY[id]
  const [page, sub] = id.split('/')
  if (page === 'insights') return { page, sub: INSIGHT_TABS.some((t) => t.id === sub) ? sub : 'overview' }
  if (page === 'consumption' || page === 'report') return { page }
  return { page: 'checks' }
}

const currentTab = () => route().page

function hashFor(page, sub) {
  if (page === 'checks') return ''
  if (page === 'insights') return sub && sub !== 'overview' ? `insights/${sub}` : 'insights'
  return page
}

function go(page, sub) {
  const next = hashFor(page, sub)
  if (location.hash.replace(/^#/, '') === next) render()
  else if (next) location.hash = next
  else history.pushState(null, '', location.pathname + location.search), render()
}

/** Marks the header nav item of the current page. */
function markNav() {
  const page = currentTab()
  for (const a of document.querySelectorAll('.azc-header__nav a, .azc-menu__nav-mirror')) {
    const target = (a.getAttribute('href') || '').replace(/^#/, '').split('/')[0]
    if (target === page) a.setAttribute('aria-current', 'page')
    else a.removeAttribute('aria-current')
  }
}

const state = {
  user: null,
  known: new Map(),
  list: { ...EMPTY_LIST },
  total: null,
  selected: new Set(),
  listing: false,
  running: false,
  run: null,
  reportIds: null,
  drawerId: null,
  settings: store.loadSettings(),
  canSwitch: false,
  switchReason: null,
  switchStatus: null,
  account: null,
  riskFilter: {},
  consumption: { accounting: null, coverage: null, error: null, loading: false, metric: null },
  activity: { data: null, loading: false, error: null },
  traffic: { data: null, loading: false, error: null },
  accountRunning: false,
  surface: { data: null, loading: false, error: null },
}

/** Loads one of the event or metric views into state[key]; a newer sign-in or account switch discards the answer. */
async function loadInto(key, loader) {
  const token = loadToken
  state[key] = { ...state[key], loading: true, error: null }
  render()
  try {
    const data = await loader()
    if (token !== loadToken) return
    state[key] = { data, loading: false, error: null }
  } catch (error) {
    if (token !== loadToken) return
    state[key] = { ...state[key], loading: false, error }
  }
  render()
}

/** Account-wide checks: Data Stream, DNSSEC and unused resources, saved apart from the workloads. */
async function checkAccount() {
  if (state.accountRunning) return
  const token = loadToken
  state.accountRunning = true
  render()
  try {
    const result = await scanAccount({ coverage: coverageForScan })
    if (token !== loadToken) return
    store.saveAccountScan({ at: new Date().toISOString(), ...result })
    toast('Account-wide checks done.', 'success')
  } catch (error) {
    if (token === loadToken) toast(`Account-wide checks failed: ${error.message}`, 'danger')
  } finally {
    if (token === loadToken) {
      state.accountRunning = false
      render()
    }
  }
}

/**
 * Reads year-to-date accounting and the last 30 days of protection coverage. Coverage failing alone leaves the tab
 * working; accounting failing shows why (403 means no billing read access).
 */
async function loadConsumption() {
  const token = loadToken
  state.consumption = { ...state.consumption, loading: true, error: null }
  if (currentTab() === 'consumption') render()
  const [accounting, coverage, names] = await Promise.allSettled([loadAccounting(), loadCoverage(), getAll('/v4/workspace/workloads')])
  if (token !== loadToken) return
  if (names.status === 'fulfilled') remember(names.value)
  state.consumption = {
    ...state.consumption,
    loading: false,
    accounting: accounting.status === 'fulfilled' ? accounting.value : null,
    coverage: coverage.status === 'fulfilled' ? coverage.value : null,
    error: accounting.status === 'rejected' ? accounting.reason : null,
  }
  if (currentTab() === 'consumption') render()
}

/** Coverage for the scanner: the one already read, or a fresh read shared with the Consumption tab. */
function coverageForScan() {
  if (state.consumption.coverage) return Promise.resolve(state.consumption.coverage)
  return loadCoverage().then((c) => ((state.consumption = { ...state.consumption, coverage: c }), c))
}

const toast = (message, severity = 'info') => AzionCommunity.toast(message, { severity })
const latest = (entry) => entry?.scans?.[entry.scans.length - 1] ?? null
const previous = (entry) => entry?.scans?.[entry.scans.length - 2] ?? null

function button(label, onClick, variant = 'secondary', extra = {}) {
  return el('button', { class: `azc-btn azc-btn--${variant} azc-btn--small`, type: 'button', text: label, onClick, ...extra })
}

function renderSignedOut() {
  loadToken += 1
  state.user = null
  state.account = null
  state.canSwitch = false
  renderSwitchMenu()
  setHeading(LIST_HEADING)
  actions.replaceChildren()
  closeDrawer()
  content.replaceChildren(
    el('div', { class: 'azc-card azc-empty' }, [
      el('span', { text: 'Sign in with your Azion account to scan its workloads.' }),
      button('Sign in', () => AzionCommunity.openLogin(), 'primary'),
    ]),
  )
}

function renderActions() {
  const busy = state.running || state.listing
  actions.replaceChildren(
    state.canSwitch ? button('Switch account', switchAccount, 'outlined', { disabled: busy }) : '',
    currentTab() === 'checks' ? button('Report', () => openReport(), 'outlined', { disabled: !Object.keys(store.loadAll().targets).length }) : '',
    currentTab() === 'checks' || state.selected.size
      ? button(state.selected.size ? `Scan selected (${state.selected.size})` : 'Scan selected', () => scan([...state.selected]), 'secondary', { disabled: busy || !state.selected.size })
      : '',
    button(state.listing ? 'Listing workloads…' : busy ? 'Scanning…' : 'Scan all', scanAll, 'primary', { disabled: busy || state.listing || state.total === 0 }),
  )
}

function metricCard(label, value, extra) {
  return el('div', { class: 'azc-card azc-card--compact' }, [el('div', { class: 'metric-label', text: label }), el('div', { class: 'azc-row' }, [el('span', { class: 'azc-metric', text: value }), extra])])
}

function renderMetrics(saved) {
  const entries = Object.values(saved.targets).filter((e) => latest(e))
  const scores = entries.map((e) => latest(e).summary.score)
  const avg = scores.length ? Math.round(scores.reduce((a, b) => a + b, 0) / scores.length) : null
  const prevScores = entries.map((e) => (previous(e) || latest(e)).summary.score)
  const prevAvg = prevScores.length ? Math.round(prevScores.reduce((a, b) => a + b, 0) / prevScores.length) : null
  const sum = (k) => entries.reduce((n, e) => n + latest(e).summary.counts[k], 0)
  let resolved = 0
  for (const e of entries) if (previous(e)) resolved += store.diffScans(previous(e), latest(e)).resolved.length
  return el('div', { class: 'azc-grid metrics' }, [
    metricCard('Workloads scanned', `${entries.length}/${state.total ?? '—'}`),
    metricCard('Average score', avg == null ? '—' : String(avg), avg == null ? null : delta(avg, prevAvg)),
    metricCard('Open critical risks', String(sum('critical'))),
    metricCard('Open high risks', String(sum('high'))),
    metricCard('Resolved since previous scan', String(resolved)),
  ])
}

/** A workload from the loaded pages, or rebuilt from saved results when it was opened from another tab. */
function workloadById(id) {
  if (state.known.has(id)) return state.known.get(id)
  const entry = store.targetHistory(id)
  return entry ? { id: entry.id ?? id, name: entry.name, domains: entry.domains || [] } : null
}

function statusCell(w, entry) {
  const item = state.run?.items.get(w.id)
  if (item?.status === 'running') return el('span', { class: 'cell-status', 'data-progress': w.id }, [el('span', { class: 'azc-spinner', 'aria-hidden': 'true' }), el('span', { text: item.current || 'Starting' })])
  if (item?.status === 'queued') return el('span', { class: 'cell-status', 'data-progress': w.id, text: 'Queued' })
  const last = latest(entry)
  return el('span', { class: 'cell-status', 'data-progress': w.id, text: last ? formatDate(last.at) : 'Never scanned' })
}

function remember(list) {
  return list.map((w) => {
    const workload = { ...w, name: w.name || `Workload #${w.id}` }
    state.known.set(workload.id, workload)
    return workload
  })
}

let listToken = 0

async function loadPage(page) {
  const token = ++listToken
  const query = state.list.query.trim()
  state.list = { ...state.list, page, loading: true, error: null }
  refreshList()
  try {
    const qs = new URLSearchParams({ ordering: 'name' })
    if (query) qs.set('search', query)
    const { results, count } = await getPage(`/v4/workspace/workloads?${qs}`, page, PAGE_SIZE)
    if (token !== listToken) return
    const hasNext = count != null ? page * PAGE_SIZE < count : results.length === PAGE_SIZE
    state.list = { ...state.list, rows: remember(results), count, hasNext, loading: false, applied: query }
    if (!query) state.total = count ?? (hasNext ? null : (page - 1) * PAGE_SIZE + results.length)
  } catch (error) {
    if (token !== listToken) return
    state.list = { ...state.list, loading: false, error: error.message }
  }
  refreshList()
}

function refreshList() {
  if (!state.user || currentTab() !== 'checks') return
  document.getElementById('workload-list')?.replaceWith(renderWorkloadList())
  content.querySelector('.metrics')?.replaceWith(renderMetrics(store.loadAll()))
  renderActions()
}

function messageRow(children) {
  return el('tr', {}, el('td', { colspan: 11 }, el('div', { class: 'cell-status' }, children)))
}

function renderWorkloadList() {
  const saved = store.loadAll()
  const { rows, loading, error, page, count, hasNext, applied } = state.list
  const query = state.list.query.trim()
  const allSelected = rows.length > 0 && rows.every((w) => state.selected.has(w.id))

  const head = el('tr', {}, [
    el('th', {}, el('label', { class: 'azc-check' }, [
      el('input', {
        type: 'checkbox',
        'aria-label': 'Select all workloads on this page',
        checked: allSelected,
        disabled: !rows.length,
        onChange: (e) => {
          for (const w of rows) e.target.checked ? state.selected.add(w.id) : state.selected.delete(w.id)
          refreshList()
        },
      }),
    ])),
    ...['Workload', 'Score', 'Change', 'Trend', 'Critical', 'High', 'Medium', 'Low', 'Last scan'].map((h) => el('th', { text: h })),
  ])

  const body = rows.map((w) => {
    const entry = saved.targets[w.id]
    const last = latest(entry)
    const counts = last?.summary.counts
    const domains = workloadDomains(w)
    return el('tr', {}, [
      el('td', {}, el('label', { class: 'azc-check' }, [
        el('input', {
          type: 'checkbox',
          'aria-label': `Select ${w.name}`,
          checked: state.selected.has(w.id),
          onChange: (e) => {
            e.target.checked ? state.selected.add(w.id) : state.selected.delete(w.id)
            renderActions()
          },
        }),
      ])),
      el('td', { class: 'cell-workload' }, el('div', { class: 'cell-workload__row' }, [
        el('div', { class: 'cell-name' }, [
          el('button', { type: 'button', text: w.name, onClick: () => openDrawer(w.id) }),
          el('span', { class: 'azc-meta', text: domains[0] || w.workload_domain || `#${w.id}` }),
        ]),
        button('Scan', () => scan([w.id]), 'outlined', { disabled: state.running || state.listing, 'aria-label': `Scan ${w.name}` }),
      ])),
      el('td', {}, scoreTag(last?.summary.score)),
      el('td', {}, delta(last?.summary.score, previous(entry)?.summary.score)),
      el('td', {}, sparkline((entry?.scans || []).slice(-12).map((s) => s.summary.score))),
      ...SEVERITIES.map((k) => el('td', { class: 'azc-num', text: counts ? String(counts[k]) : '—' })),
      el('td', {}, statusCell(w, entry)),
    ])
  })

  let tbody = body
  if (error) tbody = [messageRow([el('span', { text: `Could not load workloads: ${error}` }), button('Retry', () => loadPage(page), 'outlined')])]
  else if (loading && !rows.length) tbody = [messageRow([el('span', { class: 'azc-spinner', 'aria-hidden': 'true' }), el('span', { text: query ? `Searching "${query}"…` : 'Loading workloads…' })])]
  else if (!rows.length) tbody = [messageRow(el('span', { text: applied ? `No workload matches "${applied}".` : 'No workloads in this account.' }))]

  const first = (page - 1) * PAGE_SIZE + 1
  const range = rows.length ? `${first}–${first + rows.length - 1}${count != null ? ` of ${count}` : ''}` : count === 0 ? '0' : `Page ${page}`
  const pager = el('div', { class: 'pager' }, [
    el('span', { class: 'azc-meta' }, [range, applied ? ` matching "${applied}"` : '', state.selected.size ? ` · ${state.selected.size} selected` : '']),
    el('div', { class: 'azc-row' }, [
      loading && rows.length ? el('span', { class: 'azc-spinner', 'aria-label': 'Loading' }) : null,
      button('Previous', () => loadPage(page - 1), 'outlined', { disabled: loading || page <= 1 }),
      button('Next', () => loadPage(page + 1), 'outlined', { disabled: loading || !hasNext }),
    ]),
  ])

  return el('div', { id: 'workload-list', class: loading && rows.length ? 'is-loading' : null }, [
    el('div', { class: 'azc-table-wrap' }, el('table', { class: 'azc-table' }, [el('thead', {}, head), el('tbody', {}, tbody)])),
    pager,
  ])
}

let searchTimer = 0

function renderToolbar() {
  const search = el('input', {
    class: 'azc-input',
    type: 'search',
    placeholder: 'Search workloads',
    'aria-label': 'Search workloads',
    value: state.list.query,
    onInput: (e) => {
      state.list.query = e.target.value
      clearTimeout(searchTimer)
      searchTimer = setTimeout(() => loadPage(1), SEARCH_DEBOUNCE_MS)
    },
  })
  const probe = el('label', { class: 'azc-check' }, [
    el('input', {
      type: 'checkbox',
      checked: state.settings.external,
      onChange: (e) => {
        state.settings.external = e.target.checked
        store.saveSettings(state.settings)
      },
    }),
    el('span', { text: 'External checks' }),
  ])
  return el('div', { class: 'toolbar' }, [
    search,
    el('div', { class: 'azc-stack', style: 'gap: var(--space-1)' }, [probe, el('span', { class: 'toolbar__note', text: 'Sends origin hosts and ports to check-host.net to test access from outside Azion, and workload domains to dns.google to check where they point.' })]),
  ])
}

function setHeading({ title, description }) {
  pageTitle.textContent = title
  pageDescription.textContent = description
}

function renderInsightTabs(saved, active) {
  const view = accountView(saved)
  const counts = { risks: view.open.length || null, domains: view.entries.length ? domainRows(saved).length || null : null }
  return el(
    'div',
    { class: 'azc-tabs app-tabs', role: 'tablist', 'aria-label': 'Insights' },
    INSIGHT_TABS.map((t) =>
      el('button', { type: 'button', class: 'azc-tab', role: 'tab', 'aria-selected': String(t.id === active), onClick: () => go('insights', t.id) }, [
        el('span', { text: t.label }),
        counts[t.id] != null ? el('span', { class: 'app-tabs__count', text: String(counts[t.id]) }) : null,
      ]),
    ),
  )
}

const openRisks = (filter) => {
  state.riskFilter = filter
  go('insights', 'risks')
  window.scrollTo({ top: 0 })
}

function renderConsumptionPage() {
  const c = state.consumption
  if (!c.accounting && !c.loading && !c.error) queueMicrotask(loadConsumption)
  return renderConsumption(c, {
    onLoad: loadConsumption,
    onMetric: (metric) => ((state.consumption = { ...state.consumption, metric }), render()),
    onFilter: (coverageFilter) => ((state.consumption = { ...state.consumption, coverageFilter }), render()),
    onOpenWorkload: (id) => openDrawer(Number(id)),
    workloadName: (id) => workloadById(Number(id))?.name || null,
    isStatic: (id) => {
      const w = workloadById(Number(id))
      return w ? isStaticWorkload(w) : false
    },
    accountName: state.account?.name,
  })
}

function render() {
  markNav()
  if (!state.user) return
  const { page, sub } = route()
  if (page === 'report') return renderReportView()
  const saved = store.loadAll()
  setHeading(HEADINGS[page] || LIST_HEADING)
  renderActions()
  if (page === 'insights') {
    let view
    if (sub === 'risks') view = renderRisks(saved, state.riskFilter, { onFilter: (f) => ((state.riskFilter = f), render()), onOpenWorkload: openDrawer })
    else if (sub === 'domains') view = renderDomains(saved, { onOpenWorkload: openDrawer, surface: state.surface, onSurface: () => loadInto('surface', surface), externalOff: !state.settings.external })
    else if (sub === 'activity') {
      if (!state.activity.data && !state.activity.loading && !state.activity.error) queueMicrotask(() => loadInto('activity', loadActivity))
      view = renderActivity(state.activity, { onLoad: () => loadInto('activity', loadActivity), onRisks: openRisks })
    } else if (sub === 'traffic') {
      if (!state.traffic.data && !state.traffic.loading && !state.traffic.error) queueMicrotask(() => loadInto('traffic', loadTraffic))
      view = renderTraffic(state.traffic, { onLoad: () => loadInto('traffic', loadTraffic) })
    } else view = renderOverview(saved, { total: state.total, busy: state.running || state.listing, onScanAll: scanAll, onOpenWorkload: openDrawer, onRisks: openRisks, onCheckAccount: checkAccount, accountRunning: state.accountRunning, externalOff: !state.settings.external, onExternal: () => ((state.settings.external = true), store.saveSettings(state.settings), toast('External checks on. Scan again to test origins and DNS.', 'success'), render()) })
    content.replaceChildren(renderInsightTabs(saved, sub), sub === 'overview' ? renderRunPanel() || '' : '', view)
  } else if (page === 'consumption') content.replaceChildren(renderConsumptionPage())
  else content.replaceChildren(renderMetrics(saved), renderToolbar(), renderRunPanel() || '', renderWorkloadList())
  if (state.drawerId != null) renderDrawer()
}

function stepView(step) {
  return el('li', { class: 'step' }, [
    el('div', { class: 'step__head' }, [stateIcon(step.status), el('span', { class: 'step__label', text: step.label }), step.error ? el('span', { class: 'step__error', text: step.error }) : null]),
    step.logs.length ? el('ul', { class: 'step__log' }, step.logs.map((l) => el('li', { text: l.text }))) : null,
    step.results.length
      ? el('ul', { class: 'step__results' }, step.results.map((r) => el('li', { class: 'azc-row' }, [r.status === 'fail' ? severityTag(r.severity) : statusTag(r.status), el('span', { text: `${r.title} · ${r.resource}` })])))
      : null,
  ])
}

function runItemView(id, item) {
  const open = state.run.expanded.has(id) ? state.run.expanded.get(id) : item.status === 'running'
  const summary = el('summary', { class: 'run-item__summary' }, [
    stateIcon(item.status),
    el('span', { class: 'run-item__name', text: item.name }),
    item.status === 'done' ? scoreTag(item.score) : null,
    el('span', { class: 'azc-meta', text: item.status === 'running' ? item.current || 'Starting' : item.status === 'queued' ? 'Queued' : item.status === 'error' ? item.error : `${item.steps.length} steps` }),
  ])
  const details = el('details', { class: 'run-item', open }, [summary, item.steps.length ? el('ol', { class: 'steps' }, item.steps.map(stepView)) : null])
  summary.addEventListener('click', () => state.run.expanded.set(id, !details.open))
  return details
}

function renderRunPanel() {
  const run = state.run
  if (!run) return null
  const pct = Math.round((run.finished / run.total) * 100)
  const running = [...run.items.values()].filter((i) => i.status === 'running').length
  const status = state.running
    ? `${run.finished} of ${run.total} workloads finished · ${running} running${run.failed ? ` · ${run.failed} failed` : ''}`
    : `Finished ${run.total} workload${run.total === 1 ? '' : 's'}${run.failed ? ` · ${run.failed} failed` : ''}`
  return el('div', { class: 'azc-card azc-card--compact run-panel', id: 'run-panel' }, [
    el('div', { class: 'run-panel__head' }, [
      el('div', { class: 'azc-stack', style: 'gap: var(--space-1)' }, [el('span', { class: 'run-panel__title', text: 'Scan progress' }), el('span', { class: 'azc-meta', text: status })]),
      state.running ? null : button('Dismiss', () => ((state.run = null), render()), 'text'),
    ]),
    el('div', { class: 'progress', role: 'progressbar', 'aria-valuemin': 0, 'aria-valuemax': 100, 'aria-valuenow': pct }, el('div', { class: 'progress__bar', style: `width: ${pct}%` })),
    el('div', { class: 'run-items' }, run.order.map((id) => runItemView(id, run.items.get(id)))),
  ])
}

let frame = 0
function refreshProgress() {
  if (frame) return
  frame = requestAnimationFrame(() => {
    frame = 0
    if (currentTab() === 'report') return
    const panel = document.getElementById('run-panel')
    const next = renderRunPanel()
    if (panel && next) panel.replaceWith(next)
    for (const [id] of state.run?.items || []) {
      const cell = content.querySelector(`[data-progress="${CSS.escape(String(id))}"]`)
      const w = state.known.get(id)
      if (cell && w) cell.replaceWith(statusCell(w, store.targetHistory(id)))
    }
  })
}

function onScanEvent(item, event) {
  let step = item.steps.find((s) => s.id === event.id)
  if (!step) {
    step = { id: event.id, label: event.label, status: 'running', logs: [], results: [] }
    item.steps.push(step)
  }
  if (event.type === 'step') {
    step.status = event.status
    if (event.results) step.results = event.results
    if (event.error) step.error = event.error
    if (event.status === 'running') item.current = event.label
  } else if (event.type === 'log') {
    const line = step.logs.find((l) => l.key === event.key)
    if (line) line.text = event.text
    else step.logs = [...step.logs, { key: event.key, text: event.text }].slice(-MAX_LOG_LINES)
  }
  refreshProgress()
}

async function scanAll() {
  if (state.running || state.listing) return
  state.listing = true
  renderActions()
  let all
  try {
    all = remember(await getAll('/v4/workspace/workloads?ordering=name'))
    state.total = all.length
  } catch (error) {
    toast(`Could not list workloads: ${error.message}`, 'danger')
  } finally {
    state.listing = false
    renderActions()
  }
  if (all?.length) {
    await scan(all.map((w) => w.id))
    await checkAccount()
  }
}

async function scan(ids) {
  if (state.running || !ids.length) return
  const targets = ids.map(workloadById).filter(Boolean)
  state.running = true
  state.run = {
    total: targets.length,
    finished: 0,
    failed: 0,
    order: targets.map((w) => w.id),
    items: new Map(targets.map((w) => [w.id, { name: w.name, status: 'queued', steps: [], current: '' }])),
    expanded: new Map(),
  }
  // The progress panel lives on the original page and on Insights > Overview.
  if (!(currentTab() === 'checks' || (currentTab() === 'insights' && route().sub === 'overview'))) go('checks')
  render()
  document.getElementById('run-panel')?.scrollIntoView({ behavior: 'smooth', block: 'start' })
  const scanner = createScanner({ external: state.settings.external, isStatic: (w, domains) => isStaticWorkload(w, domains), coverage: coverageForScan })
  const queue = [...targets]

  async function worker() {
    while (queue.length) {
      const w = queue.shift()
      const item = state.run.items.get(w.id)
      item.status = 'running'
      refreshProgress()
      try {
        const result = await scanner.scanWorkload(w, (event) => onScanEvent(item, event))
        store.saveScan(w, { at: new Date().toISOString(), external: state.settings.external, ...result })
        item.status = 'done'
        item.score = result.summary.score
      } catch (error) {
        item.status = 'error'
        item.error = error.message
        state.run.failed++
        toast(`Scan failed for ${w.name}: ${error.message}`, 'danger')
        if (error.sessionExpired) {
          for (const rest of queue.splice(0)) Object.assign(state.run.items.get(rest.id), { status: 'error', error: 'Not run, session expired' })
        }
      } finally {
        state.run.finished++
        render()
      }
    }
  }

  await Promise.all(Array.from({ length: Math.min(SCAN_CONCURRENCY, queue.length) }, worker))
  state.running = false
  render()
  const done = targets.length - state.run.failed
  if (done) toast(`Scanned ${done} workload${done === 1 ? '' : 's'}.`, state.run.failed ? 'warn' : 'success')
}

const CHECK_TITLE = (f) => f.title.replace(/ \(not applicable to static content\)$/, '')

/** The user's choice wins; without one, the workload name and domains decide. */
function isStaticWorkload(w, domains = workloadDomains(w)) {
  const choice = store.staticChoice(w.id)
  return choice ?? looksStatic(w.name, domains)
}

function staticToggle(w) {
  const choice = store.staticChoice(w.id)
  const guessed = looksStatic(w.name, workloadDomains(w))
  const note =
    choice == null
      ? guessed
        ? 'Detected from the name. WAF, rate limit and Bot Manager checks do not apply.'
        : 'Mark it when the workload serves only static files (images, CSS, JS, fonts, downloads).'
      : 'Set by you. Applies from the next scan.'
  return el('div', { class: 'azc-stack', style: 'gap: var(--space-1)' }, [
    el('label', { class: 'azc-check' }, [
      el('input', {
        type: 'checkbox',
        checked: isStaticWorkload(w),
        onChange: (e) => {
          // Going back to the guess clears the choice, so a later rename is picked up again.
          store.setStaticChoice(w.id, e.target.checked === guessed ? null : e.target.checked)
          renderDrawer()
        },
      }),
      el('span', { text: 'Static content only' }),
    ]),
    el('span', { class: 'toolbar__note', text: note }),
  ])
}

function findingCard(f) {
  return el('div', { class: 'azc-card azc-card--compact finding' }, [
    el('div', { class: 'azc-row' }, [f.status === 'fail' ? severityTag(f.severity) : statusTag(f.status), el('span', { class: 'azc-tag', text: f.control })]),
    el('div', { class: 'finding__title', text: f.title }),
    el('div', { class: 'azc-meta', text: `${f.resource.type} · ${f.resource.name}` }),
    f.detail ? el('div', { class: 'finding__text', text: f.detail }) : null,
    f.evidence?.length ? el('ul', { class: 'finding__evidence' }, f.evidence.map((e) => el('li', { text: e }))) : null,
    f.status !== 'pass' ? el('div', { class: 'finding__text', text: f.recommendation }) : null,
    f.status === 'fail' ? contractNote(contractNotice(f.id)) : null,
  ])
}

function section(title, children) {
  return el('div', { class: 'drawer-section' }, [el('h3', { text: title }), ...[].concat(children)])
}

function renderDrawer() {
  const w = workloadById(state.drawerId)
  if (!w) return closeDrawer()
  const entry = store.targetHistory(w.id)
  const last = latest(entry)
  drawerTitle.textContent = w.name
  drawerFooter.replaceChildren(
    button('Report', () => openReport([w.id]), 'outlined', { disabled: !last }),
    button(state.run?.items.get(w.id)?.status === 'running' ? 'Scanning…' : last ? 'Scan again' : 'Scan', () => scan([w.id]), 'primary', { disabled: state.running }),
  )

  if (!last) {
    drawerBody.replaceChildren(staticToggle(w), el('div', { class: 'azc-empty' }, [el('span', { text: 'This workload has not been scanned yet.' })]))
    return
  }

  const prev = previous(entry)
  const diff = store.diffScans(prev, last)
  const open = last.findings.filter((f) => f.status === 'fail').sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity))
  const inconclusive = last.findings.filter((f) => f.status === 'inconclusive')
  const passed = last.findings.filter((f) => f.status === 'pass')
  const notApplicable = last.findings.filter((f) => f.status === 'not_applicable')

  drawerBody.replaceChildren(
    staticToggle(w),
    el('div', { class: 'score-row' }, [
      el('span', { class: 'azc-metric', text: String(last.summary.score), title: 'Hardening score: protections applied and configured, not how effectively they block attacks.' }),
      el('div', { class: 'azc-stack', style: 'gap: var(--space-1)' }, [
        el('div', { class: 'azc-row' }, [scoreTag(last.summary.score), delta(last.summary.score, prev?.summary.score)]),
        el('span', { class: 'azc-meta', text: `Scanned ${formatDate(last.at)}${last.external ? '' : ' · external probe off'}` }),
      ]),
      sparkline(entry.scans.slice(-12).map((s) => s.summary.score), 120, 32),
    ]),
    section('Controls', controlTiles(last.findings)),
    (() => {
      const rows = domainRows({ targets: { [w.id]: entry } })
      return rows.length ? section(`Domains (${rows.length})`, domainCards(rows)) : null
    })(),
    prev
      ? section('Since the previous scan', [
          el('p', { class: 'finding__text', text: `${diff.resolved.length} resolved, ${diff.added.length} new, ${diff.persisting.length} still open (previous scan ${formatDate(prev.at)}).` }),
          ...diff.resolved.map((f) => el('div', { class: 'azc-row' }, [el('span', { class: 'azc-tag azc-tag--success', text: 'resolved' }), el('span', { class: 'finding__text', text: `${f.title} · ${f.resource.name}` })])),
          ...diff.added.map((f) => el('div', { class: 'azc-row' }, [el('span', { class: 'azc-tag azc-tag--danger', text: 'new' }), el('span', { class: 'finding__text', text: `${f.title} · ${f.resource.name}` })])),
        ])
      : null,
    section(`Open risks (${open.length})`, open.length ? open.map(findingCard) : el('p', { class: 'finding__text', text: 'No open risks.' })),
    inconclusive.length ? section(`Inconclusive (${inconclusive.length})`, inconclusive.map(findingCard)) : null,
    notApplicable.length ? section(`Not applicable (${notApplicable.length})`, el('ul', { class: 'pass-list' }, notApplicable.map((f) => el('li', { text: `${CHECK_TITLE(f)} · ${f.resource.name}` })))) : null,
    section(`Passed (${passed.length})`, el('ul', { class: 'pass-list' }, passed.map((f) => el('li', { text: `${f.title} · ${f.resource.name}` })))),
    section(
      'History',
      el('div', { class: 'azc-table-wrap' }, el('table', { class: 'azc-table' }, [
        el('thead', {}, el('tr', {}, ['Scan', 'Score', 'C', 'H', 'M', 'L'].map((h) => el('th', { text: h })))),
        el('tbody', {}, [...entry.scans].reverse().map((s) => el('tr', {}, [
          el('td', { text: formatDate(s.at) }),
          el('td', { class: 'azc-num', text: String(s.summary.score) }),
          ...SEVERITIES.map((k) => el('td', { class: 'azc-num', text: String(s.summary.counts[k]) })),
        ]))),
      ])),
    ),
  )
}

function openDrawer(id) {
  state.drawerId = id
  renderDrawer()
  drawer.dataset.open = 'true'
  document.getElementById('drawer-close').focus()
}

function closeDrawer() {
  state.drawerId = null
  drawer.dataset.open = 'false'
}

function reportEntries() {
  const saved = store.loadAll()
  const ids = state.reportIds || (state.selected.size ? [...state.selected] : Object.keys(saved.targets))
  return ids.map((id) => saved.targets[id]).filter((e) => latest(e))
}

function openReport(ids = null) {
  state.reportIds = ids
  closeDrawer()
  go('report')
  window.scrollTo({ top: 0 })
}

function renderReportView() {
  const entries = reportEntries()
  const scope = state.reportIds ? 'workload' : state.selected.size ? 'selected workload' : 'scanned workload'
  const user = state.user
  setHeading({
    title: 'Security assessment report',
    description: `${state.account?.name || user?.name || 'Azion account'}${state.account?.clientId || user?.clientId ? ` · account ${state.account?.clientId || user.clientId}` : ''} · ${entries.length} ${scope}${entries.length === 1 ? '' : 's'} · generated ${formatDate(new Date().toISOString())}`,
  })
  actions.replaceChildren(
    button('Back to workloads', () => ((state.reportIds = null), go('checks')), 'outlined'),
    button('Print', () => window.print(), 'secondary', { disabled: !entries.length }),
  )
  closeDrawer()
  content.replaceChildren(
    entries.length
      ? buildReport({ entries, account: store.accountHistory() })
      : el('div', { class: 'azc-card azc-empty' }, [el('span', { text: 'No scanned workload in this selection. Scan at least one workload to build the report.' })]),
  )
}

function clearResults() {
  if (!confirm('Delete every saved scan result for this account from this browser?')) return
  store.clearAll()
  closeDrawer()
  render()
  toast('Saved results cleared.', 'success')
}

const SWITCH_UNAVAILABLE = {
  console_session_required: 'Switching accounts needs a Console session. Sign out and sign in with your Azion Console session (azsid).',
  not_allowed: 'This user cannot switch to other accounts.',
  console_unavailable: 'Azion Console did not answer. Try again in a moment.',
  session_expired: 'Your Console session expired. Sign out and sign in again.',
}
// Reasons that may change without signing in again, so a click checks again instead of repeating the last answer.
const SWITCH_RETRY = new Set([null, 'console_unavailable'])

async function switchAccount({ intro } = {}) {
  if (state.running) return toast('Wait for the scan to finish before switching accounts.', 'warn')
  if (!state.canSwitch && SWITCH_RETRY.has(state.switchReason)) applySwitch(await switchStatus())
  if (!state.user) return
  if (!state.canSwitch) return toast(SWITCH_UNAVAILABLE[state.switchReason] || SWITCH_UNAVAILABLE.console_unavailable, 'warn')
  openSwitchDialog({ status: state.switchStatus, intro, onSwitched: () => AzionCommunity.refreshSession() })
}

const SWITCH_ICON =
  '<svg class="azc-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m16 3 4 4-4 4"/><path d="M20 7H4"/><path d="m8 21-4-4 4-4"/><path d="M4 17h16"/></svg>'

/** Adds "Switch account" under the account block of the kit user menu, where Azion Console keeps it. */
function mountSwitchMenu() {
  const menu = document.getElementById('azc-user-menu')
  const account = menu?.querySelector('.azc-menu__account')
  if (!account || menu.querySelector('.switch-menu')) return
  const item = el('button', { class: 'azc-menu__item', type: 'button', role: 'menuitem' }, [el('span', { class: 'switch-menu__label', text: 'Switch account' })])
  item.insertAdjacentHTML('afterbegin', SWITCH_ICON)
  item.addEventListener('click', () => {
    // Close the menu only if the kit has not closed it already, so it never reopens behind the dialog.
    const toggle = document.querySelector('[aria-controls="azc-user-menu"]')
    if (toggle?.getAttribute('aria-expanded') === 'true' || !menu.hidden) toggle?.click()
    switchAccount()
  })
  account.after(el('div', { class: 'azc-menu__section switch-menu', role: 'group', hidden: true }, item))
}

function renderSwitchMenu() {
  const section = document.querySelector('#azc-user-menu .switch-menu')
  if (section) section.hidden = !state.user
}

let statusToken = 0

function applySwitch(status) {
  state.switchStatus = status
  state.canSwitch = Boolean(status.available)
  state.switchReason = status.reason || (status.available ? null : 'console_unavailable')
  if (currentTab() !== 'report') renderActions()
}

/**
 * Shows "Switch account" only when the signed-in user can enter other accounts. A sign-in answer carries the check
 * (switchAccount, atLogin); a page load asks /api/switch-account/status in the background, so it never waits on Console.
 */
async function checkSwitch(session) {
  const token = ++statusToken
  const status = session.switchAccount || (await switchStatus())
  if (token !== statusToken || !state.user) return
  applySwitch(status)
  // Right after sign-in into a brand, reseller or group account, offer the accounts under it, as Azion Console does.
  if (status.atLogin && status.available && status.current && status.current.type !== 'clients') {
    switchAccount({ intro: `Signed in as ${state.user.name || state.user.email} in ${status.current.name}. Enter an account below, or close to stay here.` })
  }
}

let loadToken = 0

/** The account the session is in, from API v4 for every sign-in method. null when the API cannot tell. */
async function currentAccount() {
  const raw = await getOptional('/v4/iam/account').catch(() => null)
  if (!raw || raw.id == null) return null
  return { id: raw.id, name: raw.name || raw.company_name || `Account ${raw.id}`, clientId: raw.client_id || null, type: raw.account_type || null }
}

async function load(session) {
  const token = ++loadToken
  state.canSwitch = false
  state.switchReason = null
  state.switchStatus = null
  state.user = session.user
  renderSwitchMenu()
  // Saved results are keyed by the account, so it is resolved before anything reads or writes them.
  const account = await currentAccount()
  if (token !== loadToken || state.user !== session.user) return
  state.account = account
  store.useAccount(session.user, account)
  state.known = new Map()
  state.consumption = { accounting: null, coverage: null, error: null, loading: false, metric: null }
  state.activity = { data: null, loading: false, error: null }
  state.traffic = { data: null, loading: false, error: null }
  state.accountRunning = false
  state.surface = { data: null, loading: false, error: null }
  state.selected.clear()
  state.list = { ...EMPTY_LIST }
  state.total = null
  render()
  loadPage(1)
  checkSwitch(session)
}

document.getElementById('drawer-close').addEventListener('click', closeDrawer)
window.addEventListener('hashchange', render)
window.addEventListener('popstate', render)

let printTheme = null
window.addEventListener('beforeprint', () => {
  const root = document.documentElement
  printTheme = [...root.classList].find((c) => c.startsWith('theme-')) || null
  if (printTheme) root.classList.replace(printTheme, 'theme-light')
})
window.addEventListener('afterprint', () => {
  if (printTheme) document.documentElement.classList.replace('theme-light', printTheme)
  printTheme = null
})
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && drawer.dataset.open === 'true') closeDrawer()
})

AzionCommunity.init({
  appName: 'Security Checks',
  nav: [
    { label: 'Insights', href: '#insights' },
    { label: 'Consumption', href: '#consumption' },
  ],
  menu: [
    { label: 'Report', onClick: () => openReport() },
    { label: 'Clear saved results', onClick: clearResults, danger: true },
  ],
  footer: embedded ? false : { repository: null },
  onSession: (session) => {
    mountSwitchMenu()
    return session.authenticated ? load(session) : renderSignedOut()
  },
})
mountSwitchMenu()
renderSwitchMenu()
