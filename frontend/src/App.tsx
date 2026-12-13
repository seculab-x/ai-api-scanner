import { useEffect, useMemo, useState } from 'react';
import {
  Activity as ActivityIcon, ArrowUpRight, CircleHelp, Database, Fingerprint, History, LayoutDashboard,
  ListFilter, Monitor, Plus, Radio, Search, Shield, ShieldCheck, Target, Workflow,
} from 'lucide-react';
import { get, post, type Activity, type Inventory, type Observation, type Result, type Review, type Scan } from './api';
import { ScanProgress, ProgressMeter, completionReasons, connectionLabels, eventNames, navigationReasons, scanStatus, terminal } from './ScanProgress';
import { endpointLabelChoices, loadEndpointLabels, readableStatus, readableStatuses, type EndpointLabels } from './dashboardLabels';
import { useScanFeed } from './useScanFeed';
import { Findings, Reports } from './Findings';

const pages = [
  ['Dashboard', '대시보드', LayoutDashboard], ['New Scan', '새 점검', Plus],
  ['API Inventory', 'API 인벤토리', Database], ['AI Analysis', 'AI 분석', Fingerprint],
  ['Activity', '활동 기록', ActivityIcon], ['Scan History', '점검 이력', History],
  ['Findings', '점검 결과 관리', ShieldCheck], ['Reports', '보고서', Workflow],
] as const;
type Page = typeof pages[number][0];
const categories = ['MISSING_AUTHENTICATION', 'BOLA', 'BFLA'];
const categoryName: Record<string, string> = { MISSING_AUTHENTICATION: 'Missing Authentication', BOLA: 'BOLA / IDOR', BFLA: 'BFLA' };
const errors: Record<string, string> = {
  target_outside_scope: '승인된 HTTP(S) 루프백 주소와 일반 경로를 입력하세요.',
  active_scan_exists: '이미 진행 중인 점검이 있습니다.',
  invalid_scan_state: '현재 점검 상태에서는 이 작업을 실행할 수 없습니다.',
  approved_scope_required: '현재 페이지와 필요한 조회 경로를 먼저 승인하세요.',
  starting_view_unavailable: '실습 브라우저에서 허용된 대상 화면을 연 뒤 다시 시도하세요.',
  candidate_review_unavailable: '로그인 탭에서 조회 화면을 연 뒤 후보를 다시 확인하세요.',
  path_approval_denied: '현재 후보 목록과 브라우저 페이지가 일치하는지 확인하세요.',
  action_approval_denied: '후보의 식별 조건과 기대 화면 조건을 확인하세요.',
  invalid_input: '입력 형식을 확인하세요.',
  approval_required: '재개하려면 후보를 먼저 승인하세요. 건너뛰기도 가능합니다.',
};
const outcomes: Record<string, string> = { accepted: '서버 채택', held: '보류', excluded: '제외' };
const formatDate = (value: string) => new Date(value).toLocaleString('ko-KR', { dateStyle: 'short', timeStyle: 'medium' });
const number = (value: number | undefined) => value === undefined ? '—' : value.toLocaleString('ko-KR');

function Badge({ children, tone = 'neutral' }: { children: React.ReactNode; tone?: string }) {
  return <span className={'badge ' + tone}>{children}</span>;
}

function Empty({ title, text }: { title: string; text?: string }) {
  return <div className="empty"><div className="empty-icon"><Workflow size={23} /></div><strong>{title}</strong>{text && <p>{text}</p>}</div>;
}

function Overview({ scan, result, activity, navigate }: {
  scan?: Scan; result?: Result | null; activity: Activity[]; navigate: (page: Page) => void;
}) {
  const stats = [
    ['HTTP 트래픽', '수집된 관찰', scan?.traffic_count, ActivityIcon], ['고유 API', '중복 제거 완료', scan?.api_count, Database],
    ['AI 독립 제안', '모델이 제출한 후보', scan?.proposal_count, Fingerprint], ['서버 채택', '점검자 검토 후보', scan?.accepted_count, ShieldCheck],
  ] as const;
  const metrics = result?.analysis?.comparison.metrics;
  return <>
    <section className="overview-head">
      <div className="overview-icon"><ShieldCheck size={24} /></div>
      <div><h2>{scan ? '선택한 점검' : '현재 점검 없음'}</h2>
        <p>{scan ? scan.target : '승인된 로컬 실습 대상을 등록하고 점검을 시작하세요.'}</p>
        {scan?.completion_reason && <p>{completionReasons[scan.completion_reason] ?? scan.completion_reason}</p>}
        {scan?.status === 'completed' && <ProgressMeter scan={scan} />}</div>
      {scan ? <Badge tone={terminal.has(scan.status) ? 'neutral' : 'blue'}>{scanStatus(scan)}</Badge>
        : <button className="primary" onClick={() => navigate('New Scan')}><Plus size={16} /> 새 점검</button>}
    </section>
    {scan?.navigation && <section className="panel" aria-labelledby="navigation-result-title">
      <div className="panel-title"><h2 id="navigation-result-title">웹 탐색 결과</h2>
        <button className="text-button" onClick={() => navigate('Activity')}>사유 보기 <ArrowUpRight size={15} /></button></div>
      <div className="panel-foot navigation-counts">
        <span>성공 <strong>{scan.navigation.succeeded}</strong></span><span>실패 <strong>{scan.navigation.failed}</strong></span>
        <span>생략 <strong>{scan.navigation.skipped}</strong></span><span>미지원 <strong>{scan.navigation.unsupported}</strong></span>
        {scan.navigation.interrupted > 0 && <span>중단 <strong>{scan.navigation.interrupted}</strong></span>}
      </div>
    </section>}
    <div className="stats-grid">{stats.map(([label, hint, value, Icon]) => <article className="panel metric" key={label}>
      <div className="metric-title">{label}<Icon size={17} /></div><strong>{number(value)}</strong><small>{hint}</small>
    </article>)}</div>
    <div className="overview-grid">
      <section className="panel"><div className="panel-title"><div><h2>범주별 분석</h2><p>규칙 기준선과 독립 검토 후보 비교</p></div>
        <button className="text-button" onClick={() => navigate('AI Analysis')}>상세 <ArrowUpRight size={15} /></button></div>
        <div className="category-list">{categories.map(key => {
          const row = metrics?.find(item => item.category === key);
          return <div className="category-row" key={key}><div><span className="category-dot" />{categoryName[key]}</div>
            <span className="muted">규칙 <b>{number(row?.baseline)}</b></span><span className="muted">제안 <b>{number(row?.proposed)}</b></span>
            <span className="muted">채택 <b>{number(row?.accepted)}</b></span></div>;
        })}</div>
        <div className="panel-foot"><span>보류 <strong>{number(scan?.held_count)}</strong></span>
          <span>제외 <strong>{number(scan?.excluded_count)}</strong></span>
          <span>최종 판정 <strong>{scan ? '점검자 검토 대기' : '—'}</strong></span></div>
      </section>
      <section className="panel"><div className="panel-title"><div><h2>분석 사용량</h2><p>공급자 보고 기준</p></div><Radio size={17} className="muted" /></div>
        <dl className="run-values"><div><dt>모델 호출</dt><dd>{number(scan?.usage?.model_calls)}</dd></div>
          <div><dt>도구 호출</dt><dd>{number(scan?.usage?.tool_calls)}</dd></div>
          <div><dt>전체 토큰</dt><dd>{number(scan?.usage?.reported.total_tokens)}</dd></div>
          <div><dt>분석 소요 시간</dt><dd>{scan?.elapsed_ms === undefined ? '—' : (scan.elapsed_ms / 1000).toFixed(2) + '초'}</dd></div></dl>
      </section>
    </div>
    <section className="panel"><div className="panel-title"><div><h2>최근 활동</h2><p>수집 및 분석 이벤트</p></div>
      <button className="text-button" onClick={() => navigate('Activity')}>전체 보기 <ArrowUpRight size={15} /></button></div>
      {activity.length ? <ActivityList items={activity.slice(-5)} preview /> : <Empty title="아직 기록된 활동이 없습니다" />}
    </section>
  </>;
}

function ActivityList({ items, preview = false }: { items: Activity[]; preview?: boolean }) {
  if (preview) return <ul className="activity-preview">{[...items].reverse().map(item => <li key={item.id}>
    <span className="category-dot" /><b>{eventNames[item.type] ?? item.type}</b>
    <time className="activity-time" dateTime={item.at}>{formatDate(item.at)}</time>
  </li>)}</ul>;
  return <div className="activity-list">{[...items].reverse().map(item =>
    <details key={item.id}><summary><span className="category-dot" /><b>{eventNames[item.type] ?? item.type}</b>
      <span className="activity-time">{formatDate(item.at)}</span></summary>
      {item.type === 'navigation_skipped' && typeof item.details.reason === 'string'
        ? <p className="muted">{navigationReasons[item.details.reason] ?? item.details.reason}
          {typeof item.details.count === 'number' && ` · ${item.details.count}건`}</p>
        : item.type === 'navigation_summary' && item.details.reasons && typeof item.details.reasons === 'object'
          ? <ul className="muted">{Object.entries(item.details.reasons).map(([reason, count]) =>
            <li key={reason}>{navigationReasons[reason] ?? reason} · {String(count)}건</li>)}</ul>
          : <pre>{JSON.stringify(item.details, null, 2)}</pre>}
    </details>)}</div>;
}

function StatusCodes({ codes }: { codes: (string | null | undefined)[] }) {
  const unique = [...new Set(codes.filter(Boolean))];
  return unique.length ? <details className="status-codes"><summary>영문 상태 코드 보기</summary>
    <code>{unique.join(' · ')}</code></details> : null;
}

function bodyDescription(body?: Observation['request_body'], legacyShape?: string) {
  if (!body) return legacyShape ? readableStatus(legacyShape) : '본문 구조 관찰 정보 없음';
  return [readableStatus(body.availability), body.kind && readableStatus(body.kind)].filter(Boolean).join(' · ');
}

function Observations({ observations }: { observations: Observation[] }) {
  return <div className="observations">{observations.map(row => {
    const fields = [...(row.request_body?.fields ?? []), ...(row.response_body?.fields ?? [])];
    return <article key={row.number}>
      <strong>관찰 {row.number}</strong><Badge>{row.status ?? '상태 미상'}</Badge>
      <span className="muted">{row.request_auth?.length ? readableStatuses(row.request_auth) : '인증 헤더 관찰 없음'}</span>
      <code>{row.traffic_id}</code>
      <dl>
        <dt>요청 구조</dt><dd>{bodyDescription(row.request_body, row.legacy_request_shape)}</dd>
        <dt>응답 구조</dt><dd>{bodyDescription(row.response_body, row.legacy_response_shape)}</dd>
        <dt>필드 의미 / 타입</dt><dd>{fields.map(field => readableStatus(field.meaning) + ' / ' + readableStatus(field.kind)).join(' · ') || '—'}</dd>
      </dl>
      <StatusCodes codes={[...(row.request_auth ?? []), row.request_body?.availability, row.response_body?.availability,
        row.request_body?.kind ?? row.legacy_request_shape, row.response_body?.kind ?? row.legacy_response_shape]} />
    </article>;
  })}</div>;
}

function endpointIdentity(reference: string, labels: EndpointLabels) {
  const label = endpointLabelChoices[labels[reference]];
  return label ? `${reference} · ${label}` : reference;
}

function InventoryView({ rows, labels, onLabel }: {
  rows: Inventory[]; labels: EndpointLabels; onLabel: (reference: string, choice: string) => void;
}) {
  const [query, setQuery] = useState('');
  const [method, setMethod] = useState('');
  const [status, setStatus] = useState('');
  const [sort, setSort] = useState('path');
  const [selected, select] = useState('');
  const filtered = useMemo(() => rows.filter(row => (
    [endpointIdentity(row.endpoint_ref, labels), row.normalized_path, ...row.observed_paths].join(' ').toLowerCase().includes(query.toLowerCase())
    && (!method || row.method === method) && (!status || row.status_codes.includes(Number(status)))
  )).sort((a, b) => sort === 'count' ? b.observation_count - a.observation_count : a.normalized_path.localeCompare(b.normalized_path)),
  [query, method, status, sort, rows, labels]);
  const detail = filtered.find(row => row.endpoint_ref === selected);
  useEffect(() => {
    if (selected && !detail) select('');
  }, [selected, detail]);
  return <><section className="panel"><div className="panel-title"><div><h2>발견된 API</h2><p>정제된 로컬 경로와 관찰 근거</p></div><Badge>{rows.length} API</Badge></div>
    <div className="toolbar"><label className="search"><Search size={15} /><input value={query} onChange={e => setQuery(e.target.value)} placeholder="경로, Endpoint ID, 라벨 검색" aria-label="API 검색" /></label>
      <select value={method} onChange={e => setMethod(e.target.value)} aria-label="메서드 필터"><option value="">전체 메서드</option>
        {[...new Set(rows.map(row => row.method))].map(key => <option key={key}>{key}</option>)}</select>
      <select value={status} onChange={e => setStatus(e.target.value)} aria-label="상태 코드 필터"><option value="">전체 상태</option>
        {[...new Set(rows.flatMap(row => row.status_codes))].sort().map(key => <option key={key}>{key}</option>)}</select>
      <select value={sort} onChange={e => setSort(e.target.value)} aria-label="정렬"><option value="path">경로순</option><option value="count">관찰 수순</option></select></div>
    {filtered.length ? <div className="table-scroll"><table><thead><tr><th>메서드</th><th>정규화 Endpoint</th><th>상태</th><th>관찰</th><th>인증 신호</th></tr></thead>
      <tbody>{filtered.map(row => <tr key={row.endpoint_ref}><td><Badge tone="blue">{row.method}</Badge></td>
        <td><button className="table-link" onClick={() => select(row.endpoint_ref)}>{row.normalized_path}</button><small>{endpointIdentity(row.endpoint_ref, labels)}</small></td>
        <td>{row.status_codes.join(', ') || '—'}</td><td>{row.observation_count}</td><td>{readableStatuses(row.request_auth_signals)}</td></tr>)}</tbody>
    </table></div> : <Empty title={rows.length ? '필터와 일치하는 API가 없습니다' : '아직 API가 발견되지 않았습니다'} />}</section>
    {detail && <section className="panel"><div className="panel-title"><div><h2>{detail.endpoint_ref} 관찰 상세</h2>
      <p>{detail.method} {detail.normalized_path}</p>
      {detail.display_path_collision && <p>같은 표시 경로의 다른 API가 있습니다. Endpoint ID로 구분하세요.</p>}
      {!!detail.resource_types?.length && <p>요청 유형 {detail.resource_types.join(' · ')}</p>}
      {detail.observed_paths.some(path => path !== detail.normalized_path) && <p>{detail.observed_paths.join(' · ')}</p>}</div>
      <label className="endpoint-label">운영자 라벨<select value={labels[detail.endpoint_ref] ?? ''}
        onChange={event => onLabel(detail.endpoint_ref, event.target.value)}>
        <option value="">라벨 없음</option>{Object.entries(endpointLabelChoices).map(([code, label]) => <option key={code} value={code}>{label}</option>)}
      </select></label></div><Observations observations={detail.observations} /></section>}</>;
}

function AnalysisView({ result, labels }: { result?: Result | null; labels: EndpointLabels }) {
  const [category, setCategory] = useState('');
  const [outcome, setOutcome] = useState('');
  const rows = result?.analysis?.comparison.endpoints;
  if (!rows) return <section className="panel"><Empty title="분석 결과가 없습니다" text="점검 수집을 종료하면 독립 분석을 실행합니다." /></section>;
  const entries = rows.map(row => ({ ...row,
    baseline: row.baseline.filter(item => !category || item.category === category),
    model_reviews: row.model_reviews.filter(item => (!category || item.proposal.category === category) && (!outcome || item.outcome === outcome)),
  })).filter(row => !outcome && !category || row.model_reviews.length || (!outcome && row.baseline.length));
  return <>
    <section className="panel"><div className="panel-title"><div><h2>보안 검토 후보</h2><p>규칙 기준선 및 모델 제안을 비교합니다. 실제 판정은 점검자가 수행합니다.</p></div><ShieldCheck size={19} /></div>
      <div className="toolbar"><ListFilter size={16} /><select value={category} onChange={e => setCategory(e.target.value)} aria-label="분석 범주">
        <option value="">전체 범주</option>{categories.map(key => <option key={key} value={key}>{categoryName[key]}</option>)}</select>
        <select value={outcome} onChange={e => setOutcome(e.target.value)} aria-label="검증 결과"><option value="">채택·보류·제외 전체</option>
          {Object.entries(outcomes).map(([key, text]) => <option key={key} value={key}>{text}</option>)}</select></div>
      {!entries.length && <Empty title="선택한 조건의 검토 후보가 없습니다" />}</section>
    {entries.map(row => {
      const target = result.inventory?.find(item => item.endpoint_ref === row.endpoint_ref);
      return <section className="panel" key={row.endpoint_ref}><div className="panel-title"><div>
        <h2>{target?.method} {target?.normalized_path ?? row.endpoint_ref}</h2>
        <p>{endpointIdentity(row.endpoint_ref, labels)} · {readableStatus(row.function_inference)}</p></div>
        <Badge>독립 제안 {row.model_reviews.length}</Badge></div>
        {!outcome && <div className="baseline"><b>규칙 기준선</b> {row.baseline.length ? row.baseline.map(item => <Badge key={item.category}>{categoryName[item.category]} · {readableStatuses(item.basis)}</Badge>) : <span className="muted">후보 없음</span>}</div>}
        {row.model_reviews.map((item, index) => <details className="proposal" key={index} open>
          <summary><strong>{categoryName[item.proposal.category]}</strong><Badge tone={item.outcome === 'accepted' ? 'blue' : 'neutral'}>{outcomes[item.outcome]}</Badge></summary>
          <p>{item.risk_summary}</p><dl><dt>AI 판단 근거</dt><dd>{readableStatuses(item.proposal.signals)}</dd>
            <dt>반대 근거</dt><dd>{readableStatuses(item.proposal.counter_signals)}</dd><dt>부족한 증거</dt><dd>{readableStatuses(item.evidence_gaps)}</dd>
            <dt>우선순위 / 불확실성</dt><dd>{readableStatus(item.proposal.priority)} / {readableStatus(item.proposal.uncertainty)}</dd>
            <dt>서버 검증 사유</dt><dd>{readableStatus(item.reason)}</dd><dt>보안 개선 방향</dt><dd>{item.defensive_direction}</dd></dl>
          <StatusCodes codes={[item.reason, ...item.proposal.signals, ...item.proposal.counter_signals, ...item.evidence_gaps,
            item.proposal.priority, item.proposal.uncertainty]} />
          {target && <Observations observations={target.observations.filter(obs => item.proposal.observations.includes(obs.number))} />}
        </details>)}
      </section>;
    })}
  </>;
}

function NewScan({ scan, select }: { scan?: Scan; select: (id: string) => void }) {
  const [url, setUrl] = useState('');
  const [provider, setProvider] = useState('mock');
  const [expert, setExpert] = useState(false);
  const [authorized, authorize] = useState(false);
  const [review, setReview] = useState<Review>();
  const [paths, setPaths] = useState<number[]>([]);
  const [action, setAction] = useState({ number: 0, condition: 'selected', value: '' });
  const [error, setError] = useState('');
  const [message, setMessage] = useState('');
  const [busy, setBusy] = useState(false);
  const active = scan && !terminal.has(scan.status);
  const id = scan?.id;
  const waiting = scan?.status === 'awaiting_approval';
  const pendingReview = waiting && review?.review_id === scan.approval_review_id ? review : undefined;
  useEffect(() => { setExpert(false); setReview(undefined); setPaths([]); setAction({ number: 0, condition: 'selected', value: '' }); }, [id]);
  useEffect(() => {
    if (!waiting || !id) return;
    let current = true;
    setReview(undefined); setPaths([]); setAction({ number: 0, condition: 'selected', value: '' });
    get<Review>('/scans/' + id + '/candidates').then(value => { if (current) setReview(value); })
      .catch(() => { if (current) setError(errors.candidate_review_unavailable); });
    return () => { current = false; };
  }, [id, waiting, scan?.approval_review_id]);
  async function run(fn: () => Promise<void>) {
    setBusy(true); setError(''); setMessage('');
    try { await fn(); } catch (err) { const code = err instanceof Error ? err.message : 'unknown'; setError(errors[code] ?? code); }
    finally { setBusy(false); }
  }
  const send = (suffix: string, data: object = {}) => run(async () => {
    if (scan) { await post('/scans/' + scan.id + suffix, data); setMessage('요청을 처리했습니다.'); }
  });
  return <>
    {(error || message) && <div role={error ? 'alert' : 'status'} className={'notice ' + (error ? 'error' : '')}>{error || message}</div>}
    {scan?.failure_reason && <div role="alert" className="notice error">{completionReasons[scan.failure_reason] ?? scan.failure_reason}</div>}
    {!active && <section className="panel"><div className="panel-title"><div><h2>점검 대상</h2><p>승인된 로컬 실습 주소를 입력하세요.</p></div><Target size={19} /></div>
      <form className="form-content" onSubmit={event => {
        event.preventDefault();
        if (!authorized || busy) return;
        void run(async () => {
          const created = await post<Scan>('/scans', { url, provider, authorized: true });
          select(created.id);
          await post('/scans/' + created.id + '/browser');
        });
      }}>
        <label>대상 URL<input type="url" placeholder="http://127.0.0.1:8001/" value={url} required
          onChange={e => { setUrl(e.target.value); authorize(false); }} /></label>
        <label className="check"><input type="checkbox" checked={authorized} disabled={!url} onChange={e => authorize(e.target.checked)} /> 이 로컬 대상의 점검을 승인합니다.</label>
        <details className="setup-details"><summary>분석 설정</summary><label>분석 공급자<select value={provider} onChange={e => setProvider(e.target.value)}>
          <option value="mock">Mock · 오프라인</option><option value="openai">OpenAI · 서버 환경변수</option></select></label></details>
        <button type="submit" className="primary" disabled={busy || !url || !authorized}><Monitor size={16} /> 브라우저 실행</button>
      </form></section>}
    {active && scan && <section className="panel"><div className="panel-title"><h2>브라우저 및 수집</h2></div>
      <div className="form-content">
        {scan.status === 'ready' && <p>열린 브라우저에서 로그인한 뒤 점검할 화면으로 이동하세요. 추가 승인이 필요한 탐색은 기본 점검에서 건너뜁니다.</p>}
        {waiting && <p>현재 화면의 추가 조회 후보입니다. 필요한 후보를 승인하고 재개하거나 이 목록을 건너뛸 수 있습니다.</p>}
        <div className="button-row">
          {scan.status === 'created' && <button className="primary" disabled={busy} onClick={() => send('/browser')}>브라우저 실행</button>}
          {scan.status === 'ready' && <button className="primary" disabled={busy} onClick={() => send('/start', { mode: 'basic' })}>점검 시작</button>}
          {waiting && <>
            <button className="primary" disabled={busy || !pendingReview} onClick={() => pendingReview && send('/resume', { review_id: pendingReview.review_id })}>승인된 후보로 재개</button>
            <button disabled={busy || !pendingReview} onClick={() => pendingReview && send('/skip', { review_id: pendingReview.review_id })}>추가 후보 건너뛰기</button></>}
          {['collecting', 'crawling', 'awaiting_approval'].includes(scan.status) && <button className={scan.status === 'collecting' ? 'primary' : ''}
            disabled={busy} onClick={() => send('/finish')}>수집 종료 및 분석</button>}
          <button className="danger" disabled={busy} onClick={() => send('/cancel')}>점검 취소</button>
        </div>
        {scan.status === 'ready' && <details className="setup-details" onToggle={event => setExpert(event.currentTarget.open)}>
          <summary>고급 점검 옵션</summary>
          <div className="button-row">
            <button disabled={busy} onClick={() => run(async () => {
              setReview(await post<Review>('/scans/' + scan.id + '/candidates')); setPaths([]);
              setAction({ number: 0, condition: 'selected', value: '' });
            })}>전문가 모드에서 후보 보기</button>
            {review && <button disabled={busy} onClick={() => send('/start', { mode: 'auto' })}>전문가 점검 시작</button>}
            <button disabled={busy} onClick={() => send('/start', { mode: 'manual' })}>수동 수집 시작</button>
          </div>
        </details>}
      </div></section>}
    {review && scan && (pendingReview || (scan.status === 'ready' && expert)) && <section className="panel">
      <div className="panel-title"><div><h2>전문가 모드 · 탐색 승인</h2><p>후보 번호를 실제 브라우저 화면과 대조하고 현재 페이지와 조회 경로를 승인하세요.</p></div></div>
      <div className="form-content"><div className="table-scroll"><table><thead><tr><th>선택</th><th>경로·후보 번호</th><th>종류와 식별 근거</th></tr></thead>
        <tbody>{review.candidates.map(c => <tr key={c.number}><td><input type="checkbox" aria-label={c.number + '번 경로 승인'} disabled={!c.approval_eligible}
          checked={paths.includes(c.number)} onChange={e => setPaths(e.target.checked ? [...paths, c.number] : paths.filter(n => n !== c.number))} /></td>
          <td>{c.number} · {c.current_page ? '현재 페이지 ' : ''}{c.path ?? '경로 없음'}</td><td>{c.navigation_type} · {c.context}<small>{c.reasons.join(', ')}</small></td></tr>)}</tbody></table></div>
        {!!review.form_controls?.length && <details><summary>폼 필드 구조 · 읽기 전용</summary>
          <ul>{review.form_controls.map((field, index) => <li key={index}>
            폼 {field.form} · {field.kind} · {field.required ? '필수' : '선택'}{field.has_pattern && ' · 형식 제약'}
          </li>)}</ul></details>}
        <button disabled={busy || !paths.length} onClick={() => send('/approve-paths', { review_id: review.review_id, numbers: paths })}>선택한 조회 경로 승인</button>
        <div className="action-fields"><label>SPA 동작<select value={action.number} onChange={e => setAction({ number: Number(e.target.value), condition: 'selected', value: '' })}>
          <option value={0}>후보 번호 선택</option>{review.candidates.filter(c => c.action_eligible).map(c => <option key={c.number} value={c.number}>{c.number} · {c.navigation_type} · {c.identification}</option>)}</select></label>
        <label>기대 화면 조건<select value={action.condition} onChange={e => setAction({ ...action, condition: e.target.value, value: '' })}>
          {['selected', 'current', 'expanded', 'heading', 'panel', 'dialog', 'content', 'url'].map(value => <option key={value}>{value}</option>)}</select></label>
        <label>기대 조건 값<input value={action.value} placeholder="제목, 패널, 대화상자 이름, 콘텐츠 또는 승인 경로" disabled={['selected','current','expanded'].includes(action.condition)}
          onChange={e => setAction({ ...action, value: e.target.value })} /></label></div>
        <button disabled={busy || !action.number} onClick={() => send('/approve-action', { review_id: review.review_id, ...action })}>확인한 조회 동작 승인</button>
      </div></section>}
  </>;
}

export function App() {
  const [page, setPage] = useState<Page>('Dashboard');
  const [history, setHistory] = useState<Scan[]>([]);
  const [selected, setSelected] = useState('');
  const [activeId, setActiveId] = useState('');
  const [labelOverrides, setLabelOverrides] = useState<Record<string, EndpointLabels>>({});
  const [connection, setConnection] = useState('연결 중');
  const [historyOffset, setHistoryOffset] = useState(0);
  const activeFeed = useScanFeed(activeId);
  const selectedFeed = useScanFeed(selected === activeId ? '' : selected);
  const feed = selected === activeId ? activeFeed : selectedFeed;
  const hasMore = history.length === 50;
  const refreshHistory = (offset = 0) => get<Scan[]>('/scans?offset=' + offset).then(rows => setHistory(rows));
  useEffect(() => {
    get<Scan[]>('/scans').then(rows => {
      const active = rows.find(row => !terminal.has(row.status));
      setActiveId(active?.id ?? '');
      if (active) setPage('New Scan');
      setHistory(rows); setSelected(active?.id ?? rows[0]?.id ?? '');
      setConnection('로컬 연결');
    }).catch(() => setConnection('연결 실패'));
  }, []);
  useEffect(() => {
    const report = activeFeed.report;
    if (!report || !terminal.has(report.status)) return;
    if (report.status === 'completed') {
      setSelected(report.id);
      setPage('Dashboard');
    }
    setHistoryOffset(0);
    void refreshHistory().catch(() => setConnection('조회 실패'));
  }, [activeFeed.report]);
  const current = feed.scan ?? history.find(row => row.id === selected);
  const result = feed.report?.result;
  const labels = useMemo(() => labelOverrides[selected] ?? loadEndpointLabels(selected), [selected, labelOverrides]);
  const activity = feed.activity;
  const tracked = activeFeed.scan ?? history.find(row => row.id === activeId);
  const running = tracked && !terminal.has(tracked.status) ? tracked : undefined;
  const newScan = tracked?.status === 'completed' ? undefined : tracked;
  const title = pages.find(item => item[0] === page)!;
  function navigate(next: Page) {
    setPage(next);
    if (next === 'Scan History') { setHistoryOffset(0); void refreshHistory().catch(() => setConnection('조회 실패')); }
  }
  function updateEndpointLabel(reference: string, choice: string) {
    if (!selected || (choice && !Object.hasOwn(endpointLabelChoices, choice))) return;
    const updated = { ...labels };
    if (choice) updated[reference] = choice;
    else delete updated[reference];
    setLabelOverrides(current => ({ ...current, [selected]: updated }));
    try {
      localStorage.setItem('endpoint-labels:' + selected, JSON.stringify(updated));
    } catch {
      // The selected label remains usable until the page closes.
    }
  }
  return <div className="shell">
    <aside className="sidebar">
      <div className="brand"><div className="brand-mark"><Shield size={22} /></div><div><strong>API Scanner</strong><span>보안 점검 워크스페이스</span></div></div>
      <nav aria-label="주 메뉴">{pages.map(([key, label, Icon]) => <button key={key} onClick={() => navigate(key)} aria-current={page === key ? 'page' : undefined}
        className={page === key ? 'nav active' : 'nav'}><Icon size={17} /><span>{label}<small>{key}</small></span></button>)}</nav>
      <div className="sidebar-foot"><ShieldCheck size={16} /><div>로컬 점검 환경<small>승인된 루프백 대상</small></div></div>
    </aside>
    <main>
      <header className="topline"><span><CircleHelp size={14} /> 점검 워크스페이스 <span className="slash">/</span> {title[0]}</span>
        <div><span className={'online ' + (connection === '로컬 연결' ? '' : 'offline')} />{connection}</div></header>
      {activeId && (!tracked || running) && <section className="active-strip" aria-label="활성 점검 상태">
        <Radio size={16} aria-hidden="true" /><strong role="status">{running ? scanStatus(running) : '점검 등록'}</strong>
        <span className={'sse-label ' + activeFeed.connection}>{connectionLabels[activeFeed.connection]}</span>
        {page !== 'New Scan' && <button className="text-button" onClick={() => { setSelected(activeId); navigate('New Scan'); }}>점검 진행 보기</button>}
      </section>}
      <div className="workspace"><div className="page-title"><div><h1>{title[1]}</h1><p>{title[0]}</p></div>
        {page === 'Dashboard' && current && <button onClick={() => navigate('New Scan')}><Plus size={16} /> 새 점검</button>}</div>
      {page === 'Dashboard' && <Overview scan={current} result={result} activity={activity} navigate={navigate} />}
      {page === 'New Scan' && <>
        {newScan?.started_at && <ScanProgress scan={newScan} />}
        <NewScan scan={newScan} select={id => { setActiveId(id); setSelected(id); }} />
      </>}
      {page === 'API Inventory' && <InventoryView key={selected} rows={result?.inventory ?? []} labels={labels} onLabel={updateEndpointLabel} />}
      {page === 'AI Analysis' && <AnalysisView key={selected} result={result} labels={labels} />}
      {page === 'Findings' && <Findings key={selected} scan={current} />}
      {page === 'Reports' && <Reports scan={current} />}
      {page === 'Activity' && <section className="panel"><div className="panel-title"><div><h2>점검 이벤트</h2>
        <p>{current?.target ?? '선택된 점검 없음'}</p></div><Badge>{activity.length}건</Badge></div>
        {activity.length ? <ActivityList items={activity} /> : <Empty title="아직 기록된 활동이 없습니다" />}</section>}
      {page === 'Scan History' && <section className="panel"><div className="panel-title"><div><h2>저장된 점검</h2><p>로컬 SQLite에 저장된 점검과 분석</p></div></div>
        {history.length ? <div className="table-scroll"><table><thead><tr><th>점검 ID / 대상</th><th>실행 일시</th><th>상태</th>
          <th>트래픽</th><th>API</th><th>AI 제안</th></tr></thead><tbody>{history.map(scan => <tr key={scan.id}>
          <td><button className="table-link" onClick={() => { setSelected(scan.id); setPage('Dashboard'); }}>{scan.target}</button><small>{scan.id}</small></td>
          <td>{formatDate(scan.created)}</td><td><Badge>{scanStatus(scan)}</Badge></td>
          <td>{scan.traffic_count}</td><td>{scan.api_count}</td><td>{scan.proposal_count}</td></tr>)}</tbody></table></div>
          : <Empty title="저장된 점검이 없습니다" />}
        <div className="panel-foot">{[-50, 50].map(delta => <button key={delta} disabled={delta < 0 ? historyOffset === 0 : !hasMore}
          onClick={() => { const offset = historyOffset + delta; setHistoryOffset(offset); void refreshHistory(offset).catch(() => setConnection('조회 실패')); }}>
          {delta < 0 ? '이전' : '다음'}</button>)}</div></section>}
      </div>
    </main>
  </div>;
}
