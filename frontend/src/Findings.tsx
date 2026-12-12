import { useEffect, useState } from 'react';
import { get, post, type Proposal, type Scan } from './api';
import { readableStatus, readableStatuses } from './dashboardLabels';

const verdicts = {
  unreviewed: '미검토', vulnerable: '취약', healthy: '양호', false_positive: '오탐', deferred: '판단 보류',
} as const;
const categories: Record<string, string> = {
  MISSING_AUTHENTICATION: 'Missing Authentication', BOLA: 'BOLA / IDOR', BFLA: 'BFLA',
};
const severities = ['Critical', 'High', 'Medium', 'Low', 'Info'];
const sources: Record<string, string> = { accepted: '채택', held: '보류', excluded: '제외' };
const guidance: Record<string, string> = {
  MISSING_AUTHENTICATION: '보호가 필요한 기능의 서버 인증 경계를 검토하세요.',
  BOLA: '서버에서 요청 주체의 객체별 접근 권한을 확인하세요.',
  BFLA: '기능별 허용 역할을 정의하고 서버에서 실행 권한을 확인하세요.',
};
type Review = {
  verdict: keyof typeof verdicts; severity: string | null; policy: string; evidence: string; notes: string;
  observations: number[]; revision: number; created_at: string | null; updated_at: string | null;
};
type Finding = {
  endpoint_ref: string; category: string; method: string; path: string;
  observations: { number: number; traffic_id: string; status: number | null }[];
  baseline: { basis: string[] }[]; proposals: Proposal[]; review: Review;
};
type Revision = { revision: number; changed_at: string; reason: string; before: Review; after: Review };
const keyOf = (item: Finding) => item.endpoint_ref + '/' + item.category;
const time = (date: string | null) => date ? new Date(date).toLocaleString('ko-KR') : '—';
const messages: Record<string, string> = {
  stale_finding_revision: '최근 판정이 변경되었습니다. 새로고침 후 다시 검토하세요.',
  invalid_input: '검증 정보의 형식과 길이를 확인하세요. 취약·양호에는 기대 정책, 검증 근거, 관찰 참조가 필요합니다.',
  invalid_observation_reference: '이 API에서 관찰한 기록을 선택하세요.',
};

function FindingEditor({ item, apiPath, onSave }: { item: Finding; apiPath: string; onSave: (review: Review) => void }) {
  const [draft, setDraft] = useState(item.review);
  const [reason, setReason] = useState('');
  const [history, setHistory] = useState<Revision[]>([]);
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);
  const [historyError, setHistoryError] = useState(false);
  const needsEvidence = draft.verdict === 'vulnerable' || draft.verdict === 'healthy';
  useEffect(() => {
    let current = true;
    void get<Revision[]>(apiPath + '/history').then(rows => { if (current) setHistory(rows); })
      .catch(() => { if (current) setHistoryError(true); });
    return () => { current = false; };
  }, [apiPath, item.review.revision]);

  async function save(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setNotice('');
    const { created_at: _created, updated_at: _updated, ...input } = draft;
    try {
      const saved = await post<Review>(apiPath, { ...input, reason });
      setDraft(saved);
      setReason('');
      onSave(saved);
      setNotice('판정을 저장했습니다.');
    } catch (error) {
      setNotice(messages[error instanceof Error ? error.message : ''] ?? '판정을 저장하지 못했습니다.');
    } finally {
      setBusy(false);
    }
  }

  return <>
    <section className="panel">
      <div className="panel-title"><div><h2>{item.method} {item.path}</h2>
        <p>{item.endpoint_ref} · {categories[item.category]}</p></div></div>
      <div className="form-content">
        {item.baseline.map((entry, i) => <p key={i}>규칙 기반 후보 · {readableStatuses(entry.basis)}</p>)}
        {!item.proposals.length && <p>개선 방향 · {guidance[item.category]}</p>}
        {item.proposals.map((entry, i) => <details key={i} open className="finding-ai">
          <summary>AI 검토 제안 · 서버 {sources[entry.outcome]} · 우선순위 {readableStatus(entry.proposal.priority)}</summary>
          <p>{entry.risk_summary}</p><p>{readableStatuses(entry.proposal.signals)}</p>
          <p>부족한 증거 · {readableStatuses(entry.evidence_gaps)}</p><p>개선 방향 · {entry.defensive_direction}</p>
        </details>)}
      </div>
      <form className="form-content" onSubmit={save}>
        <h3>점검자 최종 판정</h3>
        <p className="muted">실제 비밀번호, 인증 헤더·쿠키·API Key, 이름·연락처 등 개인정보는 입력하지 마세요. 검증에는 정제된 관찰 참조와 민감정보를 제외한 요약을 사용하세요.</p>
        <div className="button-row">
          <label>판정<select value={draft.verdict} onChange={event => {
            const verdict = event.target.value as Review['verdict'];
            setDraft({ ...draft, verdict, severity: verdict === 'vulnerable' ? draft.severity : null });
          }}>{Object.entries(verdicts).map(([value, label]) => <option key={value} value={value}>{label}</option>)}</select></label>
          {draft.verdict === 'vulnerable' && <label>확정 위험도<select required value={draft.severity ?? ''}
            onChange={event => setDraft({ ...draft, severity: event.target.value || null })}>
            <option value="">위험도 선택</option>{severities.map(level => <option key={level}>{level}</option>)}</select></label>}
        </div>
        <label>기대 접근 정책<textarea required={needsEvidence} maxLength={800} value={draft.policy}
          onChange={event => setDraft({ ...draft, policy: event.target.value })} /></label>
        <label>검증 근거<textarea required={needsEvidence} maxLength={1000} value={draft.evidence}
          onChange={event => setDraft({ ...draft, evidence: event.target.value })} /></label>
        <fieldset><legend>관찰 증거 참조</legend>
          {item.observations.map(obs => <label className="check" key={obs.number}><input type="checkbox"
            checked={draft.observations.includes(obs.number)} onChange={event => {
              const observations = event.target.checked ? [...draft.observations, obs.number]
                : draft.observations.filter(number => number !== obs.number);
              setDraft({ ...draft, observations });
            }} /> 관찰 {obs.number} · HTTP {obs.status ?? '미상'} · <code>{obs.traffic_id}</code></label>)}
        </fieldset>
        <label>점검자 의견<textarea maxLength={800} value={draft.notes}
          onChange={event => setDraft({ ...draft, notes: event.target.value })} /></label>
        <label>변경 사유<input required minLength={2} maxLength={240} value={reason} onChange={event => setReason(event.target.value)} /></label>
        <button className="primary" disabled={busy || (needsEvidence && !draft.observations.length)}>판정 저장</button>
        {notice && <p role="status">{notice}</p>}
        <p className="muted">최초 등록 {time(draft.created_at)} · 최종 수정 {time(draft.updated_at)}</p>
      </form>
    </section>
    <section className="panel"><div className="panel-title"><h2>판정 변경 이력</h2></div>
      <div className="form-content">{historyError ? <p>변경 이력을 불러오지 못했습니다.</p> : !history.length ? <p>아직 변경 이력이 없습니다.</p> :
        history.map(entry => <details key={entry.revision}><summary>
          {time(entry.changed_at)} · {verdicts[entry.before.verdict]} → {verdicts[entry.after.verdict]}
        </summary><p>위험도 {entry.before.severity ?? '미지정'} → {entry.after.severity ?? '미지정'}</p>
          <p>변경 사유 {entry.reason}</p><div className="finding-revisions">
            {([['변경 전', entry.before], ['변경 후', entry.after]] as const).map(([label, revision]) => <dl key={label}>
              <dt>{label}</dt><dd>기대 정책 {revision.policy || '—'}<br />근거 {revision.evidence || '—'}<br />
                의견 {revision.notes || '—'}<br />관찰 {revision.observations.join(', ') || '—'}</dd>
            </dl>)}</div>
        </details>)}</div></section>
  </>;
}

export function Findings({ scan }: { scan?: Scan }) {
  const [rows, setRows] = useState<Finding[]>([]);
  const [selected, setSelected] = useState('');
  const [query, setQuery] = useState('');
  const [category, setCategory] = useState('');
  const [severity, setSeverity] = useState('');
  const [verdict, setVerdict] = useState('');
  const [loadState, setLoadState] = useState<'loading' | 'loaded' | 'error'>('loading');
  const endpoint = scan?.status === 'completed' ? '/scans/' + scan.id + '/findings' : '';
  useEffect(() => {
    if (!endpoint) return;
    let current = true;
    void get<Finding[]>(endpoint).then(data => { if (current) { setRows(data); setLoadState('loaded'); } })
      .catch(() => { if (current) setLoadState('error'); });
    return () => { current = false; };
  }, [endpoint]);
  const filtered = rows.filter(item => (!category || item.category === category)
    && (!severity || (item.review.severity ?? 'none') === severity) && (!verdict || item.review.verdict === verdict)
    && [item.endpoint_ref, item.path, item.method, categories[item.category]].join(' ').toLowerCase().includes(query.trim().toLowerCase()));
  const item = filtered.find(row => keyOf(row) === selected);
  useEffect(() => { if (selected && !item) setSelected(''); }, [selected, item]);
  if (!endpoint) return <section className="panel form-content"><p>점검 이력에서 완료된 점검을 선택하세요.</p></section>;
  return <>
    <section className="panel"><div className="panel-title"><div><h2>보안 검토 후보</h2><p>{scan?.target}</p></div></div>
      <div className="toolbar">
        <input aria-label="결과 검색" placeholder="경로 또는 Endpoint ID 검색" value={query} onChange={e => setQuery(e.target.value)} />
        <select aria-label="취약점 유형" value={category} onChange={e => setCategory(e.target.value)}>
          <option value="">전체 유형</option>{Object.entries(categories).map(([key, label]) => <option key={key} value={key}>{label}</option>)}</select>
        <select aria-label="위험도 필터" value={severity} onChange={e => setSeverity(e.target.value)}>
          <option value="">전체 위험도</option><option value="none">미지정</option>{severities.map(value => <option key={value}>{value}</option>)}</select>
        <select aria-label="판정 상태 필터" value={verdict} onChange={e => setVerdict(e.target.value)}>
          <option value="">전체 판정</option>{Object.entries(verdicts).map(([key, label]) => <option key={key} value={key}>{label}</option>)}</select>
      </div>
      {loadState === 'error' ? <p className="form-content" role="alert">결과를 불러오지 못했습니다.</p>
        : loadState === 'loading' ? <p className="form-content" role="status">결과를 불러오는 중입니다.</p>
        : !filtered.length ? <p className="form-content">표시할 검토 후보가 없습니다.</p>
        : <div className="table-scroll"><table>
          <thead><tr><th>API</th><th>검토 유형</th><th>후보 출처</th><th>판정</th><th>위험도</th></tr></thead>
          <tbody>{filtered.map(row => <tr key={keyOf(row)}><td><button className="table-link" onClick={() => setSelected(keyOf(row))}>
            {row.method} {row.path}</button><small>{row.endpoint_ref}</small></td><td>{categories[row.category]}</td>
            <td>{[...new Set([...(row.baseline.length ? ['규칙 기반'] : []),
              ...row.proposals.map(entry => 'AI · ' + sources[entry.outcome])])].join(' / ')}</td>
            <td>{verdicts[row.review.verdict]}</td><td>{row.review.severity ?? '—'}</td></tr>)}</tbody>
        </table></div>}
    </section>
    {item && <FindingEditor key={keyOf(item)} item={item} apiPath={endpoint + '/' + keyOf(item)}
      onSave={review => setRows(current => current.map(row => keyOf(row) === keyOf(item) ? { ...row, review } : row))} />}
  </>;
}

export function Reports({ scan }: { scan?: Scan }) {
  if (scan?.status !== 'completed') return <section className="panel form-content"><p>점검 이력에서 완료된 점검을 선택하세요.</p></section>;
  const path = '/api/scans/' + scan.id + '/report';
  return <section className="panel"><div className="panel-title"><div><h2>보안점검 보고서</h2><p>{scan.target}</p></div></div>
    <div className="form-content"><p>저장된 점검 결과와 현재 점검자 판정을 반영합니다.</p>
      <div className="button-row report-links">
        <a className="primary" href={path} target="_blank" rel="noopener">HTML 미리보기</a>
        <a href={path + '?download=true'}>HTML 다운로드</a>
        <a href={path + '?format=pdf'} target="_blank" rel="noopener">PDF 미리보기</a>
        <a href={path + '?format=pdf&download=true'}>PDF 다운로드</a>
      </div></div></section>;
}
