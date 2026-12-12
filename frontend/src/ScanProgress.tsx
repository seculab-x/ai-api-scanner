import { useEffect, useState } from 'react';
import type { Scan } from './api';

export const terminal = new Set(['completed', 'failed', 'cancelled', 'interrupted']);
export const states: Record<string, string> = {
  created: '브라우저 대기', opening: '브라우저 실행 중', ready: '수동 로그인 대기', collecting: '수동 수집 중',
  crawling: '웹 탐색 중', awaiting_approval: '추가 승인 대기', finishing: '수집 정리 중',
  discovering: 'API 찾는 중', analyzing: 'AI 분석 중', saving: '결과 저장 중',
  completed: '완료', failed: '실패', cancelled: '취소', interrupted: '중단',
};
export const completionReasons: Record<string, string> = {
  completed: '점검 범위의 탐색 완료', operator_finished: '점검자가 수집 종료',
  request_limit: '요청 수 한도 도달', time_limit: '자동 점검 시간 한도 도달',
  page_limit: '방문 페이지 한도 도달', depth_limit: '탐색 깊이 한도 도달',
  browser_closed: '브라우저 종료', incomplete_visits: '실패하거나 시간이 초과된 방문이 있음',
  crawl_failed: '자동 탐색 실패', browser_closed_before_start: '점검 시작 전 브라우저 종료',
  browser_or_analysis_failed: '브라우저 또는 분석 실행 실패',
  unsupported_starting_view: '자동 탐색을 지원하지 않는 화면이므로 이미 수집한 관찰로 결과를 구성했습니다.',
};
export const navigationReasons: Record<string, string> = {
  path_approval_required: '새 페이지를 열려면 조회 경로 승인이 필요함',
  action_approval_required: '화면 동작에 별도 승인이 필요함',
  unsupported_document_context: '프레임 또는 Shadow DOM의 동작은 지원 범위 밖임',
  unsupported_read_action: '조회용 실행 방법을 확인할 수 없음',
  link_outside_supported_scope: '대상 범위 또는 지원하는 링크 형식에 해당하지 않음',
  screen_not_reviewable: '현재 화면의 후보를 안정적으로 조사할 수 없음',
  unsupported_starting_view: '현재 화면 주소는 자동 탐색에서 지원하지 않음',
  expired_approval: '현재 화면이 이전 승인과 일치하지 않음',
};
export const eventNames: Record<string, string> = {
  scan_created: '점검 등록', opening: '브라우저 실행 요청', ready: '브라우저 열림 · 로그인 대기',
  collecting: '로그인 확인 · 수동 수집', crawling: '승인 탐색 시작', awaiting_approval: '추가 탐색 후보 승인 대기',
  approval_resolved: '추가 탐색 승인 처리', candidates_reviewed: '탐색 후보 조사', paths_approved: '조회 경로 승인',
  action_approved: '조회 동작 승인', scan_progress: '수집·탐색 집계 갱신', traffic_collected: 'HTTP 트래픽 수집',
  crawl_progress: '탐색 집계 갱신', crawl_ended: '탐색 종료', finishing: '수집 정리',
  discovering: 'API Discovery 시작', discovery_completed: 'API Discovery 완료', analyzing: '독립 분석 시작',
  model_attempt: 'AI 모델 요청', model_result: 'AI 모델 응답', tool_request: 'ToolGateway 요청',
  tool_result: 'ToolGateway 결과', request_blocked: '요청 차단', saving: '결과 저장',
  completed: '점검 완료', failed: '점검 실패', cancelled: '점검 취소', cancel_requested: '점검 취소 요청',
  finish_requested: '수집 종료 요청', interrupted: '서버 재시작으로 점검 중단',
  navigation_skipped: '추가 탐색 생략', navigation_summary: '웹 탐색 결과 집계',
};
export const scanStatus = (scan: Scan) => scan.status === 'completed' && scan.partial ? '부분 완료' : states[scan.status] ?? scan.status;

export type FeedConnection = 'idle' | 'connecting' | 'live' | 'reconnecting' | 'offline' | 'closed' | 'finished';
export const connectionLabels: Record<FeedConnection, string> = {
  idle: '점검 이벤트 대기', connecting: 'SSE 연결 중', live: 'SSE 연결됨', reconnecting: 'SSE 연결 끊김 · 재연결 중',
  offline: 'SSE 연결 끊김 · 오프라인', closed: 'SSE 연결 끊김', finished: '이벤트 수신 완료',
};

export function ProgressMeter({ scan }: { scan: Scan }) {
  const allDone = scan.status === 'completed' && !scan.partial;
  const total = scan.crawl_targets ?? 0;
  const completed = scan.crawl_completed ?? 0;
  const ratio = total > 0 && completed < total ? Math.floor(completed * 100 / total) : undefined;
  const showRatio = scan.status === 'crawling' || scan.status === 'awaiting_approval';
  const percent = allDone ? 100 : showRatio ? ratio : undefined;
  const active = ['collecting', 'crawling', 'finishing', 'discovering', 'analyzing', 'saving'].includes(scan.status);
  if (percent !== undefined) {
    return <div className="progress-meter">
      <progress max={100} value={percent}
        aria-label={allDone ? '전체 점검 진행률' : '예정된 탐색 진행률'} />
      <strong>{percent}%</strong>
    </div>;
  }
  return <div className="progress-meter">
    {active ? <div className="progress-rail indeterminate" role="progressbar" aria-label="점검 진행 중"><span /></div>
      : <div className="progress-rail" aria-hidden="true" />}
  </div>;
}

function Elapsed({ scan }: { scan: Scan }) {
  const ended = terminal.has(scan.status);
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    if (ended) return;
    setNow(Date.now());
    const ticker = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(ticker);
  }, [scan.id, ended]);
  if (!scan.started_at || (ended && !scan.finished_at)) return <>—</>;
  const end = ended && scan.finished_at ? Date.parse(scan.finished_at) : now;
  const seconds = Math.max(0, Math.floor((end - Date.parse(scan.started_at)) / 1000));
  return <>{[Math.floor(seconds / 3600), Math.floor(seconds / 60) % 60, seconds % 60]
    .map(value => String(value).padStart(2, '0')).join(':')}</>;
}

export function ScanProgress({ scan }: { scan: Scan }) {
  return <section className="panel scan-progress" aria-labelledby="scan-progress-title">
    <div className="panel-title"><h2 id="scan-progress-title">점검 진행</h2>
      <span className="muted">경과 시간 <strong className="elapsed"><Elapsed scan={scan} /></strong></span></div>
    <div className="progress-body"><strong role="status">{scanStatus(scan)}</strong><ProgressMeter scan={scan} /></div>
  </section>;
}
