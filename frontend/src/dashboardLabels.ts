const statusLabels: Readonly<Record<string, string>> = {
  captured: '본문 수집 완료', empty: '본문 없음', disabled: '본문 수집 비활성화',
  chunked: '전송 방식 제한으로 본문 미수집', unknown_length: '응답 길이를 확인할 수 없어 본문 미수집',
  unsupported_media: '지원하지 않는 콘텐츠 형식으로 본문 미수집', compressed: '압축 응답 제한으로 본문 미수집',
  unsupported_transfer: '지원하지 않는 전송 방식으로 본문 미수집', invalid_length: '길이 표기가 잘못되어 본문 미수집',
  conflicting_framing: '전송 헤더의 길이 정보가 충돌해 본문 미수집', length_mismatch: '선언된 길이와 실제 길이가 달라 본문 미수집',
  size_limit: '크기 한도 초과로 본문 미수집', invalid_json: '올바른 JSON 형식이 아님',
  read_failed: '본문을 읽지 못함', read_timed_out: '본문 읽기 시간 초과',
  object: 'JSON 객체', array: '배열', string: '문자열', number: '숫자', boolean: '참·거짓 값', null: '널 값',
  authorization_header: '인증 헤더 있음', cookie_header: '쿠키 헤더 있음', api_key_header: 'API 키 헤더 있음',
  object_reference: '객체 참조', subject: '요청 주체', ownership: '소유권', role: '역할',
  supported: '관찰 근거에 따라 검토 후보로 채택', model_hold: 'AI 판단 보류',
  insufficient_support: '관찰 근거 부족으로 보류', invalid_reference: '유효하지 않은 관찰 참조',
  unsupported_fact: '관찰에서 확인할 수 없는 주장', policy_contradiction: '운영자 정책과 충돌',
  duplicate_category: '동일 범주의 제안이 중복됨',
  policy_unknown: '접근 정책 확인 필요', object_scope_unknown: '객체 범위 확인 필요',
  authentication_state_unknown: '인증 상태 확인 필요', role_unknown: '사용자 역할 확인 필요',
  status_ambiguous: '응답 상태만으로 접근 결과를 판단하기 어려움',
  expected_policy: '기대 접근 정책 확인 필요', authentication_state: '인증 상태 증거 필요',
  subject_role: '요청 주체의 역할 확인 필요', ownership_relation: '객체 소유 관계 확인 필요',
  confirmed_access_outcome: '실제 접근 결과 확인 필요', linked_operator_evidence: '점검자가 수집한 검증 증거 필요',
  function_context: 'API 기능 문맥', authentication_observation: '인증 관련 관찰', object_structure: '객체 참조 구조',
  role_structure: '역할 관련 구조', access_status: '접근 관련 응답 상태',
  authentication_required: '인증 필요 정책', object_reference_signal: '객체 참조 신호', owner_only_policy: '소유자 제한 정책',
  linked_object_evidence: '객체 접근 관련 증거', role_policy: '역할 제한 정책',
  possible_protected_function: '인증 경계가 필요할 수 있는 기능', possible_object_scope: '객체별 인가 검토 필요',
  possible_role_boundary: '역할별 인가 검토 필요',
  session_management: '인증·세션 관리', profile: '프로필', resource_read: '리소스 조회', resource_write: '리소스 변경',
  administration: '관리 기능', unknown: '기능 미확인', low: '낮음', medium: '중간', high: '높음', moderate: '중간',
};

export function readableStatus(code: string) {
  return Object.hasOwn(statusLabels, code) ? statusLabels[code] : '설명이 등록되지 않은 상태';
}

export function readableStatuses(codes: string[] = []) {
  return [...new Set(codes.map(readableStatus))].join(' · ') || '—';
}

export const endpointLabelChoices: Readonly<Record<string, string>> = {
  auth: '인증·세션', profile: '사용자 프로필', dashboard: '현황 조회', catalog: '상품·목록',
  content: '콘텐츠·게시글', services: '서비스 관련', history: '이력 조회', admin: '관리 기능',
};
export type EndpointLabels = Record<string, string>;

export function loadEndpointLabels(scanId: string): EndpointLabels {
  if (!scanId) return {};
  try {
    const saved: unknown = JSON.parse(localStorage.getItem('endpoint-labels:' + scanId) ?? '{}');
    if (saved === null || typeof saved !== 'object') return {};
    return Object.fromEntries(Object.entries(saved).filter(([ref, choice]) =>
      /^ep[1-9][0-9]*$/.test(ref) && typeof choice === 'string' && Object.hasOwn(endpointLabelChoices, choice)));
  } catch {
    return {};
  }
}
