export type Scan = {
  id: string; created: string; status: string; target: string; provider: string; traffic_count: number;
  api_count: number; proposal_count: number; accepted_count: number; held_count: number; excluded_count: number;
  elapsed_ms?: number; review_status: string; visited_pages?: number;
  mode?: 'basic' | 'auto' | 'manual'; completion_reason?: string; partial?: boolean; failure_reason?: string;
  approval_review_id?: string;
  started_at?: string; finished_at?: string; last_active_status?: string; current_path?: string | null;
  blocked_requests?: number; crawl_targets?: number; crawl_completed?: number;
  navigation?: { succeeded: number; failed: number; skipped: number; unsupported: number; interrupted: number };
  usage?: { model_calls: number; tool_calls: number; reported: { total_tokens: number; input_tokens: number; output_tokens: number } };
};
export type Observation = {
  number: number; traffic_id: string; status?: number; request_auth?: string[]; legacy_request_shape?: string;
  legacy_response_shape?: string; request_body?: BodyShape; response_body?: BodyShape;
};
type BodyShape = { availability: string; present: boolean | null; kind?: string; fields: { meaning: string; kind: string }[] };
export type Inventory = {
  endpoint_ref: string; method: string; observed_paths: string[]; normalized_path: string; status_codes: number[];
  observation_count: number; request_auth_signals: string[]; observations: Observation[];
  display_path_collision?: boolean; resource_types?: string[];
};
export type Proposal = {
  outcome: string; reason: string; uncertain: boolean; evidence_gaps: string[]; risk_summary: string; defensive_direction: string;
  proposal: { category: string; priority: string; observations: number[]; signals: string[]; counter_signals: string[];
    uncertainty: string; decision: string; risk: string; defense: string; missing_evidence: string[] };
};
type ComparisonRow = {
  endpoint_ref: string; function_inference: string; baseline: { category: string; basis: string[] }[];
  model_reviews: Proposal[];
};
type Metric = { category: string; baseline: number; proposed: number; accepted: number; held: number; excluded: number };
export type Result = { inventory?: Inventory[]; analysis?: { comparison: { endpoints: ComparisonRow[]; metrics: Metric[] } } };
export type ScanResult = Scan & { result: Result | null };
export type Activity = { id: number; at: string; type: string; status: string; details: Record<string, unknown> };
export type Candidate = {
  number: number; path: string | null; current_page: boolean; navigation_type: string; context: string; reasons: string[];
  identification?: string; approval_eligible: boolean; action_eligible: boolean; conditions: string[];
};
export type Review = { review_id: string; candidates: Candidate[];
  form_controls?: { form: number; kind: string; required: boolean; has_pattern: boolean }[] };

let csrf: Promise<string> | undefined;
async function request<T>(path: string, options?: RequestInit): Promise<T> {
  const response = await fetch('/api' + path, options);
  if (!response.ok) {
    const body = await response.json().catch(() => ({})) as { detail?: string };
    throw new Error(body.detail ?? 'http_' + response.status);
  }
  return response.json() as Promise<T>;
}
export const get = <T>(path: string) => request<T>(path);
export async function post<T>(path: string, data: object = {}): Promise<T> {
  csrf ??= get<{ csrf: string }>('/session').then(value => value.csrf).catch(error => {
    csrf = undefined;
    throw error;
  });
  try {
    return await request<T>(path, {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Scan-CSRF': await csrf },
      body: JSON.stringify(data),
    });
  } catch (error) {
    if (error instanceof Error && error.message === 'csrf_denied') csrf = undefined;
    throw error;
  }
}
