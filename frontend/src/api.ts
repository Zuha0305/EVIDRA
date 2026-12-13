export type CaseStatus = 'in_progress' | 'review' | 'verified' | 'archived'
export type Priority = 'low' | 'medium' | 'high' | 'critical'

export interface ForensicsCase {
  id: string
  title: string
  category: string
  priority: Priority
  status: CaseStatus
  evidence_count: number
  lead_investigator: string
  collaborators: string[]
  created_at: string
  updated_at: string
}

export interface AIInsight {
  id: string
  case_id: string
  kind: string
  title: string
  detail: string
  confidence: number
  created_at: string
}

export interface Activity {
  id: string
  kind: string
  message: string
  case_id: string | null
  actor: string
  created_at: string
}

export interface DashboardSummary {
  open_cases: number
  evidence_items: number
  ai_insights: number
  integrity_verified_percent: number
  evidence_trend: { day: string; count: number }[]
  active_cases: ForensicsCase[]
  insights: AIInsight[]
  activities: Activity[]
}

const apiBase = import.meta.env.VITE_API_BASE_URL ?? 'http://127.0.0.1:8000'

export async function getDashboard(signal?: AbortSignal): Promise<DashboardSummary> {
  const response = await fetch(`${apiBase}/api/dashboard`, { signal })
  if (!response.ok) throw new Error(`Dashboard request failed (${response.status})`)
  return response.json() as Promise<DashboardSummary>
}

export async function createCase(input: Pick<ForensicsCase, 'title' | 'category' | 'priority'>): Promise<ForensicsCase> {
  const response = await fetch(`${apiBase}/api/cases`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(input),
  })
  if (!response.ok) throw new Error(`Case creation failed (${response.status})`)
  return response.json() as Promise<ForensicsCase>
}

export async function requestAnalysis(caseId: string): Promise<void> {
  const response = await fetch(`${apiBase}/api/cases/${caseId}/analysis`, { method: 'POST' })
  if (!response.ok) throw new Error(`AI analysis request failed (${response.status})`)
}
