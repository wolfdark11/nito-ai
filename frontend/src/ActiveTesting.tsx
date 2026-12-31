import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { get, request } from "./App";

type AnyRow = Record<string, any>;

function Pill({ value }: { value: string }) {
  return (
    <span className={"pill " + String(value).toLowerCase().replaceAll("_", "-")}>
      <i />
      {String(value).replaceAll("_", " ")}
    </span>
  );
}

function Panel({ name, sub, children }: { name: string; sub?: string; children: any }) {
  return (
    <section className="panel">
      <div className="panel-head">
        <div>
          <h2>{name}</h2>
          {sub && <p>{sub}</p>}
        </div>
      </div>
      {children}
    </section>
  );
}

function Note({ error, text }: { error?: unknown; text?: string }) {
  if (error) {
    return (
      <div className="problem" role="alert">
        {error instanceof Error ? error.message : "Request failed"}
      </div>
    );
  }
  return text ? <div className="safe-note">{text}</div> : null;
}

export default function ActiveTesting({ keyValue }: { keyValue: string }) {
  const queryClient = useQueryClient();
  const [sessionId, setSessionId] = useState("");
  const [loadedSession, setLoadedSession] = useState("");
  const [categoryFilter, setCategoryFilter] = useState("");
  const [selectedId, setSelectedId] = useState("");
  const [notice, setNotice] = useState<{ error?: unknown; text?: string }>({});
  const [newTest, setNewTest] = useState({
    hypothesis_id: "",
    category: "security_headers",
    title: "Active validation proposal",
    purpose: "Bounded non-destructive validation of an observed finding",
    expected_impact: "Read-only requests; no state change",
    target_url: "",
    parameter: "",
    request_limit: 1,
  });
  const sessionQuery = loadedSession ? `?session_id=${encodeURIComponent(loadedSession)}` : "";
  const refresh = () => queryClient.invalidateQueries({ queryKey: ["active-testing"] });

  const overview = useQuery({
    queryKey: ["active-testing", keyValue, "overview", loadedSession],
    queryFn: () => get<AnyRow>(`/active-tests/overview${sessionQuery}`, keyValue),
  });
  const results = useQuery({
    queryKey: ["active-testing", keyValue, "results", selectedId],
    queryFn: () => get<AnyRow>(`/active-tests/${encodeURIComponent(selectedId)}/results`, keyValue),
    enabled: !!selectedId,
  });
  const proposal = useQuery({
    queryKey: ["active-testing", keyValue, "proposal", selectedId],
    queryFn: () => get<AnyRow>(`/active-tests/${encodeURIComponent(selectedId)}/proposal`, keyValue),
    enabled: !!selectedId,
  });
  const audit = useQuery({
    queryKey: ["active-testing", keyValue, "audit", selectedId],
    queryFn: () => get<AnyRow[]>(`/active-tests/${encodeURIComponent(selectedId)}/audit`, keyValue),
    enabled: !!selectedId,
  });

  const createTest = useMutation({
    mutationFn: () =>
      request<AnyRow>("/active-tests", keyValue, "POST", {
        session_id: loadedSession.trim(),
        hypothesis_id: newTest.hypothesis_id.trim(),
        category: newTest.category,
        title: newTest.title.trim(),
        purpose: newTest.purpose.trim(),
        expected_impact: newTest.expected_impact.trim(),
        target_url: newTest.target_url.trim(),
        method: "GET",
        parameter: newTest.parameter.trim() || null,
        request_limit: Number(newTest.request_limit),
        timeout_seconds: 5,
        max_response_bytes: 16384,
      }),
    onSuccess: (data) => {
      setSelectedId(data.test_id);
      setNotice({ text: `Draft proposal created (${data.status}). No request was sent.` });
      refresh();
    },
    onError: (error) => setNotice({ error }),
  });
  const action = useMutation({
    mutationFn: async ({ testId, verb }: { testId: string; verb: string }) => {
      if (verb === "run") return request<AnyRow>(`/active-tests/${encodeURIComponent(testId)}/run`, keyValue, "POST");
      if (verb === "retest") return request<AnyRow>(`/active-tests/${encodeURIComponent(testId)}/retest`, keyValue, "POST");
      return request<AnyRow>(`/active-tests/${encodeURIComponent(testId)}/${verb}`, keyValue, "POST", verb === "reject" ? { note: "Rejected by operator" } : {});
    },
    onSuccess: (data, vars) => {
      setNotice({ text: `${vars.verb} completed: status is ${data.status ?? "updated"}.` });
      if (data.test_id) setSelectedId(data.test_id);
      refresh();
    },
    onError: (error) => setNotice({ error }),
  });
  const stop = useMutation({
    mutationFn: (engage: boolean) =>
      engage
        ? request<AnyRow>("/active-tests/emergency-stop", keyValue, "POST")
        : request<AnyRow>("/active-tests/emergency-stop", keyValue, "DELETE"),
    onSuccess: (data) => {
      setNotice({ text: data.emergency_stop ? "Emergency stop engaged. Future requests are blocked." : "Emergency stop cleared." });
      refresh();
    },
    onError: (error) => setNotice({ error }),
  });

  const data = overview.data;
  const stats = data?.stats || {};
  const tests: AnyRow[] = (data?.tests || []).filter((item: AnyRow) => !categoryFilter || item.category === categoryFilter);
  const proposed = tests.filter((item: AnyRow) => ["draft", "pending_approval"].includes(item.status));
  const modules: AnyRow[] = data?.modules || [];

  return (
    <>
      <div className="heading">
        <small className="eyebrow">ACTIVE TESTING</small>
        <h1>Active testing control</h1>
        <p>
          Operator-approved, bounded, non-destructive validation. Tests stay disabled unless the server environment enables them.
          Every action is checked by the backend policy gate.
        </p>
      </div>

      <Panel name="Overview" sub="Execution statistics and emergency stop.">
        <div className="search">
          <input aria-label="Session ID filter" value={sessionId} onChange={(e) => setSessionId(e.target.value)} placeholder="Session ID (optional)" />
          <button type="button" className="primary" onClick={() => { setLoadedSession(sessionId.trim()); setSelectedId(""); setNotice({}); }}>
            Load overview
          </button>
          <button type="button" className="refresh-all" onClick={() => stop.mutate(!data?.emergency_stop)} disabled={stop.isPending}>
            {data?.emergency_stop ? "Clear emergency stop" : "Emergency stop"}
          </button>
        </div>
        {overview.isLoading ? <div className="empty">Loading active testing…</div> : overview.isError ? <Note error={overview.error} /> : (
          <>
            <p>
              Total tests: {stats.total_tests ?? 0} · Total runs: {stats.total_runs ?? 0} · Requests: {stats.request_count ?? 0} · Scope violations: {stats.scope_violations ?? 0}
            </p>
            <p>
              Tests by status: {Object.entries(stats.tests_by_status || {}).map(([k, v]) => `${k}: ${v}`).join(" · ") || "none"} · Emergency stop: {data?.emergency_stop ? "ACTIVE" : "off"}
            </p>
          </>
        )}
        <Note error={notice.error} text={notice.text} />
      </Panel>

      {data && (
        <>
          <Panel name="Proposed tests" sub="Draft and pending approval proposals with limits and restrictions.">
            <div className="search">
              <input aria-label="Hypothesis ID" value={newTest.hypothesis_id} onChange={(e) => setNewTest({ ...newTest, hypothesis_id: e.target.value })} placeholder="Hypothesis ID" />
              <select aria-label="Category" value={newTest.category} onChange={(e) => setNewTest({ ...newTest, category: e.target.value })}>
                {modules.map((mod: AnyRow) => <option key={mod.module_id} value={mod.module_id}>{mod.title}</option>)}
              </select>
              <input aria-label="Target URL" value={newTest.target_url} onChange={(e) => setNewTest({ ...newTest, target_url: e.target.value })} placeholder="https://approved.example/path" />
              <input aria-label="Approved parameter" value={newTest.parameter} onChange={(e) => setNewTest({ ...newTest, parameter: e.target.value })} placeholder="parameter (optional)" />
              <button type="button" className="primary" disabled={!loadedSession || createTest.isPending} onClick={() => createTest.mutate()}>Create proposal</button>
            </div>
            <p>
              Purpose: one bounded check. Expected impact: read-only, no state change. Restrictions: GET only, redirects not followed,
              max {newTest.request_limit} request(s), server timeout and response-size limits.
            </p>
            {proposed.length ? (
              <div className="table-scroll">
                <table>
                  <thead><tr><th>Test</th><th>Target</th><th>Category</th><th>Status</th><th>Limits</th><th>Review</th></tr></thead>
                  <tbody>
                    {proposed.map((item: AnyRow) => (
                      <tr key={item.test_id}>
                        <td>{item.title}<br /><small>{item.test_id}</small></td>
                        <td>{item.target_url}</td>
                        <td>{item.category}</td>
                        <td><Pill value={item.status} /></td>
                        <td>{item.method} · {item.request_limit} req · {item.timeout_seconds}s</td>
                        <td>
                          <button type="button" className="refresh-all" onClick={() => setSelectedId(item.test_id)}>Review</button>
                          {item.status === "draft" && <button type="button" className="refresh-all" onClick={() => action.mutate({ testId: item.test_id, verb: "submit" })}>Submit</button>}
                          {item.status === "pending_approval" && <>
                            <button type="button" className="refresh-all" onClick={() => action.mutate({ testId: item.test_id, verb: "approve" })}>Approve</button>
                            <button type="button" className="refresh-all" onClick={() => action.mutate({ testId: item.test_id, verb: "reject" })}>Reject</button>
                          </>}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : <div className="empty">No draft or pending proposals.</div>}
          </Panel>

          <Panel name="Tests, execution status and history" sub="Filter by category; inspect evidence, confidence and validation status.">
            <div className="search">
              <select aria-label="Filter category" value={categoryFilter} onChange={(e) => setCategoryFilter(e.target.value)}>
                <option value="">All categories</option>
                {modules.map((mod: AnyRow) => <option key={mod.module_id} value={mod.module_id}>{mod.title}</option>)}
              </select>
            </div>
            <div className="table-scroll">
              <table>
                <thead><tr><th>Test</th><th>Category</th><th>Status</th><th>Validation</th><th>Confidence</th><th>Controls</th></tr></thead>
                <tbody>
                  {tests.map((item: AnyRow) => (
                    <tr key={item.test_id}>
                      <td>{item.title}<br /><small>{item.test_id}</small></td>
                      <td>{item.category}</td>
                      <td><Pill value={item.status} /></td>
                      <td>{item.last_error || "—"}</td>
                      <td>{item.request_count} request(s)</td>
                      <td>
                        <button type="button" className="refresh-all" onClick={() => setSelectedId(item.test_id)}>Evidence</button>
                        {item.status === "approved" && <button type="button" className="refresh-all" onClick={() => action.mutate({ testId: item.test_id, verb: "run" })}>Run</button>}
                        {["draft", "pending_approval", "approved", "running", "blocked"].includes(item.status) && <button type="button" className="refresh-all" onClick={() => action.mutate({ testId: item.test_id, verb: "cancel" })}>Cancel</button>}
                        {["completed", "failed", "cancelled", "blocked"].includes(item.status) && <button type="button" className="refresh-all" onClick={() => action.mutate({ testId: item.test_id, verb: "retest" })}>Retest</button>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>

          <Panel name="Scope violation alerts" sub="Out-of-scope redirects and denied destinations are recorded and blocked.">
            {(data.scope_violations || []).length ? (
              <ul>
                {(data.scope_violations || []).map((item: AnyRow) => (
                  <li key={item.audit_id}>{item.created_at} — test {item.test_id}: {item.detail?.reason || "scope_violation"}</li>
                ))}
              </ul>
            ) : <div className="empty">No scope violation alerts.</div>}
          </Panel>

          {selectedId && (
            <Panel name="Evidence viewer and control history" sub="Stored request metadata is redacted; validation is deterministic and independent.">
              {proposal.data && (
                <p>
                  Target: {proposal.data.test.target_url} · Category: {proposal.data.test.category} · Purpose: {proposal.data.test.purpose} · Impact: {proposal.data.test.expected_impact} ·
                  Restrictions: max {proposal.data.restrictions.max_requests} request(s), timeout {proposal.data.restrictions.timeout_seconds}s, redirects followed: {String(proposal.data.restrictions.redirects_followed)}.
                </p>
              )}
              {results.isLoading ? <div className="empty">Loading evidence…</div> : results.data && (
                <div className="table-scroll">
                  <table>
                    <thead><tr><th>Request</th><th>Status</th><th>Detection</th><th>Confidence</th><th>Verification</th><th>Validation</th><th>Observation</th></tr></thead>
                    <tbody>
                      {(results.data.results || []).map((row: AnyRow) => (
                        <tr key={row.request_id}>
                          <td>{row.request_id}</td><td>{row.status_code ?? "—"}</td><td>{row.detection_status}</td>
                          <td>{row.confidence}</td><td>{row.verification_status}</td><td>{row.validation_status}</td><td>{row.observation_id || "—"}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
              <h3>Execution history</h3>
              {results.data?.requests?.length ? (
                <div className="table-scroll">
                  <table>
                    <thead><tr><th>Request</th><th>Method</th><th>URL</th><th>Outcome</th><th>Excerpt</th></tr></thead>
                    <tbody>
                      {results.data.requests.map((row: AnyRow) => (
                        <tr key={row.request_id}><td>{row.request_id}</td><td>{row.method}</td><td>{row.target_url}</td><td>{row.outcome}</td><td><pre>{row.response_excerpt}</pre></td></tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : <div className="empty">No execution records yet.</div>}
              <h3>Audit trail</h3>
              {audit.data?.length ? (
                <ul>{audit.data.map((item: AnyRow) => <li key={item.audit_id}>{item.created_at} — {item.action} ({item.decision}) by {item.principal}</li>)}</ul>
              ) : <div className="empty">No audit records.</div>}
            </Panel>
          )}
        </>
      )}
    </>
  );
}
