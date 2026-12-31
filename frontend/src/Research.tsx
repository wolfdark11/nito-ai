import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { get, request } from "./App";

type AnyRow = Record<string, any>;

function Pill({ value }: { value: string }) {
  return (
    <span className={"pill " + value.toLowerCase().replaceAll("_", "-")}>
      <i />
      {value.replaceAll("_", " ")}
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
  if (!text) return null;
  return <div className="safe-note">{text}</div>;
}

export default function Research({ keyValue }: { keyValue: string }) {
  const queryClient = useQueryClient();
  const [sessionId, setSessionId] = useState("");
  const [loadedSession, setLoadedSession] = useState("");
  const [selectedId, setSelectedId] = useState("");
  const [taskId, setTaskId] = useState("");
  const [notice, setNotice] = useState<{ error?: unknown; text?: string }>({});

  const session = encodeURIComponent(loadedSession);
  const refresh = () => queryClient.invalidateQueries({ queryKey: ["research", keyValue] });

  const map = useQuery({
    queryKey: ["research", keyValue, "map", loadedSession],
    queryFn: () => get<AnyRow>(`/investigations/sessions/${session}/discovery`, keyValue),
    enabled: !!loadedSession,
  });
  const hypotheses = useQuery({
    queryKey: ["research", keyValue, "hypotheses", loadedSession],
    queryFn: () => get<AnyRow[]>(`/investigations/sessions/${session}/hypotheses?limit=50`, keyValue),
    enabled: !!loadedSession,
  });
  const loop = useQuery({
    queryKey: ["research", keyValue, "loop", loadedSession],
    queryFn: () => get<AnyRow>(`/investigations/sessions/${session}/research-loop`, keyValue),
    enabled: !!loadedSession,
  });
  const detail = useQuery({
    queryKey: ["research", keyValue, "detail", selectedId],
    queryFn: () => get<AnyRow>(`/investigations/hypotheses/${encodeURIComponent(selectedId)}`, keyValue),
    enabled: !!selectedId,
  });
  const verification = useQuery({
    queryKey: ["research", keyValue, "verification", selectedId],
    queryFn: () => get<AnyRow>(`/investigations/hypotheses/${encodeURIComponent(selectedId)}/verification`, keyValue),
    enabled: !!selectedId,
  });

  const generate = useMutation({
    mutationFn: () => request<AnyRow>(`/investigations/sessions/${session}/hypotheses/generate`, keyValue, "POST"),
    onSuccess: (data) => {
      setNotice({ text: `Generated ${data.created?.length ?? 0} hypothesis(es); duplicates skipped: ${data.skipped_duplicates ?? 0}.` });
      refresh();
    },
    onError: (error) => setNotice({ error }),
  });
  const step = useMutation({
    mutationFn: () => request<AnyRow>(`/investigations/sessions/${session}/research-loop/step`, keyValue, "POST"),
    onSuccess: (data) => {
      setNotice({ text: `${data.action} (${data.outcome}): ${data.detail}` });
      if (data.hypothesis_id) setSelectedId(data.hypothesis_id);
      refresh();
    },
    onError: (error) => setNotice({ error }),
  });
  const debate = useMutation({
    mutationFn: () => request<AnyRow>(`/investigations/hypotheses/${encodeURIComponent(selectedId)}/debate`, keyValue, "POST"),
    onSuccess: (data) => {
      setNotice({
        text: `Recorded ${data.critiques?.length ?? 0} critique(s). Disagreements: ${data.disagreements?.length ?? 0}. Status stays ${data.status}.`,
      });
      refresh();
    },
    onError: (error) => setNotice({ error }),
  });
  const kali = useMutation({
    mutationFn: () =>
      request<AnyRow>(`/investigations/sessions/${session}/imports/kali`, keyValue, "POST", { task_id: taskId.trim() }),
    onSuccess: (data) => {
      setNotice({
        text: `Linked ${data.created?.length ?? 0} Kali finding(s) as operator-supplied evidence; skipped duplicates: ${data.skipped_duplicates ?? 0}.`,
      });
      refresh();
    },
    onError: (error) => setNotice({ error }),
  });
  const passiveAnalyze = useMutation({
    mutationFn: () => request<AnyRow>(`/investigations/sessions/${session}/passive-analysis`, keyValue, "POST"),
    onSuccess: (data) => {
      setNotice({
        text: `Passive analysis created ${data.created?.length ?? 0} cited hypothesis(es); verified ${data.verified_count ?? 0}, rejected ${data.rejected_count ?? 0}, needs evidence ${data.needs_evidence_count ?? 0}; duplicates skipped ${data.skipped_duplicates ?? 0}.`,
      });
      refresh();
    },
    onError: (error) => setNotice({ error }),
  });
  const verifyPassive = useMutation({
    mutationFn: (hypothesisId: string) =>
      request<AnyRow>(`/investigations/hypotheses/${encodeURIComponent(hypothesisId)}/verify`, keyValue, "POST"),
    onSuccess: (data) => {
      setNotice({
        text: `Passive verification returned '${data.verdict}' for ${data.rule_id}; status is '${data.status}'. ${data.summary ?? ""}`,
      });
      refresh();
    },
    onError: (error) => setNotice({ error }),
  });

  const busy =
    generate.isPending || step.isPending || debate.isPending || kali.isPending || passiveAnalyze.isPending || verifyPassive.isPending;
  const rows = hypotheses.data || [];
  const stage4Rows = rows.filter((item: AnyRow) => item.origin === "passive-analysis");
  const verifiedFindings = rows.filter((item: AnyRow) => item.status === "verified");
  const statusCounts = rows.reduce((counts: Record<string, number>, item: AnyRow) => {
    counts[item.status] = (counts[item.status] || 0) + 1;
    return counts;
  }, {});
  const mapData = map.data;
  const loopData = loop.data;
  const detailData = detail.data;
  const verificationData = verification.data;

  return (
    <>
      <div className="heading">
        <small className="eyebrow">RESEARCH WORKSPACE</small>
        <h1>Investigation research</h1>
        <p>
          Observed pages, Stage 4 findings, hypotheses, confidence, citations, evidence provenance, verification
          status, and unexplored paths for one approved orchestration session. Passive verification re-checks stored
          evidence only; the operator keeps the final review gate.
        </p>
      </div>

      <Panel name="Investigation session" sub="Paste an approved orchestration session ID to load its research memory.">
        <div className="search">
          <input
            aria-label="Investigation session ID"
            value={sessionId}
            onChange={(event) => setSessionId(event.target.value)}
            placeholder="Session ID"
          />
          <button
            type="button"
            className="primary"
            disabled={!sessionId.trim() || busy}
            onClick={() => {
              setLoadedSession(sessionId.trim());
              setSelectedId("");
              setNotice({});
            }}
          >
            Load session
          </button>
        </div>
        {loadedSession && (
          <div className="header-actions">
            <button type="button" className="refresh-all" disabled={busy} onClick={() => generate.mutate()}>
              Generate hypotheses
            </button>
            <button type="button" className="refresh-all" disabled={busy} onClick={() => step.mutate()}>
              Step research loop
            </button>
            <button type="button" className="refresh-all" disabled={busy} onClick={() => passiveAnalyze.mutate()}>
              Run passive analysis
            </button>
          </div>
        )}
        <Note error={notice.error} text={notice.text} />
      </Panel>

      {loadedSession && (
        <>
          <Panel name="Next loop stage" sub="Preview only. The loop never changes hypothesis status.">
            {loop.isLoading ? (
              <div className="empty">Loading loop plan…</div>
            ) : loop.isError ? (
              <Note error={loop.error} />
            ) : loopData ? (
              <>
                <p>
                  Stage: <Pill value={String(loopData.stage || "")} /> Remaining:{" "}
                  {(loopData.remaining_actions || []).join(" → ") || "—"}
                </p>
                <p>
                  Unexplored in-scope paths: {(loopData.unexplored_paths || []).join(", ") || "none recorded"}
                </p>
              </>
            ) : null}
          </Panel>

          <Panel
            name="Stage 4 findings and verification status"
            sub="Cited passive hypotheses, confidence, and review state. Verified means stored evidence re-check passed; it is not a confirmed exploit."
          >
            <p>
              Hypotheses: {rows.length} · Passive: {stage4Rows.length} · Verified findings: {verifiedFindings.length} ·{" "}
              {Object.entries(statusCounts)
                .map(([status, count]) => `${status.replaceAll("_", " ")}: ${count}`)
                .join(" · ") || "none"}
            </p>
            {verifiedFindings.length ? (
              <div className="table-scroll">
                <table>
                  <thead>
                    <tr>
                      <th>Verified finding</th>
                      <th>Rule</th>
                      <th>Category</th>
                      <th>Confidence</th>
                      <th>Review</th>
                    </tr>
                  </thead>
                  <tbody>
                    {verifiedFindings.map((item: AnyRow) => (
                      <tr key={item.hypothesis_id}>
                        <td>{item.title}</td>
                        <td>{item.rule_id || item.origin || "—"}</td>
                        <td>{item.category}</td>
                        <td>{item.confidence}</td>
                        <td>
                          <button type="button" className="refresh-all" onClick={() => setSelectedId(item.hypothesis_id)}>
                            Open
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="empty">No verified findings yet. Run passive analysis or review hypotheses below.</div>
            )}
            {stage4Rows.some((item: AnyRow) => ["rejected", "needs_evidence", "under_review", "discovered"].includes(item.status)) && (
              <p>
                Passive review queue:{" "}
                {stage4Rows
                  .filter((item: AnyRow) => ["rejected", "needs_evidence", "under_review", "discovered"].includes(item.status))
                  .map((item: AnyRow) => `${item.rule_id || item.title} (${item.status})`)
                  .join("; ")}
              </p>
            )}
          </Panel>

          <Panel name="Site and feature map" sub="Built from stored observations only.">
            {map.isLoading ? (
              <div className="empty">Loading site map…</div>
            ) : map.isError ? (
              <Note error={map.error} />
            ) : mapData ? (
              <>
                <p>
                  Explored paths: {(mapData.explored_paths || []).join(", ") || "none"} · Unexplored:{" "}
                  {(mapData.unexplored_paths || []).join(", ") || "none"}
                </p>
                <div className="table-scroll">
                  <table>
                    <thead>
                      <tr>
                        <th>Page</th>
                        <th>Title</th>
                        <th>Forms</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(mapData.pages || []).map((page: AnyRow) => (
                        <tr key={page.url}>
                          <td>{page.url}</td>
                          <td>{page.title || "—"}</td>
                          <td>{page.forms}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <div className="table-scroll">
                  <table>
                    <thead>
                      <tr>
                        <th>Feature area</th>
                        <th>Paths</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(mapData.feature_areas || []).map((area: AnyRow) => (
                        <tr key={area.area}>
                          <td>{area.area}</td>
                          <td>{(area.paths || []).join(", ")}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </>
            ) : null}
          </Panel>

          <Panel name="Hypotheses" sub="Select a hypothesis to review its evidence and verification flags.">
            {hypotheses.isLoading ? (
              <div className="empty">Loading hypotheses…</div>
            ) : hypotheses.isError ? (
              <Note error={hypotheses.error} />
            ) : rows.length ? (
              <div className="table-scroll">
                <table>
                  <thead>
                    <tr>
                      <th>Title</th>
                      <th>Rule / origin</th>
                      <th>Category</th>
                      <th>Status</th>
                      <th>Confidence</th>
                      <th>Review</th>
                    </tr>
                  </thead>
                  <tbody>
                    {rows.map((item: AnyRow) => (
                      <tr key={item.hypothesis_id}>
                        <td>{item.title}</td>
                        <td>{item.rule_id || item.origin || "—"}</td>
                        <td>{item.category}</td>
                        <td>
                          <Pill value={item.status} />
                        </td>
                        <td>{item.confidence}</td>
                        <td>
                          <button type="button" className="refresh-all" onClick={() => setSelectedId(item.hypothesis_id)}>
                            Review
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="empty">No hypotheses in this session yet.</div>
            )}
          </Panel>

          {selectedId && (
            <Panel name="Hypothesis review" sub="Observations, inferences, and verified findings stay separate.">
              {detail.isLoading ? (
                <div className="empty">Loading hypothesis…</div>
              ) : detail.isError ? (
                <Note error={detail.error} />
              ) : detailData ? (
                <>
                  <p>
                    <b>{detailData.title}</b> · <Pill value={detailData.status} /> · {detailData.category} ·{" "}
                    confidence {detailData.confidence}
                  </p>
                  <p>
                    Rule: {detailData.rule_id || "—"} · Origin: {detailData.origin || "operator"} · Fingerprint:{" "}
                    {detailData.fingerprint || "—"}
                  </p>
                  <p>Rationale: {detailData.rationale}</p>
                  {detailData.description && <p>Description: {detailData.description}</p>}
                  {detailData.required_evidence && <p>Required evidence: {detailData.required_evidence}</p>}
                  <div className="header-actions">
                    <button type="button" className="refresh-all" disabled={busy} onClick={() => debate.mutate()}>
                      Run specialist critique
                    </button>
                    {detailData.origin === "passive-analysis" && (
                      <button
                        type="button"
                        className="refresh-all"
                        disabled={busy}
                        onClick={() => verifyPassive.mutate(detailData.hypothesis_id)}
                      >
                        Re-verify passive hypothesis
                      </button>
                    )}
                  </div>
                  <div className="table-scroll">
                    <table>
                      <thead>
                        <tr>
                          <th>Kind</th>
                          <th>Stance</th>
                          <th>Provenance</th>
                          <th>Observation</th>
                          <th>Citation</th>
                          <th>Summary</th>
                        </tr>
                      </thead>
                      <tbody>
                        {(detailData.evidence || []).map((item: AnyRow) => (
                          <tr key={item.evidence_id}>
                            <td>{item.kind}</td>
                            <td>
                              <Pill value={item.stance} />
                            </td>
                            <td>
                              <Pill value={item.provenance} />
                            </td>
                            <td>{item.observation_id || "—"}</td>
                            <td>
                              {item.content?.location || "—"}
                              {item.content?.excerpt ? ` — ${item.content.excerpt}` : ""}
                            </td>
                            <td>{item.summary}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </>
              ) : null}

              {verificationData && (
                <>
                  <h3>Verification summary</h3>
                  <p>
                    Status: <Pill value={verificationData.status} /> · Can verify now:{" "}
                    {String(verificationData.can_verify)} · Evidence: {verificationData.evidence_count}
                  </p>
                  <p>
                    Linked observations {(verificationData.linked_observations || []).length} · Unlinked observed claims{" "}
                    {(verificationData.unlinked_observations || []).length} · Operator claims{" "}
                    {(verificationData.operator_claims || []).length} · Inferences{" "}
                    {(verificationData.inferences || []).length}
                  </p>
                  <p>
                    Substantiated contradictions {(verificationData.substantiated_contradictions || []).length} · Inferred
                    contradictions {(verificationData.inferred_contradictions || []).length} · Verified findings{" "}
                    {(verificationData.verified_findings || []).length}
                  </p>
                  {(verificationData.verified_findings || []).length > 0 && (
                    <ul>
                      {(verificationData.verified_findings || []).map((finding: string, index: number) => (
                        <li key={index}>Verified finding: {finding}</li>
                      ))}
                    </ul>
                  )}
                  {(verificationData.flags || []).length > 0 && (
                    <ul>
                      {(verificationData.flags || []).map((flag: AnyRow, index: number) => (
                        <li key={index}>
                          <Pill value={flag.severity} /> {flag.code}: {flag.message}
                        </li>
                      ))}
                    </ul>
                  )}
                  {(verificationData.evidence_checks || []).length > 0 && (
                    <div className="table-scroll">
                      <table>
                        <thead>
                          <tr>
                            <th>Evidence check</th>
                            <th>Classification</th>
                            <th>Observation state</th>
                            <th>Stance</th>
                            <th>Blocking contradiction</th>
                          </tr>
                        </thead>
                        <tbody>
                          {(verificationData.evidence_checks || []).map((check: AnyRow) => (
                            <tr key={check.evidence_id}>
                              <td>{check.summary}</td>
                              <td>{check.classification}</td>
                              <td>{check.observation_state}</td>
                              <td>
                                <Pill value={check.stance} />
                              </td>
                              <td>{check.blocking_contradiction ? "yes" : "no"}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                  {(detailData?.verifications || []).length > 0 && (
                    <>
                      <h3>Verification history</h3>
                      <div className="table-scroll">
                        <table>
                          <thead>
                            <tr>
                              <th>Verifier</th>
                              <th>Verdict</th>
                              <th>Method</th>
                              <th>Checked observations</th>
                              <th>Summary</th>
                            </tr>
                          </thead>
                          <tbody>
                            {(detailData?.verifications || []).map((record: AnyRow) => (
                              <tr key={record.verification_id}>
                                <td>{record.verifier}</td>
                                <td>
                                  <Pill value={record.verdict} />
                                </td>
                                <td>{record.method}</td>
                                <td>{(record.checked_observation_ids || []).join(", ") || "—"}</td>
                                <td>{record.summary}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </>
                  )}
                </>
              )}
            </Panel>
          )}

          <Panel name="Kali evidence bridge" sub="Link a completed Kali import task as operator-supplied, unverified evidence.">
            <div className="search">
              <input
                aria-label="Kali import task ID"
                value={taskId}
                onChange={(event) => setTaskId(event.target.value)}
                placeholder="Completed Kali import task ID"
              />
              <button
                type="button"
                className="primary"
                disabled={!taskId.trim() || busy}
                onClick={() => kali.mutate()}
              >
                Link task
              </button>
            </div>
          </Panel>
        </>
      )}
    </>
  );
}
