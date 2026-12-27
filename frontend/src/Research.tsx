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

  const busy = generate.isPending || step.isPending || debate.isPending || kali.isPending;
  const rows = hypotheses.data || [];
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
          Observed pages, generated hypotheses, specialist critiques, and evidence provenance for one approved
          orchestration session. Nothing here verifies a hypothesis; the operator keeps the evidence gate.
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
                  <p>Rationale: {detailData.rationale}</p>
                  {detailData.required_evidence && <p>Required evidence: {detailData.required_evidence}</p>}
                  <div className="header-actions">
                    <button type="button" className="refresh-all" disabled={busy} onClick={() => debate.mutate()}>
                      Run specialist critique
                    </button>
                  </div>
                  <div className="table-scroll">
                    <table>
                      <thead>
                        <tr>
                          <th>Kind</th>
                          <th>Stance</th>
                          <th>Provenance</th>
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
                  <p>
                    Can verify now: {String(verificationData.can_verify)} · Evidence: {verificationData.evidence_count} ·
                    Observations {(verificationData.observations || []).length} · Inferences{" "}
                    {(verificationData.inferences || []).length} · Verified findings{" "}
                    {(verificationData.verified_findings || []).length}
                  </p>
                  <ul>
                    {(verificationData.flags || []).map((flag: AnyRow, index: number) => (
                      <li key={index}>
                        <Pill value={flag.severity} /> {flag.code}: {flag.message}
                      </li>
                    ))}
                  </ul>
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
