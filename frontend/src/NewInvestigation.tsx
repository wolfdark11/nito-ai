import { useEffect, useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { get, request } from "./App";

type AnyRow = Record<string, any>;

const label = (value: unknown) =>
  String(value ?? "")
    .replaceAll("_", " ")
    .replace(/\b\w/g, (char) => char.toUpperCase());

const date = (value?: string | null) => (value ? new Date(value).toLocaleString() : "—");

const statusLabel = (value: string) => {
  if (value === "passive_only") return "Passive only";
  if (value === "active_non_destructive") return "Active (non-destructive)";
  if (value === "planned") return "Planned — not available";
  return label(value);
};

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

function Pill({ value }: { value: string }) {
  return (
    <span className={"pill " + String(value).toLowerCase().replaceAll("_", "-")}>
      <i />
      {label(value)}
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
        {error instanceof Error ? error.message : String(error || "Request failed")}
      </div>
    );
  }
  return text ? (
    <div className="safe-note" role="status">
      {text}
    </div>
  ) : null;
}

function Empty({ text }: { text: string }) {
  return <div className="empty">{text}</div>;
}

export default function NewInvestigation({ keyValue }: { keyValue: string }) {
  const queryClient = useQueryClient();
  const [target, setTarget] = useState("");
  const [authorized, setAuthorized] = useState(false);
  const [preflight, setPreflight] = useState<AnyRow | null>(null);
  const [selectedType, setSelectedType] = useState("");
  const [storedPlan, setStoredPlan] = useState<AnyRow | null>(null);
  const [session, setSession] = useState<AnyRow | null>(null);
  const [run, setRun] = useState<AnyRow | null>(null);
  const [approvalNote, setApprovalNote] = useState("");
  const [approvalConfirmed, setApprovalConfirmed] = useState(false);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState<unknown>(null);
  const [notice, setNotice] = useState("");
  const [importResult, setImportResult] = useState<AnyRow | null>(null);
  const [passiveResult, setPassiveResult] = useState<AnyRow | null>(null);
  const [executionDone, setExecutionDone] = useState(false);
  const [selectedHypothesisId, setSelectedHypothesisId] = useState("");

  const capabilities = useQuery({
    queryKey: ["new-investigation", "capabilities", keyValue],
    queryFn: () => get<AnyRow>("/investigations/capabilities", keyValue),
    retry: 0,
  });
  const types: AnyRow[] = capabilities.data?.investigation_types || [];
  const options: AnyRow[] = capabilities.data?.options || [];

  useEffect(() => {
    if (selectedType) return;
    const runnable = types.find((item) => item.runnable);
    if (runnable) setSelectedType(String(runnable.id));
  }, [types, selectedType]);

  const selected = types.find((item) => item.id === selectedType) || null;
  const domain = preflight?.in_scope ? String(preflight.normalized_domain || "") : "";
  const canCreate = Boolean(domain && authorized && selected?.runnable);
  const passiveEnabled = options.some(
    (item) => item.id === "passive_analysis" && item.used_in_workflow,
  );

  const preflightCheck = useMutation({
    mutationFn: () =>
      request<AnyRow>("/investigations/scope/preflight", keyValue, "POST", {
        target: target.trim(),
      }),
    onSuccess: (data) => {
      setPreflight(data);
      setError(null);
    },
    onError: (err) => {
      setPreflight(null);
      setError(err);
    },
  });

  const createPlan = useMutation({
    mutationFn: async () => {
      if (!canCreate || !selected) {
        throw new Error(
          "Confirm the in-scope target and authorization before creating a plan.",
        );
      }
      const steps = (selected.plan_steps || []).map((step: AnyRow) => ({
        id: step.id,
        title: step.title,
        action: step.action,
        depends_on: step.depends_on || [],
        input: { target: domain, ...(step.input_defaults || {}) },
      }));
      return request<AnyRow>("/orchestrator/plans", keyValue, "POST", {
        goal: `${selected.title} for ${domain}`,
        authorized_scope: `${domain} (operator confirmed authorization)`,
        authorization_confirmed: true,
        steps,
      });
    },
    onSuccess: (data) => {
      setStoredPlan(data);
      setError(null);
      setNotice("Plan created and stored as pending approval. No task has run yet.");
    },
    onError: (err) => setError(err),
  });

  const approvePlan = useMutation({
    mutationFn: async () => {
      const planId = storedPlan?.plan?.plan_id;
      if (!planId) throw new Error("Create a plan first.");
      return request<AnyRow>(
        `/orchestrator/plans/${encodeURIComponent(planId)}/approve`,
        keyValue,
        "POST",
        { authorization_confirmed: true, approval_note: approvalNote.trim() },
      );
    },
    onSuccess: (data) => {
      setStoredPlan(data);
      setError(null);
      setNotice("Human approval recorded. Execution has not started.");
    },
    onError: (err) => setError(err),
  });

  const finalizeCompleted = async (finalRun: AnyRow, sessionId: string) => {
    const auditStep = (storedPlan?.plan?.steps || []).find(
      (step: AnyRow) => step.action === "web_application_audit",
    );
    const auditRunStep = (finalRun.steps || []).find(
      (step: AnyRow) => step.step_id === auditStep?.id,
    );
    if (passiveEnabled && auditRunStep?.task_id) {
      setBusy("Importing evidence and running passive analysis…");
      try {
        const imported = await request<AnyRow>(
          `/investigations/sessions/${encodeURIComponent(sessionId)}/imports/web-application-audit`,
          keyValue,
          "POST",
          { task_id: auditRunStep.task_id },
        );
        setImportResult(imported);
        const analysis = await request<AnyRow>(
          `/investigations/sessions/${encodeURIComponent(sessionId)}/passive-analysis`,
          keyValue,
          "POST",
        );
        setPassiveResult(analysis);
      } catch (err) {
        setError(err);
      } finally {
        setBusy("");
      }
    }
    setExecutionDone(true);
    setNotice("Investigation completed. Results below come from stored backend records.");
    queryClient.invalidateQueries({ queryKey: ["new-investigation"] });
  };

  const driveRun = async (runId: string, sessionId: string) => {
    let latest: AnyRow | null = null;
    for (let attempt = 0; attempt < 90; attempt++) {
      const progress = await request<AnyRow>(
        `/orchestrator/runs/${encodeURIComponent(runId)}/advance`,
        keyValue,
        "POST",
      );
      latest = progress.run;
      setRun(latest);
      if (["completed", "failed"].includes(latest?.status)) break;
      await sleep(progress.action === "waiting" ? 1200 : 700);
    }
    if (latest?.status === "completed") {
      await finalizeCompleted(latest, sessionId);
    } else if (latest?.status === "failed") {
      setNotice("Execution failed. Read the step error below before creating a new investigation.");
    } else if (latest) {
      setNotice("Execution is still running. Use Refresh progress to check again.");
    }
  };

  const startExecution = useMutation({
    mutationFn: async () => {
      const planId = storedPlan?.plan?.plan_id;
      if (!planId) throw new Error("Create a plan first.");
      if (storedPlan?.status !== "approved") {
        throw new Error("Record human approval before execution.");
      }
      setBusy("Preparing session…");
      let currentSession = session;
      if (!currentSession?.session_id) {
        currentSession = await request<AnyRow>(
          `/orchestrator/plans/${encodeURIComponent(planId)}/sessions`,
          keyValue,
          "POST",
        );
        setSession(currentSession);
      }
      const sessionId = String(currentSession?.session_id || "");
      if (!sessionId) throw new Error("Session preparation returned no session ID.");

      setBusy("Creating run…");
      let currentRun = run;
      if (currentRun?.run_id) {
        currentRun = await request<AnyRow>(
          `/orchestrator/runs/${encodeURIComponent(currentRun.run_id)}`,
          keyValue,
        );
      } else {
        currentRun = await request<AnyRow>(
          `/orchestrator/sessions/${encodeURIComponent(sessionId)}/runs`,
          keyValue,
          "POST",
        );
      }
      setRun(currentRun);
      const runId = String(currentRun?.run_id || "");
      if (!runId) throw new Error("Run creation returned no run ID.");

      if (!["completed", "failed"].includes(currentRun?.status)) {
        const hasTasks = (currentRun?.steps || []).some((step: AnyRow) =>
          Boolean(step.task_id),
        );
        if (!hasTasks && currentRun?.status === "ready") {
          setBusy("Materializing pending tasks…");
          await request<AnyRow[]>(
            `/orchestrator/runs/${encodeURIComponent(runId)}/materialize`,
            keyValue,
            "POST",
          );
        }
        setBusy("Running investigation…");
        await driveRun(runId, sessionId);
      } else if (currentRun?.status === "completed") {
        await finalizeCompleted(currentRun, sessionId);
      }
      setBusy("");
    },
    onSuccess: () => {
      setError(null);
      queryClient.invalidateQueries({ queryKey: ["new-investigation"] });
    },
    onError: (err) => {
      setBusy("");
      setError(err);
    },
  });

  const stepTaskIds: string[] = (run?.steps || [])
    .map((step: AnyRow) => step.task_id)
    .filter(Boolean);
  const taskDetails = useQuery({
    queryKey: ["new-investigation", "tasks", keyValue, stepTaskIds.join(",")],
    queryFn: () =>
      Promise.all(
        stepTaskIds.map((id: string) =>
          get<AnyRow>(`/tasks/${encodeURIComponent(id)}`, keyValue),
        ),
      ),
    enabled: stepTaskIds.length > 0,
  });
  const taskById = useMemo(() => {
    const map: Record<string, AnyRow> = {};
    (taskDetails.data || []).forEach((item: AnyRow) => {
      map[String(item.id)] = item;
    });
    return map;
  }, [taskDetails.data]);

  const sessionIdValue = session?.session_id ? String(session.session_id) : "";
  const observations = useQuery({
    queryKey: ["new-investigation", "observations", keyValue, sessionIdValue],
    queryFn: () =>
      get<AnyRow[]>(
        `/investigations/sessions/${encodeURIComponent(sessionIdValue)}/observations?limit=50`,
        keyValue,
      ),
    enabled: Boolean(sessionIdValue && executionDone),
  });
  const hypotheses = useQuery({
    queryKey: ["new-investigation", "hypotheses", keyValue, sessionIdValue],
    queryFn: () =>
      get<AnyRow[]>(
        `/investigations/sessions/${encodeURIComponent(sessionIdValue)}/hypotheses?limit=50`,
        keyValue,
      ),
    enabled: Boolean(sessionIdValue && executionDone),
  });
  const hypothesisDetail = useQuery({
    queryKey: ["new-investigation", "hypothesis", keyValue, selectedHypothesisId],
    queryFn: () =>
      get<AnyRow>(
        `/investigations/hypotheses/${encodeURIComponent(selectedHypothesisId)}`,
        keyValue,
      ),
    enabled: Boolean(selectedHypothesisId),
  });

  const reportStep = (storedPlan?.plan?.steps || []).find(
    (step: AnyRow) => step.action === "report_generation",
  );
  const reportRunStep = (run?.steps || []).find(
    (step: AnyRow) => step.step_id === reportStep?.id,
  );
  const reportTaskId = reportRunStep?.task_id ? String(reportRunStep.task_id) : "";
  const reportTask = useQuery({
    queryKey: ["new-investigation", "report-task", keyValue, reportTaskId],
    queryFn: () => get<AnyRow>(`/tasks/${encodeURIComponent(reportTaskId)}`, keyValue),
    enabled: Boolean(
      reportTaskId && run && ["completed", "failed"].includes(String(run.status)),
    ),
  });

  const planId = storedPlan?.plan?.plan_id ? String(storedPlan.plan.plan_id) : "";
  const runStatus = run?.status ? String(run.status) : "—";
  const planSteps: AnyRow[] = storedPlan?.plan?.steps || [];

  const stages: AnyRow[] = [
    { name: "Plan created", done: Boolean(storedPlan), at: storedPlan?.created_at },
    {
      name: "Human approval",
      done: storedPlan?.status === "approved",
      at: storedPlan?.approval?.approved_at,
    },
    { name: "Session prepared", done: Boolean(session?.session_id), at: session?.created_at },
    { name: "Run created", done: Boolean(run?.run_id), at: run?.created_at },
    {
      name: "Tasks executed",
      done: run?.status === "completed",
      failed: run?.status === "failed",
    },
    {
      name: "Passive analysis",
      done: Boolean(passiveResult),
      skipped: executionDone && !passiveEnabled,
    },
  ];

  const events = useMemo(() => {
    const rows: AnyRow[] = [];
    if (storedPlan) {
      rows.push({
        at: storedPlan.created_at,
        text: `Plan ${planId} created (pending approval)`,
      });
    }
    if (storedPlan?.approval) {
      rows.push({
        at: storedPlan.approval.approved_at,
        text: `Human approval recorded by ${storedPlan.approval.approved_by}`,
      });
    }
    if (session) {
      rows.push({
        at: session.created_at,
        text: `Investigation session ${session.session_id} prepared`,
      });
    }
    if (run) {
      rows.push({
        at: run.created_at,
        text: `Orchestration run ${run.run_id} created`,
      });
      (run.steps || []).forEach((step: AnyRow) => {
        if (step.error) {
          rows.push({
            at: run.updated_at,
            text: `Step ${step.step_id} failed (${step.status}): ${step.error}`,
          });
        }
      });
    }
    Object.values(taskById).forEach((task: AnyRow) => {
      const taskLabel = `${task.title || task.id} (${task.agent_id || "unassigned"})`;
      if (task.started_at) {
        rows.push({ at: task.started_at, text: `Task ${taskLabel} started` });
      }
      if (task.completed_at) {
        rows.push({
          at: task.completed_at,
          text: `Task ${taskLabel} ended as ${task.status}${task.error ? `: ${task.error}` : ""}`,
        });
      }
    });
    (observations.data || []).forEach((item: AnyRow) => {
      rows.push({
        at: item.created_at,
        text: `Observation ${item.kind} recorded for ${item.target}`,
      });
    });
    (hypotheses.data || []).forEach((item: AnyRow) => {
      rows.push({
        at: item.created_at,
        text: `Hypothesis ${item.hypothesis_id} created (${item.status}, rule ${item.rule_id || "—"})`,
      });
    });
    return rows
      .filter((item) => Boolean(item.at))
      .sort((a, b) => String(a.at).localeCompare(String(b.at)));
  }, [storedPlan, planId, session, run, taskById, observations.data, hypotheses.data]);

  const resetInvestigation = () => {
    setTarget("");
    setAuthorized(false);
    setPreflight(null);
    setSelectedType("");
    setStoredPlan(null);
    setSession(null);
    setRun(null);
    setApprovalNote("");
    setApprovalConfirmed(false);
    setBusy("");
    setError(null);
    setNotice("");
    setImportResult(null);
    setPassiveResult(null);
    setExecutionDone(false);
    setSelectedHypothesisId("");
    queryClient.invalidateQueries({ queryKey: ["new-investigation"] });
  };

  const cancelTask = useMutation({
    mutationFn: (taskId: string) =>
      request<AnyRow>(`/tasks/${encodeURIComponent(taskId)}/cancel`, keyValue, "POST"),
    onSuccess: () => {
      setError(null);
      setNotice("Pending task cancelled with the existing task cancellation endpoint.");
      queryClient.invalidateQueries({ queryKey: ["new-investigation"] });
    },
    onError: (err) => setError(err),
  });

  const refreshProgress = async () => {
    if (!run?.run_id) return;
    setBusy("Refreshing progress…");
    setError(null);
    try {
      const latest = await request<AnyRow>(
        `/orchestrator/runs/${encodeURIComponent(run.run_id)}`,
        keyValue,
      );
      setRun(latest);
      queryClient.invalidateQueries({ queryKey: ["new-investigation"] });
    } catch (err) {
      setError(err);
    } finally {
      setBusy("");
    }
  };

  if (capabilities.isLoading) {
    return (
      <>
        <div className="heading">
          <small className="eyebrow">NEW INVESTIGATION</small>
          <h1>New Investigation</h1>
          <p>Loading backend capabilities…</p>
        </div>
        <Empty text="Loading investigation capabilities…" />
      </>
    );
  }
  if (capabilities.isError || !capabilities.data) {
    return (
      <>
        <div className="heading">
          <small className="eyebrow">NEW INVESTIGATION</small>
          <h1>New Investigation</h1>
          <p>Create an investigation without writing JSON.</p>
        </div>
        <Note error={capabilities.error || "Unable to load investigation capabilities."} />
      </>
    );
  }

  const reportTaskData = reportTask.data;
  const reportMarkdown = reportTaskData?.result?.output?.report_markdown;
  const findingsRows: AnyRow[] = hypotheses.data || [];

  return (
    <>
      <div className="heading">
        <small className="eyebrow">NEW INVESTIGATION</small>
        <h1>New Investigation</h1>
        <p>
          Enter an authorized site, choose an investigation type, review the plan, and approve it.
          No JSON is required. Active tests are not started here; use the existing Active Testing
          workspace for approved active tests.
        </p>
      </div>

      {capabilities.data.scope_configured === false && (
        <div className="problem" role="alert">
          Server-side scope is not configured. The backend must set
          NITO_SECURITY_ALLOWED_DOMAINS before any investigation can run.
        </div>
      )}

      <Panel
        name="1 · Target configuration"
        sub="Scope is enforced on the server. This check is a preflight only; the Policy Gate stays the final authority."
      >
        <form
          className="task-form"
          onSubmit={(event) => {
            event.preventDefault();
            setPreflight(null);
            setError(null);
            preflightCheck.mutate();
          }}
        >
          <label>
            Target website (domain or HTTPS origin)
            <input
              required
              maxLength={2048}
              value={target}
              disabled={Boolean(storedPlan)}
              onChange={(event) => {
                setTarget(event.target.value);
                setPreflight(null);
                setSelectedType("");
                setError(null);
              }}
              placeholder="https://app.example.test or app.example.test"
            />
            <small className="subline">
              HTTPS only, port 443, no path or query. The server allowlist cannot be widened here.
            </small>
          </label>
          <div className="task-actions">
            <button
              type="submit"
              className="primary"
              disabled={preflightCheck.isPending || !target.trim() || Boolean(storedPlan)}
            >
              {preflightCheck.isPending ? "Checking scope…" : "Check target scope"}
            </button>
          </div>
          <label className="scope-confirm">
            <input
              type="checkbox"
              checked={authorized}
              disabled={Boolean(storedPlan)}
              onChange={(event) => setAuthorized(event.target.checked)}
            />
            I confirm I am authorized to assess this target and that all actions stay inside the
            server-configured scope.
          </label>
          {preflight && (
            <div className={preflight.in_scope ? "notice" : "problem"} role={preflight.in_scope ? "status" : "alert"}>
              {preflight.in_scope
                ? `In scope: ${preflight.normalized_domain}. ${preflight.reason}`
                : `Not in scope: ${preflight.reason}`}
            </div>
          )}
        </form>
        <Note error={error} text={notice} />
      </Panel>

      {!domain || !authorized ? (
        <div className="notice">
          Check an in-scope target and confirm authorization to choose an investigation type.
        </div>
      ) : (
        <>
          <Panel
            name="2 · Investigation type"
            sub="Only capabilities confirmed by the backend are shown. Disabled entries cannot run from this workflow."
          >
            <div className="inv-type-list">
              {types.map((item: AnyRow) => {
                const selectable = Boolean(item.runnable) && !storedPlan;
                const isSelected = selectedType === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    className={
                      "inv-type" +
                      (isSelected ? " selected" : "") +
                      (selectable ? "" : " disabled")
                    }
                    aria-pressed={isSelected}
                    disabled={!selectable}
                    onClick={() => setSelectedType(String(item.id))}
                  >
                    <span className="inv-type-head">
                      <b>{item.title}</b>
                      <span className={"inv-badge " + String(item.status)}>
                        {statusLabel(String(item.status))}
                      </span>
                    </span>
                    <span className="inv-type-summary">{item.summary}</span>
                    {(item.triggers || []).length > 0 && (
                      <span className="inv-type-meta">
                        Runs: {(item.triggers || []).join(", ")}
                      </span>
                    )}
                    {item.reason && (
                      <span className="inv-type-meta">{item.reason}</span>
                    )}
                  </button>
                );
              })}
            </div>
            <div className="notice">
              SQL injection and active CSRF are not implemented. XSS, CORS, cookie, header, API,
              information disclosure, open redirect, TLS and authorization checks that need an
              approved active test remain in the existing Active Testing workspace.
            </div>
          </Panel>

          <Panel
            name="3 · Investigation options"
            sub="Availability comes from the backend. Unavailable options are disabled with the server reason."
          >
            <div className="inv-options">
              {options.map((option: AnyRow) => (
                <label key={option.id} className="inv-option">
                  <input
                    type="checkbox"
                    checked={Boolean(option.used_in_workflow)}
                    disabled
                    readOnly
                  />
                  <span>
                    <b>{option.title}</b>
                    <small>
                      {option.used_in_workflow
                        ? "Included in this workflow."
                        : option.available
                          ? option.reason || "Available on the server but not used by this workflow."
                          : option.reason || "Unavailable."}
                    </small>
                  </span>
                </label>
              ))}
            </div>
            <div className="notice">
              AI output is advisory only and never becomes a verified finding. Missing evidence is
              never replaced by fabricated findings.
            </div>
          </Panel>

          {!storedPlan && (
            <Panel
              name="Plan review and approval"
              sub="Creating the plan does not execute anything. Human approval is a separate step."
            >
              <div className="health">
                <p>
                  <span>Investigation type</span>
                  <b>{selected?.title || "—"}</b>
                </p>
                <p>
                  <span>Target</span>
                  <b>{domain}</b>
                </p>
                <p>
                  <span>Plan steps</span>
                  <b>{(selected?.plan_steps || []).length}</b>
                </p>
              </div>
              {(selected?.plan_steps || []).length > 0 && (
                <div className="table-scroll">
                  <table>
                    <thead>
                      <tr>
                        <th>Step</th>
                        <th>Action</th>
                        <th>Depends on</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(selected?.plan_steps || []).map((step: AnyRow) => (
                        <tr key={step.id}>
                          <td>{step.title}</td>
                          <td>{step.action}</td>
                          <td>{(step.depends_on || []).join(", ") || "—"}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
              <div className="task-actions">
                <button
                  type="button"
                  className="primary"
                  disabled={!canCreate || createPlan.isPending}
                  onClick={() => {
                    setError(null);
                    setNotice("");
                    createPlan.mutate();
                  }}
                >
                  {createPlan.isPending ? "Creating plan…" : "Create investigation plan"}
                </button>
              </div>
            </Panel>
          )}
        </>
      )}

      {storedPlan && (
        <Panel
          name="Investigation plan and human approval"
          sub="Every investigation has its own plan, session, and run identifiers with stored event records."
        >
          <div className="health">
            <p>
              <span>Investigation ID (plan)</span>
              <b>{planId}</b>
            </p>
            <p>
              <span>Status</span>
              <Pill value={String(storedPlan.status)} />
            </p>
            <p>
              <span>Goal</span>
              <b>{storedPlan.plan?.goal}</b>
            </p>
            <p>
              <span>Authorized scope</span>
              <b>{storedPlan.plan?.authorized_scope}</b>
            </p>
            <p>
              <span>Session</span>
              <b>{session?.session_id || "Not prepared"}</b>
            </p>
            <p>
              <span>Run</span>
              <b>{run?.run_id || "Not created"}</b>
            </p>
          </div>
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Step</th>
                  <th>Action</th>
                  <th>Depends on</th>
                </tr>
              </thead>
              <tbody>
                {planSteps.map((step: AnyRow) => (
                  <tr key={step.id}>
                    <td>{step.title}</td>
                    <td>{step.action}</td>
                    <td>{(step.depends_on || []).join(", ") || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {storedPlan.status !== "approved" ? (
            <form
              className="plan-approval"
              onSubmit={(event) => {
                event.preventDefault();
                setError(null);
                approvePlan.mutate();
              }}
            >
              <div className="notice">
                Human approval is required. Approval records your review; it does not start work by
                itself.
              </div>
              <label>
                Approval note (minimum 10 characters)
                <textarea
                  rows={3}
                  minLength={10}
                  maxLength={500}
                  required
                  value={approvalNote}
                  onChange={(event) => setApprovalNote(event.target.value)}
                  placeholder="Record why this target and plan are authorized."
                />
              </label>
              <label className="scope-confirm">
                <input
                  type="checkbox"
                  checked={approvalConfirmed}
                  onChange={(event) => setApprovalConfirmed(event.target.checked)}
                />
                I reviewed the plan goal, scope and steps, and confirm the target is within my
                authorization.
              </label>
              <button
                type="submit"
                className="primary"
                disabled={
                  !approvalConfirmed || approvalNote.trim().length < 10 || approvePlan.isPending
                }
              >
                {approvePlan.isPending ? "Recording approval…" : "Record human approval"}
              </button>
            </form>
          ) : (
            <>
              <div className="notice">
                Approved by an authenticated operator. Approval alone does not execute tasks.
              </div>
              <div className="task-actions">
                <button
                  type="button"
                  className="primary"
                  disabled={startExecution.isPending || Boolean(busy) || executionDone}
                  onClick={() => {
                    setError(null);
                    setNotice("");
                    startExecution.mutate();
                  }}
                >
                  {startExecution.isPending ? busy || "Running…" : "Start investigation execution"}
                </button>
                {run?.run_id && (
                  <button type="button" onClick={refreshProgress} disabled={Boolean(busy)}>
                    Refresh progress
                  </button>
                )}
                <button type="button" onClick={resetInvestigation} disabled={startExecution.isPending}>
                  New investigation
                </button>
              </div>
            </>
          )}
        </Panel>
      )}

      {(session || run) && (
        <Panel
          name="Investigation progress"
          sub="Progress is read from real orchestration and task records."
        >
          <div className="health">
            <p>
              <span>Run status</span>
              <Pill value={runStatus} />
            </p>
            <p>
              <span>Current stage</span>
              <b>
                {busy ||
                  (runStatus === "completed"
                    ? executionDone
                      ? "Completed"
                      : "Collecting evidence"
                    : runStatus === "failed"
                      ? "Failed"
                      : runStatus === "running" || runStatus === "ready"
                        ? "Running"
                        : "Preparing")}
              </b>
            </p>
            <p>
              <span>Active agents</span>
              <b>
                {Object.values(taskById)
                  .filter((task: AnyRow) => task.status === "running")
                  .map((task: AnyRow) => task.agent_id || task.title)
                  .join(", ") || "—"}
              </b>
            </p>
          </div>
          <div className="inv-stages">
            {stages.map((stage) => (
              <span
                key={stage.name}
                className={
                  "inv-stage" +
                  (stage.done ? " done" : "") +
                  (stage.failed ? " failed" : "") +
                  (stage.skipped ? " skipped" : "")
                }
              >
                {stage.name}
                {stage.done ? " ✓" : stage.failed ? " ✕" : stage.skipped ? " (skipped)" : ""}
              </span>
            ))}
          </div>
          {(run?.steps || []).length > 0 ? (
            <div className="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th>Step</th>
                    <th>Step status</th>
                    <th>Task</th>
                    <th>Task status</th>
                    <th>Error</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {(run?.steps || []).map((step: AnyRow) => {
                    const task = step.task_id ? taskById[String(step.task_id)] : null;
                    const failure = step.error || task?.error || "";
                    return (
                      <tr key={step.step_id}>
                        <td>{step.step_id}</td>
                        <td>
                          <Pill value={String(step.status)} />
                        </td>
                        <td>{step.task_id || "—"}</td>
                        <td>{task ? <Pill value={String(task.status)} /> : "—"}</td>
                        <td>{failure || "—"}</td>
                        <td>
                          {task && ["pending", "queued"].includes(String(task.status)) && (
                            <button
                              type="button"
                              disabled={cancelTask.isPending}
                              onClick={() => cancelTask.mutate(String(task.id))}
                            >
                              Cancel pending
                            </button>
                          )}
                          {!task || !["pending", "queued"].includes(String(task.status)) ? "—" : null}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          ) : (
            <Empty text="No run steps yet." />
          )}
          <div className="notice">
            Plan-run tasks are retried by starting a new investigation; completed steps are never
            duplicated. Pending or queued tasks can be cancelled with the existing task endpoint.
          </div>
          {importResult && (
            <div className="notice">
              Imported 1 sanitized page observation from the web application audit task.
              {passiveResult
                ? ` Passive analysis created ${(passiveResult.created || []).length} cited hypothesis(es); duplicates skipped ${passiveResult.skipped_duplicates ?? 0}.`
                : ""}
            </div>
          )}
        </Panel>
      )}

      {executionDone && (
        <>
          <Panel
            name="Report"
            sub="Deterministic report generated from collected evidence only."
          >
            {reportTask.isLoading || taskDetails.isLoading ? (
              <Empty text="Loading report…" />
            ) : reportTask.isError ? (
              <Note error={reportTask.error} />
            ) : reportMarkdown ? (
              <pre className="json report">{String(reportMarkdown)}</pre>
            ) : (
              <Empty
                text={
                  reportTaskData?.status === "failed"
                    ? `Report step failed: ${reportTaskData.error || "execution error"}`
                    : "No report is available yet."
                }
              />
            )}
          </Panel>

          <Panel
            name="Findings and verification status"
            sub="Findings come from stored passive-analysis hypotheses. Verified means the stored-evidence re-check passed; it is not a confirmed exploit."
          >
            {hypotheses.isLoading ? (
              <Empty text="Loading findings…" />
            ) : hypotheses.isError ? (
              <Note error={hypotheses.error} />
            ) : findingsRows.length ? (
              <div className="table-scroll">
                <table>
                  <thead>
                    <tr>
                      <th>Finding</th>
                      <th>Rule</th>
                      <th>Category</th>
                      <th>Status</th>
                      <th>Confidence</th>
                      <th>Evidence</th>
                    </tr>
                  </thead>
                  <tbody>
                    {findingsRows.map((item: AnyRow) => (
                      <tr key={item.hypothesis_id}>
                        <td>{item.title}</td>
                        <td>{item.rule_id || item.origin || "—"}</td>
                        <td>{item.category}</td>
                        <td>
                          <Pill value={String(item.status)} />
                        </td>
                        <td>{item.confidence}</td>
                        <td>
                          <button
                            type="button"
                            className="refresh-all"
                            onClick={() => setSelectedHypothesisId(String(item.hypothesis_id))}
                          >
                            Review
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <Empty text="No hypotheses were created. A clean page without response headers or debug markers can produce zero findings." />
            )}
            {selectedHypothesisId && (
              <div className="inv-hypothesis-detail">
                <h3>Hypothesis {selectedHypothesisId}</h3>
                {hypothesisDetail.isLoading ? (
                  <Empty text="Loading evidence…" />
                ) : hypothesisDetail.isError ? (
                  <Note error={hypothesisDetail.error} />
                ) : hypothesisDetail.data ? (
                  <>
                    <p>
                      <b>{hypothesisDetail.data.title}</b> ·{" "}
                      <Pill value={String(hypothesisDetail.data.status)} /> · confidence{" "}
                      {hypothesisDetail.data.confidence}
                    </p>
                    <p>Rationale: {hypothesisDetail.data.rationale}</p>
                    <div className="table-scroll">
                      <table>
                        <thead>
                          <tr>
                            <th>Kind</th>
                            <th>Stance</th>
                            <th>Provenance</th>
                            <th>Citation</th>
                            <th>Summary</th>
                          </tr>
                        </thead>
                        <tbody>
                          {(hypothesisDetail.data.evidence || []).map((item: AnyRow) => (
                            <tr key={item.evidence_id}>
                              <td>{item.kind}</td>
                              <td>
                                <Pill value={String(item.stance)} />
                              </td>
                              <td>
                                <Pill value={String(item.provenance)} />
                              </td>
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
                    <h3>Verification history</h3>
                    {(hypothesisDetail.data.verifications || []).length ? (
                      <div className="table-scroll">
                        <table>
                          <thead>
                            <tr>
                              <th>Verifier</th>
                              <th>Verdict</th>
                              <th>Method</th>
                              <th>Summary</th>
                            </tr>
                          </thead>
                          <tbody>
                            {(hypothesisDetail.data.verifications || []).map((item: AnyRow) => (
                              <tr key={item.verification_id}>
                                <td>{item.verifier}</td>
                                <td>
                                  <Pill value={String(item.verdict)} />
                                </td>
                                <td>{item.method}</td>
                                <td>{item.summary}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    ) : (
                      <Empty text="No verification records." />
                    )}
                  </>
                ) : null}
              </div>
            )}
          </Panel>

          <Panel name="Observations" sub="Stored observations used for passive analysis.">
            {observations.isLoading ? (
              <Empty text="Loading observations…" />
            ) : observations.isError ? (
              <Note error={observations.error} />
            ) : (observations.data || []).length ? (
              <div className="table-scroll">
                <table>
                  <thead>
                    <tr>
                      <th>Kind</th>
                      <th>Target</th>
                      <th>Summary</th>
                      <th>Recorded</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(observations.data || []).map((item: AnyRow) => (
                      <tr key={item.observation_id}>
                        <td>{item.kind}</td>
                        <td>{item.target}</td>
                        <td>{item.summary}</td>
                        <td>{date(item.created_at)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <Empty text="No observations recorded." />
            )}
          </Panel>

          <Panel name="Event history" sub="Traceable records for this investigation.">
            {events.length ? (
              <ol className="inv-events">
                {events.map((item: AnyRow, index: number) => (
                  <li key={index}>
                    <small>{date(item.at)}</small> {item.text}
                  </li>
                ))}
              </ol>
            ) : (
              <Empty text="No events recorded yet." />
            )}
          </Panel>
        </>
      )}

      <div className="notice">
        This workflow uses the existing Orchestrator, Execution Engine, investigation memory, and
        report agent. The existing Plans, Research, Active Testing, and agent API remain available
        in the sidebar for advanced work.
      </div>
    </>
  );
}
