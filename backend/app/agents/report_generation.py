import json
from collections import Counter

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from app.agents.registry import Agent
from app.models.execution import ExecutionResult
from app.models.task import Task


AGENT_ID = "nito-report-generation-001"
AGENT_NAME = "NITO Report Generation"
AGENT_CAPABILITIES = ["report_generation", "security_reporting"]

SEVERITIES = ("critical", "high", "medium", "low", "info")


class ReportFinding(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    title: str = Field(min_length=3, max_length=160)
    severity: str = Field(pattern=r"^(critical|high|medium|low|info)$")
    description: str = Field(default="", max_length=2000)
    evidence: str = Field(default="", max_length=2000)
    recommendation: str = Field(default="", max_length=2000)


class DependencyResult(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    task_id: str = Field(min_length=1, max_length=128)
    agent_id: str | None = Field(default=None, max_length=128)
    result: ExecutionResult


class ReportInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    target: str = Field(min_length=1, max_length=253)
    findings: list[ReportFinding] = Field(max_length=100)
    dependency_results: dict[str, DependencyResult] = Field(default_factory=dict)


def _markdown_text(value: str) -> str:
    """Keep supplied finding text from changing the report's Markdown structure."""
    return (
        value.replace("\\", "\\\\")
        .replace("`", "\\`")
        .replace("[", "\\[")
        .replace("]", "\\]")
        .replace("*", "\\*")
        .replace("_", "\\_")
        .replace("~", "\\~")
        .replace("|", "\\|")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("\r", " ")
        .replace("\n", " ")
    )


async def execute_report_generation(agent: Agent, task: Task) -> dict:
    """Create a deterministic report from caller-supplied structured findings."""
    parameters = task.input.get("parameters", task.input)
    if "dependency_results" in task.input:
        if not isinstance(parameters, dict):
            raise ValueError("Report parameters must be an object")
        parameters = {
            **parameters,
            "dependency_results": task.input["dependency_results"],
        }
    try:
        report_input = ReportInput.model_validate(parameters)
    except ValidationError as exc:
        raise ValueError("Report input must contain a target and valid findings") from exc

    counts = Counter(item.severity for item in report_input.findings)
    lines = [
        "# Security Assessment Report",
        "",
        f"**Target:** {_markdown_text(report_input.target)}",
        f"**Findings:** {len(report_input.findings)}",
        "",
        "## Severity Summary",
        "",
    ]
    lines.extend(
        f"- **{severity.title()}:** {counts.get(severity, 0)}"
        for severity in SEVERITIES
    )
    lines.extend(["", "## Findings", ""])

    if not report_input.findings:
        lines.append("No findings were supplied for this report.")
    else:
        for index, finding in enumerate(report_input.findings, start=1):
            lines.extend(
                [
                    f"### {index}. {_markdown_text(finding.title)}",
                    "",
                    f"**Severity:** {finding.severity.upper()}",
                    "",
                ]
            )
            for label, value in (
                ("Description", finding.description),
                ("Evidence", finding.evidence),
                ("Recommendation", finding.recommendation),
            ):
                if value:
                    lines.extend([f"**{label}:** {_markdown_text(value)}", ""])

    if report_input.dependency_results:
        lines.extend(["", "## Dependency Results", ""])
        for step_id, context in sorted(report_input.dependency_results.items()):
            execution_result = context.result
            summary = execution_result.summary or "No summary supplied"
            rendered_output = json.dumps(
                execution_result.output,
                ensure_ascii=False,
                sort_keys=True,
                indent=2,
            ).replace("`", "\\u0060")
            lines.extend(
                [
                    f"### Dependency: {_markdown_text(step_id)}",
                    "",
                    f"**Agent:** {_markdown_text(str(context.agent_id or 'unknown'))}",
                    f"**Summary:** {_markdown_text(str(summary))}",
                    "",
                    "Structured output:",
                    "",
                    "```json",
                    rendered_output,
                    "```",
                    "",
                ]
            )

    report = "\n".join(lines).strip() + "\n"
    return {
        "success": True,
        "summary": f"Generated a report for {len(report_input.findings)} finding(s)",
        "output": {
            "report_type": "security_assessment",
            "target": report_input.target,
            "finding_count": len(report_input.findings),
            "severity_counts": {key: counts.get(key, 0) for key in SEVERITIES},
            "report_markdown": report,
        },
        "metadata": {
            "agent_id": AGENT_ID,
            "generation_mode": "deterministic",
            "source": "task_input",
        },
    }


def register_report_generation(registry, execution_engine) -> None:
    existing = registry.get(AGENT_ID)
    if existing is None:
        registry.register(
            Agent(
                id=AGENT_ID,
                name=AGENT_NAME,
                description=(
                    "Creates a deterministic security assessment report from "
                    "structured findings supplied in a task. Performs no network activity."
                ),
                capabilities=AGENT_CAPABILITIES,
            )
        )
    elif existing.capabilities != AGENT_CAPABILITIES:
        registry.update_capabilities(AGENT_ID, AGENT_CAPABILITIES)

    execution_engine.register_executor(AGENT_ID, execute_report_generation)
