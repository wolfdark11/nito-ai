import json
from uuid import uuid4

from app.ai.router import AIProviderGateway, gateway
from app.ai.schemas import AIRequest, ChatMessage
from app.models.plan import ExecutionPlan
from app.services.plan_validator import validate_execution_plan


PLANNER_SYSTEM_PROMPT = """You are NITO's defensive security task planner.
Return only one JSON object matching this schema:
{
  "goal": "string",
  "authorized_scope": "string",
  "authorization_confirmed": false,
  "steps": [
    {
      "id": "lowercase_identifier",
      "title": "string",
      "description": "string",
      "action": "asset_inventory|configuration_audit|web_application_audit|web_security_headers|report_generation|active_testing",
      "agent_id": null,
      "required_capabilities": [],
      "depends_on": [],
      "input": {}
    }
  ]
}
Use only the supplied user-declared scope. Never broaden it, infer permission, or include exploit, credential theft, persistence, evasion, or destructive actions. Do not claim that authorization has been independently verified. If the request is ambiguous, return a minimal proposal that clearly requires human clarification. Plans are proposals only and must be reviewed and explicitly approved by a human. An active_testing step only creates a draft test proposal for operator review; it never approves or runs a test. Never grant AI-assisted report processing or cloud data-sharing consent on the user's behalf; report steps must default to ai_assist=false and allow_cloud=false."""


class AIPlanner:
    def __init__(self, provider_gateway: AIProviderGateway = gateway):
        self.gateway = provider_gateway

    async def propose(self, *, goal: str, authorized_scope: str, allow_cloud: bool = False) -> ExecutionPlan:
        prompt = (
            f"Requested goal: {goal}\n"
            f"User-declared authorized scope: {authorized_scope}\n"
            "Produce a bounded plan of at most 12 defensive steps. "
            "Do not add targets outside the supplied scope."
        )
        response = await self.gateway.generate(AIRequest(
            task_type="planning",
            messages=[
                ChatMessage(role="system", content=PLANNER_SYSTEM_PROMPT),
                ChatMessage(role="user", content=prompt),
            ],
            max_tokens=3000,
            temperature=0.1,
            allow_cloud=allow_cloud,
        ))
        try:
            payload = json.loads(response.content)
            if not isinstance(payload, dict):
                raise ValueError("Plan response must be a JSON object")
            # A model cannot attest to authorization. Only the human approval
            # workflow may change this field to an approved state.
            payload["plan_id"] = str(uuid4())
            payload["goal"] = goal
            payload["authorized_scope"] = authorized_scope
            payload["authorization_confirmed"] = False
            steps = payload.get("steps")
            if isinstance(steps, list):
                for step in steps:
                    if isinstance(step, dict):
                        step["agent_id"] = None
                        if step.get("action") == "report_generation":
                            step_input = step.get("input")
                            if isinstance(step_input, dict):
                                step_input["ai_assist"] = False
                                step_input["allow_cloud"] = False
            plan = ExecutionPlan.model_validate(payload)
        except (json.JSONDecodeError, ValueError) as exc:
            raise ValueError("AI provider did not return a valid NITO execution plan") from exc
        validate_execution_plan(plan)
        return plan


ai_planner = AIPlanner()
