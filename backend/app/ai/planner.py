import json

from app.ai.router import AIProviderGateway, gateway
from app.ai.schemas import AIRequest, ChatMessage
from app.models.plan import ExecutionPlan
from app.services.plan_validator import validate_execution_plan


PLANNER_SYSTEM_PROMPT = """You are NITO's defensive security task planner.
Return only one JSON object matching this schema:
{
  "goal": "string",
  "authorized_scope": "string",
  "authorization_confirmed": true,
  "steps": [
    {
      "id": "lowercase_identifier",
      "title": "string",
      "description": "string",
      "action": "asset_inventory|configuration_audit|network_audit|web_application_audit|web_security_headers|report_generation",
      "agent_id": null,
      "required_capabilities": [],
      "depends_on": [],
      "input": {}
    }
  ]
}
Use only the supplied authorized scope. Never broaden it, infer permission, or include exploit, credential theft, persistence, evasion, or destructive actions. If the request is ambiguous or authorization is not explicit, return a minimal plan that clearly requires human clarification in its goal and does not claim authorization. Plans are proposals only and must be reviewed by a human."""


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
            plan = ExecutionPlan.model_validate(payload)
        except (json.JSONDecodeError, ValueError) as exc:
            raise ValueError("AI provider did not return a valid NITO execution plan") from exc
        validate_execution_plan(plan)
        return plan


ai_planner = AIPlanner()
