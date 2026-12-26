from app.models.plan import ExecutionPlan, PlanValidationResult


def validate_execution_plan(plan: ExecutionPlan) -> PlanValidationResult:
    """Return a deterministic topological order; this function never executes steps."""

    remaining = {
        step.id: set(step.depends_on)
        for step in plan.steps
    }
    order: list[str] = []

    while remaining:
        ready = [
            step.id
            for step in plan.steps
            if step.id in remaining and not remaining[step.id]
        ]
        if not ready:
            raise ValueError("dependency graph contains a cycle")

        for step_id in ready:
            order.append(step_id)
            remaining.pop(step_id)
            for dependencies in remaining.values():
                dependencies.discard(step_id)

    return PlanValidationResult(
        plan_id=plan.plan_id,
        execution_order=order,
        step_count=len(plan.steps),
    )
