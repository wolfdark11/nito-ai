from app.agents.registry import MAX_CAPABILITIES, MAX_CAPABILITY_LENGTH


ACTION_REQUIRED_CAPABILITIES = {
    "asset_inventory": "asset_inventory",
    "configuration_audit": "configuration_audit",
    "network_audit": "network_audit",
    "web_application_audit": "web_application_audit",
    "web_security_headers": "web_security_headers",
    "report_generation": "report_generation",
    "active_testing": "active_testing",
}


def required_capabilities_from_input(task_input: dict) -> set[str]:
    """Return explicit and action-derived requirements for a task payload."""
    if not isinstance(task_input, dict):
        raise ValueError("Task input must be an object")

    raw = task_input.get("required_capabilities", [])
    if (
        not isinstance(raw, list)
        or any(not isinstance(item, str) or not item.strip() for item in raw)
    ):
        raise ValueError("required_capabilities must be a list of non-empty strings")
    if len(raw) > MAX_CAPABILITIES:
        raise ValueError(
            f"required_capabilities cannot exceed {MAX_CAPABILITIES} entries"
        )
    if any(len(item.strip()) > MAX_CAPABILITY_LENGTH for item in raw):
        raise ValueError(
            f"required capability names cannot exceed {MAX_CAPABILITY_LENGTH} characters"
        )

    required = {item.strip().casefold() for item in raw}
    if "action" in task_input:
        action = task_input["action"]
        if not isinstance(action, str) or not action.strip():
            raise ValueError("action must be a non-empty string")
        capability = ACTION_REQUIRED_CAPABILITIES.get(action.strip().casefold())
        if capability is None:
            raise ValueError("Unsupported task action")
        required.add(capability)

    if len(required) > MAX_CAPABILITIES:
        raise ValueError(
            f"Combined task capability requirements cannot exceed {MAX_CAPABILITIES} entries"
        )
    return required
