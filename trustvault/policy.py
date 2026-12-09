from dataclasses import dataclass
from uuid import UUID

MANAGEMENT_ACTIONS = {"share", "revoke", "delete", "read_audit"}
ACTIONS = MANAGEMENT_ACTIONS | {"view", "download"}


@dataclass(frozen=True)
class Decision:
    status: int

    @property
    def allowed(self) -> bool:
        return self.status == 200


def decide(
    user_id: UUID | None,
    owner_id: UUID | None,
    deleted: bool,
    is_admin: bool,
    level: str | None,
    action: str,
) -> Decision:
    if user_id is None:
        return Decision(401)
    if owner_id is None or deleted or action not in ACTIONS:
        return Decision(404)
    if user_id == owner_id:
        return Decision(200)
    if is_admin:
        return Decision(200 if action in MANAGEMENT_ACTIONS else 404)
    if action in {"view", "download"} and level in {"view", "download"}:
        return Decision(403 if action == "download" and level == "view" else 200)
    return Decision(404)
