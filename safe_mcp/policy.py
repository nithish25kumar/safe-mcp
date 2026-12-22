"""The policy file: which tables and columns the agent may see, and which changes it may propose.

Anything not listed does not exist as far as the agent is concerned.
"""

from dataclasses import dataclass
from pathlib import Path

import yaml


class PolicyError(Exception):
    """The request is outside the policy. The message is safe to show to the agent."""


@dataclass(frozen=True)
class Table:
    name: str
    description: str
    key: tuple[str, ...]
    read: tuple[str, ...]
    insert: tuple[str, ...]
    update: tuple[str, ...]
    delete: bool
    allow_cascade: bool

    @property
    def schema(self) -> str:
        return self.name.split(".")[0] if "." in self.name else "public"

    @property
    def relation(self) -> str:
        return self.name.split(".")[-1]

    @property
    def writable(self) -> bool:
        return bool(self.insert or self.update or self.delete)

    def check_readable(self, columns) -> None:
        self._check(columns, self.read, "read")

    def check_change(self, operation: str, columns=()) -> None:
        """Raise unless this operation is allowed. Run when a change is proposed and again when it is approved."""
        if operation == "delete":
            if not self.delete:
                raise PolicyError(f"Deleting from '{self.name}' is not allowed.")
            return
        allowed = {"insert": self.insert, "update": self.update}[operation]
        if not allowed:
            raise PolicyError(f"The '{operation}' operation is not allowed on '{self.name}'.")
        if not columns:
            raise PolicyError("No column values were given.")
        self._check(columns, allowed, operation)

    def _check(self, columns, allowed, action) -> None:
        # Hidden and nonexistent columns get the same message, so hidden ones are not revealed.
        bad = [c for c in columns if c not in allowed]
        if bad:
            raise PolicyError(
                f"Column(s) not available to {action} on '{self.name}': {', '.join(bad)}. "
                f"Available: {', '.join(allowed)}."
            )


@dataclass(frozen=True)
class Policy:
    tables: dict[str, Table]
    max_rows: int
    max_change_rows: int
    max_pending: int
    request_ttl_minutes: int
    statement_timeout_ms: int

    def table(self, name: str) -> Table:
        if name not in self.tables:
            raise PolicyError(f"Table '{name}' is not available. Use list_tables to see what is.")
        return self.tables[name]


def load(path: Path) -> Policy:
    raw = yaml.safe_load(path.read_text()) or {}
    tables = {}
    for name, t in (raw.get("tables") or {}).items():
        unknown = set(t) - {"description", "key", "read", "insert", "update", "delete", "allow_cascade"}
        if unknown:
            raise SystemExit(f"{path}: unknown setting(s) for table '{name}': {', '.join(sorted(unknown))}")
        table = Table(
            name=name,
            description=t.get("description", ""),
            key=tuple(t.get("key") or ()),
            read=tuple(t.get("read") or ()),
            insert=tuple(t.get("insert") or ()),
            update=tuple(t.get("update") or ()),
            delete=t.get("delete", False) is True,
            allow_cascade=t.get("allow_cascade", False) is True,
        )
        if not table.read:
            raise SystemExit(f"{path}: table '{name}' needs at least one column under 'read'")
        if (table.update or table.delete) and not table.key:
            raise SystemExit(f"{path}: table '{name}' needs a 'key' before updates or deletes can be allowed")
        hidden = [c for c in (*table.key, *table.insert, *table.update) if c not in table.read]
        if hidden:
            raise SystemExit(
                f"{path}: table '{name}': {', '.join(hidden)} must also be under 'read', "
                "so the approver can see what is changing"
            )
        tables[name] = table
    if not tables:
        raise SystemExit(f"{path}: no tables are listed")
    limits = raw.get("limits") or {}
    defaults = dict(max_rows=100, max_change_rows=25, max_pending=20, request_ttl_minutes=60, statement_timeout_ms=5000)
    unknown = set(limits) - set(defaults)
    if unknown:
        raise SystemExit(f"{path}: unknown limit(s): {', '.join(sorted(unknown))}")
    values = {k: int(limits.get(k, v)) for k, v in defaults.items()}
    if min(values.values()) < 1:
        raise SystemExit(f"{path}: limits must be 1 or more")
    return Policy(tables=tables, **values)
