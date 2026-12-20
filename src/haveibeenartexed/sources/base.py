from __future__ import annotations

from .. import config
from ..models import Signal
from ..rules import Rules


class NoKey(Exception):
    pass


class Source:
    name = ""
    title = ""
    site = ""
    kinds: tuple[str, ...] = ()
    key_name: str | None = None  # the config key it reads
    needs_key = False  # False with a key_name: the key is optional and raises limits
    online = True
    signup = ""

    def key(self) -> str | None:
        value = config.key(self.key_name) if self.key_name else None
        if self.needs_key and not value:
            raise NoKey(self.name)
        return value

    def lookup(self, kind: str, value: str, rules: Rules) -> list[Signal]:
        raise NotImplementedError

    def facts(self) -> dict[str, str]:
        """Plain facts about the indicator: asn, org, network, first_seen, last_seen."""
        return getattr(self, "_facts", {})
