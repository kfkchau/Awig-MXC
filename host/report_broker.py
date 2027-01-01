"""Durable report operations for verified synthetic snapshots. No OS dispatch."""
from artifact_store import ArtifactStore
from broker_profiles import decision
from personal_broker import PersonalBroker
from personal_panel import CategoryRef
from receipt_contract import check


class GateBroker(PersonalBroker):
    """The verified snapshots are the only policies available to this lab."""
    def __init__(self, store, tables, create=False):
        self.tables = tables
        super().__init__(store, create=create)
        try:
            check(self._base.profile in tables, "unverified startup policy")
            self._artifacts = ArtifactStore(self.log)
        except Exception:
            self.close()
            raise

    def _validate_profile(self, profile):
        check(profile in self.tables, "unverified replacement policy")

    def _allows(self, actor, doc):
        return decision(self.tables, self._base.profile, actor, doc)

    def publish(self, token, value, destination="document"):
        with self.lock:
            check(type(value) is bytes and 0 < len(value) <= 256, "bad lab payload")
            actor, sources = self._report_inputs(token, destination)
            return self._artifacts.put(self.head, actor, destination, sources, value)

    def read_report(self, token, report, *, expected=None):
        with self.lock:
            check(token in self._jobs, "expired job")
            item = self._artifacts.get(report)
            self._authorize_sources(token, item.sources)
            check(expected is None or expected == item.content, "report substitution")
            self._jobs[token][1].update(item.sources)
            return item.content

    def preview(self, token, report, limit):
        with self.lock:
            check(type(limit) is int and 1 <= limit <= 256, "invalid preview length")
            return self.read_report(token, report)[:limit]

    def copy_report(self, token, report, destination):
        with self.lock:
            value = self.read_report(token, report)
            return self.publish(token, value, destination)

    def withdraw(self):
        view, start = self.view("north")
        changed = view.set_permission(CategoryRef("north", 0), "document1", False)
        return self.save("north", changed.proposal(), start)
